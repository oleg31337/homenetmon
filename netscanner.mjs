import gw from 'default-gateway';
import os from 'os';
import fs from 'fs';
import path from 'path';
import dgram from 'dgram';
import { exec, execSync, spawn } from 'child_process';
import { fileURLToPath } from 'url';
import { parseStringPromise } from 'xml2js';
import appLogger from './applogger.mjs'; //logging class
import appOptions from './appoptions.mjs'; //options class
import appUtils from './apputils.mjs'; //utility functions
import mdnsBrowse from './mdns.mjs';

const options = new appOptions(); //define options class
const logger = new appLogger(); // define logger class
const utils = new appUtils(); //define utils class

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Locations where nmap keeps its service frequency table (used to build -p lists).
const SERVICES_FILES = [
    process.env.NMAP_SERVICES,
    '/usr/share/nmap/nmap-services',
    '/usr/local/share/nmap/nmap-services',
    '/opt/homebrew/share/nmap/nmap-services',
    path.join(path.dirname(process.execPath), 'nmap-services')
].filter(Boolean);

// MAC prefix -> vendor table shipped with nmap. nmap only reports a vendor for
// hosts it discovered via ARP, this fills the gap for the rest.
const OUI_FILES = [
    '/usr/share/nmap/nmap-mac-prefixes',
    '/usr/local/share/nmap/nmap-mac-prefixes',
    '/opt/homebrew/share/nmap/nmap-mac-prefixes'
];

class netScanner {
    #nmapruntime = null;
    #sweepRuntime = null;
    #servicesDB = { tcp: {}, udp: {} }; //database of TCP/UDP services with descriptions
    #portTable = null; // [{port, freq, proto}] sorted by frequency
    #oui = null; // Map 'AABBCC' -> vendor
    #neighCache = null; // memoised IPv6 neighbour table
    lastscan = null;
    lastsweep = 0;
    // what the last nmap invocation actually looked like. The web UI shows this
    // so it is possible to check that the dialog parameters reached nmap.
    lastcommand = '';
    lastparams = null;
    lastrun = { command: '', role: '', code: null, stderr: '', started: 0, finished: 0 };
    runningSince = 0; // when the current nmap run started
    lastOutput = 0; // last time nmap produced any output
    lastActivity = 0; // last time nmap was seen making progress (output or CPU)
    localip = [];
    localmac = [];
    localsubnet = [];
    localipv6 = [];
    localprimaryip = '';
    localprimarysubnet = '';

    constructor() {
        this.getLocalIPs(); // populate global class properties
        try {
            this.#servicesDB = JSON.parse(fs.readFileSync(path.join(__dirname, 'services-db.json'), 'utf8'));
        } catch (error) {
            logger.error('netScanner: unable to load services-db.json, service descriptions will be empty', error.message || error);
        }
        this.#portTable = this.#loadPortTable();
        this.#oui = this.#loadOUI();
        logger.debug('netFunctions class initialized');
    }

    // ---------------------------------------------------------------------
    // Port list handling
    // ---------------------------------------------------------------------
    // nmap on some distributions (notably Alpine linux, which the docker image
    // uses) refuses "--top-ports" completely, which made every scan fail.
    // Instead of relying on that option we build the -p argument ourselves from
    // the nmap services frequency table. Besides fixing the bug this lets us use
    // a much smaller UDP port set, which is what makes full scans slow.
    #loadPortTable() {
        for (const file of SERVICES_FILES) {
            try {
                if (!fs.existsSync(file)) continue;
                const table = utils.parseServicesTable(fs.readFileSync(file, 'utf8'));
                if (table.length > 0) {
                    logger.debug(`netScanner: loaded ${table.length} service ports from ${file}`);
                    return table;
                }
            } catch (error) {
                logger.error(`netScanner: cannot read nmap services file ${file}`, error.message || error);
            }
        }
        logger.error('netScanner: nmap services table not found, falling back to a built-in port list');
        return this.#builtinPortTable();
    }

    #builtinPortTable() {
        const common = '7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157';
        const table = [];
        for (const p of common.split(',')) {
            table.push({ port: parseInt(p, 10), freq: 1, proto: 'tcp' });
        }
        for (const p of [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 1900, 5353]) {
            table.push({ port: p, freq: 1, proto: 'udp' });
        }
        return table;
    }

    // Build the nmap -p argument for the requested number of tcp/udp ports.
    buildPortArgument(tcpports, udpports) {
        return utils.buildPortArgument(this.#portTable, tcpports, udpports);
    }

    // ---------------------------------------------------------------------
    // OUI vendors
    // ---------------------------------------------------------------------
    #loadOUI() {
        const map = new Map();
        for (const file of OUI_FILES) {
            try {
                if (!fs.existsSync(file)) continue;
                for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
                    if (!line || line.startsWith('#')) continue;
                    const idx = line.indexOf(' ');
                    if (idx < 6) continue;
                    const prefix = line.slice(0, idx).trim().toUpperCase();
                    const vendor = line.slice(idx).trim();
                    if (prefix.length === 6 && vendor) map.set(prefix, vendor);
                }
                if (map.size > 0) {
                    logger.debug(`netScanner: loaded ${map.size} vendor prefixes from ${file}`);
                    break;
                }
            } catch (error) {
                logger.debug('netScanner: cannot read vendor table ' + file, error.message || error);
            }
        }
        return map;
    }

    vendorFor(mac) {
        if (!this.#oui || !mac) return '';
        const prefix = String(mac).replace(/[^0-9a-fA-F]/g, '').slice(0, 6).toUpperCase();
        return this.#oui.get(prefix) || '';
    }

    // ---------------------------------------------------------------------
    // Reachability
    // ---------------------------------------------------------------------
    async pingHost(ipaddr) { //ping with ICMP, if fails try ARP
        try {
            let latency = await this.pingICMP(ipaddr);
            if (latency < 0) {
                const arp = await this.pingArp(ipaddr);
                latency = arp.latency;
            }
            return latency;
        } catch (err) {
            logger.error(`pingHost: Error pinging ${ipaddr}`, err.message || err);
            return -1;
        }
    }

    // ICMP echo via nping (already a hard requirement, no extra node module)
    async pingICMP(ipaddr) {
        return new Promise((resolve) => {
            exec(`nping --privileged --icmp -c 2 --rate 20 ${ipaddr}`, { timeout: 8000 }, (error, stdout) => {
                const out = String(stdout || '');
                const m = out.match(/RCVD \((\d+\.\d+)s\)/);
                if (m) return resolve(parseFloat(m[1]) * 1000);
                const alt = out.match(/RCVD.*?(\d+\.\d+)\s*ms/);
                if (alt) return resolve(parseFloat(alt[1]));
                resolve(-1);
            });
        });
    }

    async pingArp(ipaddr) { // returns latency and mac address of the pinged IP in an object {latency:xxx,mac:xxx}
        return new Promise((resolve) => {
            if (typeof ipaddr == 'undefined' || !utils.validateIPaddress(ipaddr)) { // validate IP address
                logger.error('Error calling pingArp: Incorrect IP address');
                return resolve({ latency: -1, mac: null });
            }
            const npingcmd = options.get('NPING_CMD') + ' ' + ipaddr;
            exec(npingcmd, { timeout: 20000 }, (error, stdout) => {
                const regex = /RCVD \((\d+\.\d+)s\) ARP reply (?:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) is at )?(([0-9A-Fa-f]{2}[:]){5}([0-9A-Fa-f]{2}))/;
                if (error) {
                    logger.debug(`Ping ARP: error ${ipaddr}`, error.message);
                    return resolve({ latency: -1, mac: null });
                }
                const match = (stdout.toString()).match(regex);
                if (match) return resolve({ latency: parseFloat(match[1]), mac: match[3] });
                resolve({ latency: -1, mac: null });
            });
        });
    }

    // Read the kernel ARP/neighbour table. Devices that do not answer ICMP still
    // show up here, so this is the cheapest and most reliable discovery source.
    readArpTable() {
        const hosts = {};
        try {
            const raw = fs.readFileSync('/proc/net/arp', 'utf8').split('\n').slice(1);
            for (const line of raw) {
                const f = line.trim().split(/\s+/);
                if (f.length < 4) continue;
                const [ipaddr, hwtype, , mac] = f;
                if (hwtype === '0x0' || !utils.validateIPaddress(ipaddr)) continue;
                if (!utils.validateMac(mac) || mac === '00:00:00:00:00:00') continue;
                hosts[mac.toLowerCase()] = { ipaddr: ipaddr, mac: mac.toLowerCase() };
            }
        } catch (error) {
            logger.debug('readArpTable: /proc/net/arp is not available', error.message);
        }
        return hosts;
    }

    // IPv6 addresses from the kernel neighbour table: MAC -> address. A cheap way
    // to show device IPv6 addresses without sweeping a /64. Memoised because it
    // runs once per scan fragment and execSync would otherwise block the loop.
    readNeighbour6() {
        if (this.#neighCache && Date.now() - this.#neighCache.t < 5000) return this.#neighCache.data;
        const byMac = {};
        if (String(options.get('IPV6_ENABLE')) === '0') return byMac;
        try {
            const out = execSync('ip -6 neigh show', { timeout: 3000 }).toString();
            for (const line of out.split('\n')) {
                const m = line.trim().match(/^([0-9a-fA-F:]+)\s+dev\s+\S+(?:\s+lladdr\s+(([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}))?/);
                if (!m) continue;
                const addr = m[1];
                const mac = (m[2] || '').toLowerCase();
                if (!mac || !utils.validateMac(mac)) continue;
                if (/^fe80:/i.test(addr) || addr === '::1') continue;
                if (!byMac[mac]) byMac[mac] = addr;
            }
        } catch (error) {
            logger.debug('readNeighbour6: unavailable', error.message);
        }
        this.#neighCache = { t: Date.now(), data: byMac };
        return byMac;
    }

    // ---------------------------------------------------------------------
    // nmap execution
    // ---------------------------------------------------------------------
    isScanning() { // Function to check if nmap pid is still running
        try {
            if (this.#nmapruntime != null && this.#nmapruntime.pid) {
                process.kill(this.#nmapruntime.pid, 0);
                return true;
            }
            return false;
        } catch {
            return false;
        }
    }

    isSweeping() {
        return this.#sweepRuntime != null && this.#sweepRuntime.exitCode === null && this.#sweepRuntime.signalCode === null;
    }

    /**
     * Run nmap.
     * @param {string|string[]} nmapcmd command line
     * @param {{role?:string, onHost?:function}} opts
     *   onHost(hostObjects) fires while the scan is still running, once for every
     *   complete <host> element in the XML stream (progressive results, and an
     *   aborted scan keeps what it already found).
     */
    #nmapRun(nmapcmd, { role = 'scan', onHost = null } = {}) {
        return new Promise((resolve, reject) => {
            const args = Array.isArray(nmapcmd) ? nmapcmd : nmapcmd.split(' ').filter(a => a.length > 0);
            const command = args.shift();
            let child;
            try {
                child = spawn(command, args, { shell: false });
            } catch (error) {
                return reject(error);
            }
            if (role === 'scan') this.#nmapruntime = child;
            else this.#sweepRuntime = child;

            const run = { command: [command].concat(args).join(' '), role: role, code: null, stderr: '', started: Date.now(), finished: 0 };
            // keep the last scan and the last sweep apart: the UI reports on scans
            if (role === 'scan') this.lastrun = run;
            else this.lastsweeprun = run;

            let stdout = '';
            let buffer = '';
            let stderr = '';
            let finished = false;
            let streaming = Promise.resolve();
            const startedAt = Date.now();
            // A scan of a /24 with 65535 ports legitimately runs for hours, so a
            // wall clock limit is wrong by default (NMAP_TIMEOUT=0 disables it).
            // What is actually wrong is an nmap that stops talking: kill it only
            // when it produced no output at all for NMAP_IDLE_TIMEOUT seconds.
            const maxMs = Math.max(0, parseInt(options.get('NMAP_TIMEOUT'), 10) || 0) * 1000;
            const idleMs = Math.max(0, parseInt(options.get('NMAP_IDLE_TIMEOUT'), 10) || 0) * 1000;
            let lastOutput = Date.now();
            let lastActivity = lastOutput;
            const timers = { max: null, idle: null, probe: null };
            this.runningSince = startedAt;
            this.lastOutput = lastOutput;
            this.lastActivity = lastActivity;

            // nmap can be completely silent for minutes on a big scan (it only
            // writes a <host> when a host finishes) while still working hard, so
            // "no output" alone is not enough to call it hung. Also watch the
            // process CPU time: a stuck nmap burns none.
            const cpuTicks = () => {
                try {
                    const stat = fs.readFileSync('/proc/' + child.pid + '/stat', 'utf8');
                    const rest = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
                    return (parseInt(rest[11], 10) || 0) + (parseInt(rest[12], 10) || 0);
                } catch { return null; }
            };
            let lastCpu = cpuTicks();

            const stopTimers = () => {
                clearTimeout(timers.max);
                clearTimeout(timers.idle);
                clearInterval(timers.probe);
            };
            const done = (fn, value) => {
                if (finished) return;
                finished = true;
                stopTimers();
                fn(value);
            };
            const killWith = (message, logline) => {
                logger.error(logline);
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
                done(reject, new Error(message));
            };
            const checkIdle = () => {
                const now = Date.now();
                const cpu = cpuTicks();
                if (cpu !== null) {
                    if (lastCpu !== null && cpu > lastCpu) lastActivity = now; // still working
                    lastCpu = cpu;
                }
                this.lastActivity = lastActivity;
                if (now - lastActivity > idleMs) {
                    killWith(
                        'nmap made no progress for ' + Math.round(idleMs / 1000) + ' seconds (no output, no CPU) and was stopped',
                        'nmapRun: nmap idle for ' + Math.round(idleMs / 1000) + 's with no output and no CPU time, assuming it is stuck'
                    );
                }
            };
            const touch = () => {
                lastOutput = Date.now();
                lastActivity = lastOutput;
                this.lastOutput = lastOutput;
                this.lastActivity = lastActivity;
            };
            if (maxMs) {
                timers.max = setTimeout(() => {
                    killWith(
                        'nmap exceeded the ' + Math.round(maxMs / 1000) + ' second limit (NMAP_TIMEOUT)',
                        'nmapRun: nmap execution timed out after ' + Math.round(maxMs / 1000) + 's'
                    );
                }, maxMs);
            }
            if (idleMs) {
                // check often enough to notice a hang, rarely enough to be free
                const every = Math.max(5000, Math.min(60000, Math.floor(idleMs / 4) || 60000));
                timers.idle = setInterval(checkIdle, every);
            }
            // nmap can run for hours: log now and then so it is obvious that the
            // scan is alive and not stuck, and notice a vanished process.
            timers.probe = setInterval(() => {
                try { process.kill(child.pid, 0); } catch {
                    killWith('nmap process disappeared', 'nmapRun: nmap process disappeared');
                    return;
                }
                logger.log('nmapRun: still scanning, ' + Math.round((Date.now() - startedAt) / 1000) +
                    's elapsed, last output ' + Math.round((Date.now() - lastOutput) / 1000) +
                    's ago, cpu ' + (cpuTicks() || 0) + ' ticks');
            }, 300000);

            child.stdout.on('data', (data) => {
                touch();
                const text = data.toString();
                stdout += text;
                if (!onHost) {
                    if (process.env.DEBUG === 'true') logger.debug(text.trim());
                    return;
                }
                buffer += text;
                let start;
                while ((start = buffer.indexOf('<host ')) !== -1) {
                    const end = buffer.indexOf('</host>', start);
                    if (end === -1) break;
                    const fragment = buffer.slice(start, end + 7);
                    buffer = buffer.slice(end + 7);
                    streaming = streaming.then(async () => {
                        try {
                            const parsed = await parseStringPromise(`<nmaprun>${fragment}</nmaprun>`, { attrkey: 'p', charkey: 't', explicitArray: true });
                            const hosts = this.#parseHostsXml(parsed, { arp: this.readArpTable(), mdns: {} });
                            if (hosts.length > 0 && typeof onHost === 'function') await onHost(hosts);
                        } catch (error) {
                            logger.debug('nmapRun: skipping unparsable host fragment', error.message || error);
                        }
                    }).catch(() => { });
                }
                if (buffer.length > 65536) buffer = buffer.slice(-4096);
            });

            child.stderr.on('data', (data) => {
                touch();
                stderr += data;
                run.stderr = stderr.slice(-800);
                logger.debug('nmap: ' + data.toString().trim());
            });

            child.on('error', (error) => {
                logger.error('nmapRun: nmap execution error: ' + error.message);
                done(reject, error);
            });

            child.on('exit', async (code) => {
                run.code = code;
                run.finished = Date.now();
                // let pending fragments finish, but never stall the scan on a
                // slow/failed database write
                await Promise.race([streaming.catch(() => { }), new Promise((resolve) => setTimeout(resolve, 5000))]);
                if (code !== 0) {
                    if (code == null || code == 143 || code == 137 || code == 130) {
                        logger.debug('nmapRun: nmap was killed');
                        return done(reject, new Error('nmap was killed'));
                    }
                    logger.error(`nmapRun: nmap exit code: ${code}, error: ${stderr}`);
                    return done(reject, new Error(stderr || ('nmap exit code ' + code)));
                }
                if (process.env.DEBUG === 'true') {
                    try { fs.writeFileSync(path.join(process.env.DATA_PATH || '', 'nmap-output.xml'), stdout.toString()); } catch { /* ignore */ }
                }
                try {
                    const result = await parseStringPromise(stdout, { attrkey: 'p', charkey: 't', explicitArray: true });
                    logger.debug('nmapRun: nmap scan finished.');
                    done(resolve, result);
                } catch (error) {
                    logger.error('nmapRun: Error converting nmap results to JSON: ' + error);
                    done(reject, error);
                }
            });
            logger.debug('nmapRun: nmap started with pid: ' + child.pid);
        });
    }

    async abortScan() { //abort running scan
        const killChild = (child) => new Promise((resolve) => {
            if (!child || child.exitCode !== null || child.signalCode !== null) return resolve(false);
            logger.debug('abortScan: Killing nmap pid:' + child.pid);
            const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* ignore */ } resolve(true); }, 2000);
            child.once('exit', () => { clearTimeout(timer); resolve(true); });
            try { child.kill('SIGTERM'); } catch { clearTimeout(timer); resolve(false); }
        });
        let aborted = false;
        if (this.isScanning()) aborted = await killChild(this.#nmapruntime) || aborted;
        if (this.isSweeping()) aborted = await killChild(this.#sweepRuntime) || aborted;
        return aborted;
    }

    // ---------------------------------------------------------------------
    // Scans
    // ---------------------------------------------------------------------
    /**
     * @param {string} ipaddr ip, 'subnet' or cidr
     * @param {string} type 'portscan' | 'discovery'
     * @param {object} opts {speed, ports, udpports, servicedetect}
     * @param {{onHosts?:function}} hooks called with freshly parsed hosts during the scan
     */
    async portScan(ipaddr, type, opts, hooks = {}) {
        if (typeof (opts) == 'undefined' || opts === null) {
            opts = { speed: options.get('NMAP_SPEED'), ports: options.get('NMAP_PORTS') };
        }
        if (typeof (opts.ports) == 'undefined') opts.ports = options.get('NMAP_PORTS');
        if (typeof (opts.speed) == 'undefined') opts.speed = options.get('NMAP_SPEED');
        if (typeof (opts.udpports) == 'undefined') opts.udpports = options.get('NMAP_UDP_PORTS');
        if (typeof (opts.servicedetect) == 'undefined') opts.servicedetect = options.get('SERVICE_DETECT');

        let scanscope = 'host'; // single host scope by default
        let nmapcmd;

        if (parseInt(opts.ports, 10) === 0) type = 'discovery';
        if (type === 'discovery') { //fast host discovery scan
            ipaddr = options.get('SUBNET');
            scanscope = 'subnet';
            nmapcmd = options.get('NMAP_CMD_SWEEP');
            logger.log('portScan: quick subnet discovery mode');
        } else {
            type = 'portscan';
            nmapcmd = options.get('NMAP_CMD_SCAN') + ' -T' + opts.speed;
            const portarg = this.buildPortArgument(opts.ports, opts.udpports);
            if (!portarg) {
                // a port scan without a port list silently scans nothing and the
                // scan looks like it finished in a second: fail loudly instead
                throw new Error('portScan: unable to build a port list for ' + opts.ports + ' TCP ports');
            }
            nmapcmd += ' ' + portarg;
            if (parseInt(opts.udpports, 10) <= 0) nmapcmd = nmapcmd.replace(/\s-sU\b/g, '');
            if (String(opts.servicedetect) === '1' || opts.servicedetect === true) nmapcmd += ' -sV --version-light';
            if (typeof (ipaddr) != 'undefined' && ipaddr == 'subnet') { //full subnet scan
                ipaddr = options.get('SUBNET');
                scanscope = 'subnet';
                logger.log(`portScan: starting full subnet scan of ${ipaddr}`);
            } else {
                logger.log(`portScan: starting scan of ${ipaddr}`);
            }
        }
        if (typeof (ipaddr) == 'undefined' || !utils.validateIP(ipaddr)) {
            throw new Error(`portScan: IP address ${ipaddr} is not defined or valid`);
        }

        this.lastparams = {
            type: type,
            speed: parseInt(opts.speed, 10),
            ports: parseInt(opts.ports, 10),
            udpports: parseInt(opts.udpports, 10),
            servicedetect: String(opts.servicedetect) === '1' || opts.servicedetect === true ? 1 : 0
        };
        this.lastcommand = nmapcmd + ' ' + ipaddr;

        const mdnsPromise = this.mdnsScan(4000).catch((error) => {
            logger.debug('portScan: mdns scan failed', error.message || error);
            return {};
        });

        const onHost = async (hosts) => {
            if (typeof hooks.onHosts === 'function') {
                try { await hooks.onHosts(hosts); } catch (error) { logger.debug('portScan: onHosts hook failed', error.message || error); }
            }
        };

        let nmapout;
        try {
            nmapout = await this.#nmapRun(nmapcmd + ' ' + ipaddr, { role: 'scan', onHost: hooks.onHosts ? onHost : null });
        } catch (error) {
            await mdnsPromise;
            throw error;
        }
        const mdnshosts = await mdnsPromise;
        nmapout.scantype = type;
        nmapout.scanscope = scanscope;
        nmapout.mdnshosts = mdnshosts || {};
        nmapout.arp = this.readArpTable();
        const parsedhosts = this.#parseScanResults(nmapout);
        // keep what was requested together with the result, so the UI can show a
        // coherent "scan details" for the last completed scan later on
        parsedhosts.stats.params = Object.assign({}, this.lastparams);
        parsedhosts.stats.command = this.lastcommand;
        parsedhosts.stats.nmapexit = this.lastrun && this.lastrun.role === 'scan' ? this.lastrun.code : null;
        this.lastscan = JSON.parse(JSON.stringify(parsedhosts.stats));
        logger.log(`portScan: scanning of ${ipaddr} is complete, ${Object.keys(parsedhosts.hosts).length} hosts found`);
        return parsedhosts;
    }

    // Fast reachability sweep. Returns hosts keyed by mac with ipaddr, mac,
    // vendor and latency. Used by the monitor loop.
    async sweepDiscovery({ mdns = false } = {}) {
        if (this.isScanning()) return { hosts: {}, mdns: {} };
        const arpBefore = this.readArpTable();
        const mdnsPromise = mdns ? this.mdnsScan(3000).catch(() => ({})) : Promise.resolve({});
        let nmapHosts = [];
        try {
            const cmd = options.get('NMAP_CMD_SWEEP') + ' ' + options.get('SUBNET');
            const out = await this.#nmapRun(cmd, { role: 'sweep' });
            nmapHosts = this.#parseHostsXml(out, { arp: arpBefore, mdns: {} });
        } catch (error) {
            logger.error('sweepDiscovery: nmap sweep failed, using arp table only', error.message || error);
        }
        const mdnsData = await mdnsPromise;
        const arp = this.readArpTable();
        const hosts = {};
        for (const host of nmapHosts) {
            if (!host.mac || host.mac === 'unknown') continue;
            hosts[host.mac] = host;
        }
        for (const [mac, entry] of Object.entries(Object.assign({}, arpBefore, arp))) {
            if (!hosts[mac]) hosts[mac] = { ipaddr: entry.ipaddr, mac: mac, latency: -1, vendor: this.vendorFor(mac) };
        }
        for (const host of Object.values(hosts)) {
            const info = mdnsData[host.ipaddr];
            if (info && info.name) {
                host.mdnsname = host.mdnsname || info.name;
                host.mdnshostname = host.mdnshostname || info.host || '';
            }
        }
        this.lastsweep = Date.now();
        return { hosts, mdns: mdnsData };
    }

    // ---------------------------------------------------------------------
    // mDNS discovery
    // ---------------------------------------------------------------------
    async mdnsScan(scantime = 4000) {
        return mdnsBrowse({ timeout: scantime });
    }

    // ---------------------------------------------------------------------
    // Parsing
    // ---------------------------------------------------------------------
    #attr(host, addrtype) {
        const list = host.address || [];
        for (const a of list) {
            if (a && a.p && a.p.addrtype === addrtype) return a.p.addr;
        }
        return null;
    }

    #parseHostsXml(data, { arp = {}, mdns = {} } = {}) {
        const hosts = [];
        const nodes = (data && data.nmaprun && data.nmaprun.host) || [];
        for (const node of nodes) {
            try {
                const ipaddr = this.#attr(node, 'ipv4');
                if (!ipaddr) continue; // IPv6-only hosts cannot be tracked by MAC reliably
                let mac = this.#attr(node, 'mac');
                let vendor = '';
                const macnode = (node.address || []).find(a => a && a.p && a.p.addrtype === 'mac');
                if (macnode && macnode.p.vendor) vendor = macnode.p.vendor;
                if (!mac) {
                    const localidx = utils.findinArray(this.localip, ipaddr);
                    if (localidx >= 0) mac = this.localmac[localidx];
                }
                if (!mac && arp) {
                    for (const entry of Object.values(arp)) {
                        if (entry.ipaddr === ipaddr) { mac = entry.mac; break; }
                    }
                }
                if (!mac || !utils.validateMac(mac)) continue;
                mac = mac.toLowerCase();
                if (!vendor) vendor = this.vendorFor(mac);

                let latency = -1;
                if (node.times && node.times[0] && node.times[0].p && node.times[0].p.srtt) {
                    latency = parseFloat(node.times[0].p.srtt) / 1000;
                }

                const dnsnames = [];
                const hostnames = (node.hostnames && node.hostnames[0] && node.hostnames[0].hostname) || [];
                for (const hn of hostnames) {
                    const name = String((hn && hn.p && hn.p.name) || hn.t || '').trim();
                    if (name.length >= 3) dnsnames.push(name);
                }
                if (dnsnames.length === 0 && node.hostnames && node.hostnames[0]) {
                    const n = String(node.hostnames[0].t || '').trim();
                    if (n.length >= 3) dnsnames.push(n);
                }

                let netbiosname = '';
                if (node.hostscript) {
                    for (const script of node.hostscript) {
                        for (const s of (script.script || [])) {
                            const output = String((s && s.p && s.p.output) || '');
                            const re = /^\s*(?:NetBIOS name|NetBIOS computer name):\s*(\S+),/im;
                            const m = output.match(re);
                            if (m) netbiosname = m[1];
                            for (const elem of (s.elem || [])) {
                                const key = elem.p && elem.p.key;
                                if (key === 'server_name' || key === 'netbiosname') netbiosname = String(elem.t || '').trim();
                            }
                        }
                    }
                }
                if (netbiosname === '<unknown>') netbiosname = '';

                let mdnsname = '', mdnshostname = '';
                if (mdns && mdns[ipaddr] && mdns[ipaddr].name) {
                    mdnsname = String(mdns[ipaddr].name).replace(/\s*\[[^\]]*\]\s*/g, ' ').trim();
                    mdnshostname = mdns[ipaddr].host || '';
                }

                const ports = { tcp: {}, udp: {} };
                const portnodes = (node.ports && node.ports[0] && node.ports[0].port) || [];
                for (const p of portnodes) {
                    try {
                        const portid = parseInt(p.p.portid, 10);
                        const protocol = p.p.protocol === 'udp' ? 'udp' : 'tcp';
                        const state = (p.state && p.state[0] && p.state[0].p && p.state[0].p.state) || '';
                        if (state !== 'open') continue;
                        const service = (this.#servicesDB[protocol] && this.#servicesDB[protocol][portid]) || { name: '', desc: '' };
                        const entry = { name: service.name || '', desc: service.desc || '' };
                        const svc = p.service && p.service[0] && p.service[0].p;
                        if (svc) {
                            if (svc.name && !entry.name) entry.name = String(svc.name);
                            if (svc.product) entry.product = String(svc.product);
                            if (svc.version) entry.version = String(svc.version);
                            if (svc.extrainfo) entry.extrainfo = String(svc.extrainfo);
                        }
                        ports[protocol][portid] = entry;
                    } catch { /* skip malformed port */ }
                }
                const host = {
                    ipaddr: ipaddr,
                    mac: mac,
                    dnsnames: dnsnames,
                    netbiosname: netbiosname,
                    mdnsname: mdnsname,
                    mdnshostname: mdnshostname,
                    vendor: vendor || '',
                    latency: latency,
                    lastseen: Date.now(),
                    lastscanned: Date.now(),
                    scanning: 0
                };
                if (portnodes.length > 0) host.ports = ports; // do not wipe known ports on discovery scans
                hosts.push(host);
            } catch (error) {
                logger.error('parseScanResults: skipping malformed host entry', error.message || error);
            }
        }
        return hosts;
    }

    #parseScanResults(data) {
        const parsedhosts = { hosts: {}, stats: {} };
        try {
            const arp = data.arp || {};
            const hostlist = this.#parseHostsXml(data, { arp, mdns: data.mdnshosts || {} });

            // merge devices that only answered mDNS or ARP and are not in the nmap report
            if (data.scantype === 'discovery' && data.mdnshosts) {
                for (const [ipaddr, info] of Object.entries(data.mdnshosts)) {
                    if (!utils.validateIPaddress(ipaddr)) continue; // IPv4 only in this merge
                    if (hostlist.some(h => h.ipaddr === ipaddr)) continue;
                    let mac = null;
                    for (const entry of Object.values(arp)) {
                        if (entry.ipaddr === ipaddr) { mac = entry.mac; break; }
                    }
                    if (!mac) continue; // without a mac we cannot track the device
                    if (hostlist.some(h => h.mac === mac)) continue;
                    hostlist.push({
                        ipaddr: ipaddr, mac: mac, dnsnames: [], netbiosname: '',
                        mdnsname: info.name || '', mdnshostname: info.host || '', vendor: this.vendorFor(mac),
                        latency: -1, lastseen: Date.now(), lastscanned: Date.now(), scanning: 0
                    });
                }
            }
            for (const host of hostlist) parsedhosts.hosts[host.mac] = host;

            const runstats = data.nmaprun && data.nmaprun.runstats && data.nmaprun.runstats[0];
            parsedhosts.stats = {
                runstats: Object.assign({}, (runstats && runstats.finished && runstats.finished[0] && runstats.finished[0].p) || {}, (data.nmaprun && data.nmaprun.p) || {}),
                hosts: (runstats && runstats.hosts && runstats.hosts[0] && runstats.hosts[0].p) || {}
            };
            parsedhosts.stats.runstats.hosts_found = Object.keys(parsedhosts.hosts).length;
            parsedhosts.stats.scantype = data.scantype || 'portscan';
            parsedhosts.stats.scanscope = data.scanscope || 'host';
            return parsedhosts;
        } catch (error) {
            logger.error('parseScanResults: Error parsing scan results: ', error);
            return parsedhosts;
        }
    }

    async nmapVersion() {
        return new Promise((resolve) => {
            exec('nmap --version', { timeout: 5000 }, (error, stdout) => {
                if (error) return resolve('');
                const m = String(stdout).match(/Nmap version (\S+)/);
                resolve(m ? m[1] : '');
            });
        });
    }

    // ---------------------------------------------------------------------
    // Wake on LAN
    // ---------------------------------------------------------------------
    async sendWol(mac) {
        const clean = String(mac).replace(/[^0-9a-fA-F]/g, '');
        if (clean.length !== 12) throw new Error('invalid MAC address');
        const macBuf = Buffer.from(clean, 'hex');
        const packet = Buffer.alloc(6 + 16 * 6, 0xff);
        for (let i = 0; i < 16; i++) macBuf.copy(packet, 6 + i * 6);

        const targets = new Set(['255.255.255.255']);
        for (const cidr of this.localsubnet) {
            const [base, bitsStr] = cidr.split('/');
            const bits = parseInt(bitsStr, 10);
            if (!Number.isFinite(bits)) continue;
            const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
            targets.add(utils.int2ip(((utils.ip2int(base) | (~mask >>> 0)) >>> 0)));
        }
        const results = [];
        for (const target of targets) {
            const sent = await new Promise((resolve) => {
                const socket = dgram.createSocket('udp4');
                let done = false;
                const finish = (ok) => { if (done) return; done = true; try { socket.close(); } catch { /* ignore */ } resolve(ok); };
                socket.once('error', () => finish(false));
                socket.bind(() => {
                    try {
                        socket.setBroadcast(true);
                        socket.send(packet, 0, packet.length, 9, target, (err) => finish(!err));
                    } catch { finish(false); }
                });
                setTimeout(() => finish(false), 1500);
            });
            results.push({ target, ok: sent });
        }
        return results;
    }

    // ---------------------------------------------------------------------
    // Local interfaces
    // ---------------------------------------------------------------------
    getLocalIPs() { // Function to get local IP addressese and corresponding MAC addresses and update global variables.
        const interfaces = os.networkInterfaces(); //get the list of local interfaces
        this.localip = [];
        this.localmac = [];
        this.localsubnet = [];
        this.localipv6 = [];
        for (const name of Object.keys(interfaces)) {
            for (const iface of interfaces[name]) {
                if (iface.internal) continue;
                if (iface.family === 'IPv6') {
                    if (!/^fe80:/i.test(iface.address)) this.localipv6.push(iface.address);
                    continue;
                }
                if (iface.family !== 'IPv4') continue;
                this.localip.push(iface.address);
                this.localmac.push((iface.mac || '').toLowerCase());
                const netmaskbits = parseInt((iface.cidr || '').split('/')[1], 10) || 24;
                this.localsubnet.push(utils.int2ip((utils.ip2int(iface.address) >>> (32 - netmaskbits) << (32 - netmaskbits)) >>> 0) + '/' + netmaskbits);
            }
        }
        try {
            const { gateway } = gw.v4.sync();
            const gwint = utils.ip2int(gateway);
            for (let i = 0; i < this.localsubnet.length; i++) {
                const bits = parseInt(this.localsubnet[i].split('/')[1], 10);
                const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
                const netint = (utils.ip2int(this.localsubnet[i].split('/')[0]) & mask) >>> 0;
                if (((gwint & mask) >>> 0) === netint) {
                    this.localprimaryip = this.localip[i];
                    this.localprimarysubnet = this.localsubnet[i];
                }
            }
        } catch (error) {
            logger.error('getLocalIPs: unable to detect default gateway', error.message || error);
        }
        if (!this.localprimaryip && this.localip.length > 0) {
            this.localprimaryip = this.localip[0];
            this.localprimarysubnet = this.localsubnet[0];
        }
        logger.debug('Primary IP: ' + this.localprimaryip + ', primary subnet: ' + this.localprimarysubnet);
    }
}

export default netScanner;
