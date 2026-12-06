import ping from 'ping';
import gw from 'default-gateway';
import os from 'os';
import fs from 'fs';
import path from 'path';
import { exec, spawn } from 'child_process';
import { parseString } from 'xml2js';
import { createRequire } from 'module'; // only needed for dnssd2 as it is outdated
import appLogger from './applogger.mjs'; //logging class
import appOptions from './appoptions.mjs'; //options class
import appUtils from './apputils.mjs'; //utility functions

const require = createRequire(import.meta.url); // this is only used to correctly import dnssd2.
const dnssd = require('dnssd2'); // using old syntax to import dnssd2 as it is outdated
const options = new appOptions(); //define options class
const logger = new appLogger(); // define logger class
const utils = new appUtils(); //define utils class

// Locations where nmap keeps its service frequency table (used to build -p lists).
const SERVICES_FILES = [
    process.env.NMAP_SERVICES,
    '/usr/share/nmap/nmap-services',
    '/usr/local/share/nmap/nmap-services',
    '/opt/homebrew/share/nmap/nmap-services',
    path.join(path.dirname(process.execPath), 'nmap-services')
].filter(Boolean);

class netScanner {
    #nmapruntime = null;
    #sweepRuntime = null;
    #servicesDB = { tcp: {}, udp: {} }; //database of TCP/UDP services with descriptions
    #portTable = null; // [{port, freq, proto}] sorted by frequency
    lastscan = null;
    lastsweep = 0;
    localip = [];
    localmac = [];
    localsubnet = [];
    localprimaryip = '';
    localprimarysubnet = '';

    constructor() {
        this.getLocalIPs(); // populate global class properties
        try {
            this.#servicesDB = JSON.parse(fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), 'services-db.json'), 'utf8'));
        } catch (error) {
            logger.error('netScanner: unable to load services-db.json, service descriptions will be empty', error);
        }
        this.#portTable = this.#loadPortTable();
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
                logger.error(`netScanner: cannot read nmap services file ${file}`, error);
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
            logger.error(`pingHost: Error pinging ${ipaddr}`, err);
            return -1;
        }
    }

    async pingICMP(ipaddr) {
        try {
            const response = await ping.promise.probe(ipaddr, { timeout: 1, min_reply: 1 });
            if (response.alive) return parseFloat(response.max);
            return -1;
        } catch (err) {
            return -1;
        }
    }

    async pingArp(ipaddr) { // returns latency and mac address of the pinged IP in an object {latency:xxx,mac:xxx}
        return new Promise((resolve) => {
            if (typeof ipaddr == 'undefined' || !utils.validateIPaddress(ipaddr)) { // validate IP address
                logger.error('Error calling pingArp: Incorrect IP address');
                return resolve({ latency: -1, mac: null });
            }
            const npingcmd = options.get('NPING_CMD') + ' ' + ipaddr;
            exec(npingcmd, { timeout: 20000 }, (error, stdout, stderr) => {
                const regex = /RCVD \((\d+\.\d+)s\) ARP reply (?:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) is at )?(([0-9A-Fa-f]{2}[:]){5}([0-9A-Fa-f]{2}))[^\n]*/;
                if (error) {
                    logger.debug(`Ping ARP: error ${ipaddr}`, error.message);
                    return resolve({ latency: -1, mac: null });
                }
                const match = (stdout.toString()).match(regex);
                if (match) {
                    return resolve({ latency: parseFloat(match[1]), mac: match[3] });
                }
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
                const [ipaddr, hwtype, flags, mac] = f;
                if (hwtype === '0x0' || !utils.validateIPaddress(ipaddr)) continue;
                if (!utils.validateMac(mac) || mac === '00:00:00:00:00:00') continue;
                hosts[mac.toLowerCase()] = { ipaddr: ipaddr, mac: mac.toLowerCase() };
            }
        } catch (error) {
            logger.debug('readArpTable: /proc/net/arp is not available', error.message);
        }
        return hosts;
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

    #nmapRun(nmapcmd, role = 'scan') {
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

            let stdout = '';
            let stderr = '';
            let finished = false;
            const done = (fn, value) => {
                if (finished) return;
                finished = true;
                clearTimeout(timeout);
                fn(value);
            };

            const timeoutMs = (options.get('NMAP_TIMEOUT') || 3600) * 1000;
            const timeout = setTimeout(() => {
                logger.error('nmapRun: nmap execution timed out');
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
                done(reject, new Error('nmap execution timed out'));
            }, timeoutMs);

            child.stdout.on('data', (data) => {
                stdout += data;
                if (process.env.DEBUG === 'true') logger.debug(data.toString().trim());
            });

            child.stderr.on('data', (data) => {
                stderr += data;
                logger.debug('nmap: ' + data.toString().trim());
            });

            child.on('error', (error) => {
                logger.error('nmapRun: nmap execution error: ' + error.message);
                done(reject, error);
            });

            child.on('exit', (code) => {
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
                parseString(stdout, { attrkey: 'p', charkey: 't', explicitArray: true }, (err, result) => {
                    if (err) {
                        logger.error('nmapRun: Error converting nmap results to JSON: ' + err);
                        return done(reject, err);
                    }
                    logger.debug('nmapRun: nmap scan finished.');
                    done(resolve, result);
                });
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
    async portScan(ipaddr, type, opts) { //Function to perform port scanning. Parameters: ip,type('portscan'|'discovery'). Returns parsed hosts
        if (typeof (opts) == 'undefined' || opts === null) {
            opts = { speed: options.get('NMAP_SPEED'), ports: options.get('NMAP_PORTS') };
        }
        if (typeof (opts.ports) == 'undefined') opts.ports = options.get('NMAP_PORTS');
        if (typeof (opts.speed) == 'undefined') opts.speed = options.get('NMAP_SPEED');
        if (typeof (opts.udpports) == 'undefined') opts.udpports = options.get('NMAP_UDP_PORTS');

        let scanscope = 'host'; // single host scope by default
        let nmapcmd;
        let portarg = null;

        if (parseInt(opts.ports, 10) === 0) type = 'discovery';
        if (type === 'discovery') { //fast host discovery scan
            ipaddr = options.get('SUBNET');
            scanscope = 'subnet';
            nmapcmd = options.get('NMAP_CMD_SWEEP');
            logger.log('portScan: quick subnet discovery mode');
        } else {
            type = 'portscan';
            nmapcmd = options.get('NMAP_CMD_SCAN') + ' -T' + opts.speed;
            portarg = this.buildPortArgument(opts.ports, opts.udpports);
            if (portarg) nmapcmd += ' ' + portarg;
            if (parseInt(opts.udpports, 10) <= 0) nmapcmd = nmapcmd.replace(/\s-sU\b/g, '');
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

        const mdnsPromise = this.mdnsScan(4000).catch((error) => {
            logger.debug('portScan: mdns scan failed', error.message || error);
            return {};
        });
        let nmapout;
        try {
            nmapout = await this.#nmapRun(nmapcmd + ' ' + ipaddr, 'scan');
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
        this.lastscan = JSON.parse(JSON.stringify(parsedhosts.stats));
        logger.log(`portScan: scanning of ${ipaddr} is complete, ${Object.keys(parsedhosts.hosts).length} hosts found`);
        return parsedhosts;
    }

    // Fast reachability sweep. Returns hosts keyed by mac with ipaddr, mac,
    // vendor and latency. Used by /api/pingall and merged into every scan so
    // devices that answer ARP but not ICMP are still discovered.
    async sweepDiscovery() {
        if (this.isScanning()) return { hosts: {}, mdns: {} };
        const started = Date.now();
        const arp = this.readArpTable();
        const mdnsPromise = this.mdnsScan(3000).catch(() => ({}));
        let nmapHosts = [];
        try {
            const cmd = options.get('NMAP_CMD_SWEEP') + ' ' + options.get('SUBNET');
            const out = await this.#nmapRun(cmd, 'sweep');
            nmapHosts = this.#parseHostsXml(out, {}, {});
        } catch (error) {
            logger.error('sweepDiscovery: nmap sweep failed, using arp table only', error.message || error);
        }
        const mdns = await mdnsPromise;
        const hosts = {};
        for (const host of nmapHosts) {
            if (!host.mac || host.mac === 'unknown') continue;
            hosts[host.mac] = host;
        }
        for (const [mac, entry] of Object.entries(arp)) {
            if (!hosts[mac]) hosts[mac] = { ipaddr: entry.ipaddr, mac: mac, latency: -1, vendor: '' };
        }
        this.lastsweep = Date.now();
        return { hosts: hosts, mdns: mdns, elapsed: Date.now() - started };
    }

    // ---------------------------------------------------------------------
    // mDNS discovery
    // ---------------------------------------------------------------------
    async mdnsScan(scantime = 4000) {
        return new Promise((resolve) => {
            const services = [];
            const childBrowsers = [];
            let finished = false;
            const finish = () => {
                if (finished) return;
                finished = true;
                try { browser.stop(); } catch { /* ignore */ }
                for (const b of childBrowsers) { try { b.stop(); } catch { /* ignore */ } }
                const hosts = {};
                const regex_square = /\s*\[.*?\]\s*/g;
                const regex_dot = /\.$/;
                const regex_colon = /:.*/g;
                for (const service of services) {
                    if (!service || !Array.isArray(service.addresses)) continue;
                    for (const address of service.addresses) {
                        if (!utils.validateIPaddress(String(address))) continue;
                        hosts[address] = hosts[address] || {};
                        hosts[address].name = (service.name || '').replace(regex_square, '').replace(regex_colon, '').trim();
                        hosts[address].host = (service.host || '').replace(regex_dot, '').trim();
                    }
                }
                logger.debug(`mDNS scan complete. found ${Object.keys(hosts).length} hosts`);
                resolve(hosts);
            };
            let browser;
            try {
                browser = dnssd.Browser(dnssd.all(), { interface: this.localprimaryip, resolve: true })
                    .on('serviceUp', (service) => {
                        services.push(service);
                        // resolve the concrete service to get addresses
                        let sub = null;
                        try {
                            const kind = service.protocol === 'udp' ? dnssd.udp : dnssd.tcp;
                            sub = dnssd.Browser(kind(service.name), { interface: this.localprimaryip, resolve: true })
                                .on('serviceUp', (s) => services.push(s))
                                .on('error', () => { });
                            childBrowsers.push(sub);
                            sub.start();
                        } catch { /* ignore */ }
                    })
                    .on('error', (err) => {
                        logger.debug(`mdnsScan: ${err}`);
                    });
                browser.start();
            } catch (error) {
                logger.error('mdnsScan: unable to start mDNS browser', error.message || error);
                return finish();
            }
            setTimeout(finish, scantime);
        });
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

    #parseHostsXml(data, arp, mdns) {
        const hosts = [];
        const nodes = (data && data.nmaprun && data.nmaprun.host) || [];
        for (const node of nodes) {
            try {
                const ipaddr = this.#attr(node, 'ipv4') || this.#attr(node, 'ipv6');
                if (!ipaddr) continue;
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
                // nmap puts the reverse dns name into the <hostname> element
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
                    mdnsname = mdns[ipaddr].name;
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
                        ports[protocol][portid] = { name: service.name || '', desc: service.desc || '' };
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
            const hostlist = this.#parseHostsXml(data, arp, data.mdnshosts || {});

            // merge devices that only answered mDNS or ARP and are not in the nmap report
            if (data.scantype === 'discovery' && data.mdnshosts) {
                for (const [ipaddr, info] of Object.entries(data.mdnshosts)) {
                    if (hostlist.some(h => h.ipaddr === ipaddr)) continue;
                    let mac = null;
                    for (const entry of Object.values(arp)) {
                        if (entry.ipaddr === ipaddr) { mac = entry.mac; break; }
                    }
                    if (!mac) continue; // without a mac we cannot track the device
                    if (hostlist.some(h => h.mac === mac)) continue;
                    hostlist.push({
                        ipaddr: ipaddr, mac: mac, dnsnames: [], netbiosname: '',
                        mdnsname: info.name || '', mdnshostname: info.host || '', vendor: '',
                        latency: -1, lastseen: Date.now(), lastscanned: Date.now(), scanning: 0
                    });
                }
            }
            for (const host of hostlist) {
                parsedhosts.hosts[host.mac] = host;
            }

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
    // Local interfaces
    // ---------------------------------------------------------------------
    getLocalIPs() { // Function to get local IP addressese and corresponding MAC addresses and update global variables.
        const interfaces = os.networkInterfaces(); //get the list of local interfaces
        this.localip = [];
        this.localmac = [];
        this.localsubnet = [];
        for (const name of Object.keys(interfaces)) {
            for (const iface of interfaces[name]) {
                if (iface.internal || iface.family !== 'IPv4') continue;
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
