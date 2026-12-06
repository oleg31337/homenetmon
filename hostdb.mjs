import redis from 'redis';
import appLogger from './applogger.mjs';
import appOptions from './appoptions.mjs';
import appUtils from './apputils.mjs';
const logger = new appLogger();
const options = new appOptions();
const utils = new appUtils();

class hostDB {
    #macprefix = 'hostmac:';
    #ipprefix = 'hostip:';
    #statsprefix = 'stats:';
    #histprefix = 'hosthist:';
    #redisClient = null;
    #connectPromise = null;

    constructor() {
        this.#connectPromise = this.connect();
        // never let a failed redis connection crash the app, retry instead
        this.#connectPromise.catch((error) => {
            logger.error('HostDB: initial redis connection failed', error.message || error);
        });
    }

    async connect() {
        if (this.#redisClient && this.#redisClient.isOpen) return this.#redisClient;
        const client = redis.createClient({
            url: options.get('REDIS_URL') || 'redis://localhost:6379',
            // fail fast instead of queueing commands while disconnected: a queued
            // command inside a scan pipeline could otherwise stall it forever
            disableOfflineQueue: true,
            socket: {
                connectTimeout: 5000,
                reconnectStrategy: (retries) => Math.min(200 * (retries + 1), 3000)
            }
        });
        client.on('error', (error) => logger.error('HostDB: redis error: ' + (error.message || error)));
        await client.connect();
        this.#redisClient = client;
        logger.debug('HostDB: Connected to redis successfully');
        return client;
    }

    async #db() {
        if (this.#redisClient && this.#redisClient.isOpen) return this.#redisClient;
        if (!this.#connectPromise) this.#connectPromise = this.connect();
        return this.#connectPromise;
    }

    async close() {
        try {
            if (this.#redisClient && this.#redisClient.isOpen) await this.#redisClient.quit();
            logger.debug('HostDB: Disconected from redis successfully');
            return;
        } catch (error) {
            logger.error('HostDB: Could not quit redis.', error);
            return error;
        }
    }

    async healthCheck() {
        try {
            const client = await this.#db();
            const result = await client.ping();
            return result === 'PONG';
        } catch (error) {
            logger.error('hostDB:healthCheck:', error.message || error);
            return false;
        }
    }

    // SCAN instead of KEYS so a large database does not block redis
    async #keys(pattern) {
        const client = await this.#db();
        const out = [];
        try {
            for await (const batch of client.scanIterator({ MATCH: pattern, COUNT: 500 })) {
                if (Array.isArray(batch)) out.push(...batch);
                else out.push(batch);
            }
            return out;
        } catch (error) {
            return await client.keys(pattern);
        }
    }

    #parseJSON(value, fallback) {
        if (typeof value == 'undefined' || value === null || value === '') return fallback;
        try { return JSON.parse(value); } catch { return fallback; }
    }

    #normalize(raw) {
        if (!raw || typeof raw.mac === 'undefined') return null;
        const host = Object.assign({}, raw);
        const ports = this.#parseJSON(host.ports, { tcp: {}, udp: {} });
        host.ports = {
            tcp: (ports && typeof ports.tcp === 'object' && ports.tcp) || {},
            udp: (ports && typeof ports.udp === 'object' && ports.udp) || {}
        };
        host.dnsnames = this.#parseJSON(host.dnsnames, []);
        const tags = this.#parseJSON(host.tags, null);
        if (Array.isArray(tags)) host.tags = tags.map(t => String(t).trim()).filter(Boolean);
        else host.tags = host.tags ? String(host.tags).split(',').map(t => t.trim()).filter(Boolean) : [];
        host.notes = host.notes || '';
        host.latency = parseFloat(host.latency);
        if (!Number.isFinite(host.latency)) host.latency = -1;
        host.lastseen = parseInt(host.lastseen, 10) || 0;
        host.lastscanned = parseInt(host.lastscanned, 10) || 0;
        host.firstseen = parseInt(host.firstseen, 10) || host.lastseen || 0;
        host.scanning = parseInt(host.scanning, 10) || 0;
        host.online = (host.online === undefined || host.online === null || host.online === '') ? 1 : (parseInt(host.online, 10) ? 1 : 0);
        host.archived = parseInt(host.archived, 10) ? 1 : 0;
        return host;
    }

    async getHost(addr) {
        try {
            let mac = addr;
            if (utils.validateIPaddress(addr)) mac = await this.getmac(addr);
            if (!utils.validateMac(mac)) throw new Error('invalid host address:' + addr);
            const client = await this.#db();
            const raw = await client.hGetAll(this.#macprefix + mac);
            return this.#normalize(raw);
        } catch (error) {
            logger.debug('hostDB:getHost:', error.message || error);
            return null;
        }
    }

    async countHosts() {
        try {
            return (await this.#keys(this.#macprefix + '*')).length;
        } catch (error) {
            logger.debug('hostDB:countHosts:', error.message || error);
            return 0;
        }
    }

    // One SCAN + one pipelined HGETALL per host instead of a round trip per host.
    async getAllHosts() {
        try {
            const hostkeys = await this.#keys(this.#macprefix + '*');
            if (hostkeys.length == 0) return null;
            const client = await this.#db();
            const multi = client.multi();
            for (const key of hostkeys) multi.hGetAll(key);
            const rows = await multi.exec();
            const hosts = {};
            for (const row of rows || []) {
                const host = this.#normalize(row);
                if (host && host.mac) hosts[host.mac] = host;
            }
            return hosts;
        } catch (error) {
            logger.error('hostDB:getAllHosts:', error.message || error);
            return null;
        }
    }

    #portsToArray(ports) {
        const out = { tcp: [], udp: [] };
        for (const proto of ['tcp', 'udp']) {
            out[proto] = Object.keys((ports && ports[proto]) || {}).map(Number).sort((a, b) => a - b);
        }
        return out;
    }

    #portsDiff(oldPorts, newPorts) {
        const added = [];
        for (const proto of ['tcp', 'udp']) {
            const before = new Set(Object.keys((oldPorts && oldPorts[proto]) || {}).map(String));
            for (const port of Object.keys((newPorts && newPorts[proto]) || {})) {
                if (!before.has(port)) added.push(port + '/' + proto);
            }
        }
        return added;
    }

    /**
     * Insert or update a host from a scan result. Only fields present in `host`
     * are written, so a discovery scan cannot wipe ports or names found by a
     * port scan. Returns what changed so callers can notify.
     */
    async upsertHost(mac, host, { history = true } = {}) {
        try {
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address:' + mac);
            if (typeof host !== 'object' || host === null) throw new Error('invalid host object');
            const client = await this.#db();
            const key = this.#macprefix + mac;
            const previous = this.#normalize(await client.hGetAll(key));
            const data = {};
            for (const [field, value] of Object.entries(host)) {
                if (typeof value === 'undefined' || value === null) continue;
                // 'scanning' is a UI flag owned by the app (set when a scan starts,
                // cleared when it ends). Scan results always carry scanning=0, so
                // writing them here would clear the progress indicator the moment
                // nmap reports its first host.
                if (field === 'scanning') continue;
                if (field === 'ports' || field === 'dnsnames' || field === 'tags') {
                    data[field] = JSON.stringify(value);
                } else if (field === 'scanning' || field === 'online' || field === 'archived') {
                    data[field] = value ? '1' : '0';
                } else {
                    data[field] = String(value);
                }
            }
            data.mac = mac; //make sure the mac address matches
            if (!previous) {
                data.scanning = '0';
                data.firstseen = String(Date.now());
                data.online = '1';
                if (typeof data.ports === 'undefined') data.ports = '{"tcp":{},"udp":{}}';
                if (typeof data.tags === 'undefined') data.tags = '[]';
            } else {
                if (typeof data.ipaddr === 'undefined') data.ipaddr = previous.ipaddr || '';
                if (typeof data.ports === 'undefined') data.ports = JSON.stringify(previous.ports);
                if (typeof data.dnsnames === 'undefined') data.dnsnames = JSON.stringify(previous.dnsnames);
                if (typeof data.tags === 'undefined') data.tags = JSON.stringify(previous.tags || []);
                if (typeof data.online === 'undefined') data.online = previous.online ? '1' : '0';
            }
            await client.hSet(key, data);
            if (data.ipaddr) await client.set(this.#ipprefix + data.ipaddr, mac);

            const result = { isNew: !previous, ipChanged: false, ipv6Changed: false, newPorts: [], host: null };
            if (previous) {
                result.ipChanged = Boolean(data.ipaddr && previous.ipaddr && data.ipaddr !== previous.ipaddr);
                result.ipv6Changed = Boolean(host.ipaddr6 && previous.ipaddr6 && host.ipaddr6 !== previous.ipaddr6);
                if (typeof host.ports !== 'undefined') result.newPorts = this.#portsDiff(previous.ports, host.ports);
                if (history && (result.ipChanged || result.ipv6Changed || result.newPorts.length > 0 || !previous.lastscanned)) {
                    await this.#recordHistory(mac, {
                        t: Date.now(),
                        ip: data.ipaddr || previous.ipaddr,
                        ip6: host.ipaddr6 || previous.ipaddr6 || '',
                        ports: this.#portsToArray(host.ports || previous.ports)
                    });
                }
            } else if (history) {
                await this.#recordHistory(mac, {
                    t: Date.now(),
                    ip: data.ipaddr || '',
                    ip6: host.ipaddr6 || '',
                    ports: this.#portsToArray(host.ports)
                });
            }
            result.host = this.#normalize(await client.hGetAll(key));
            return result;
        } catch (error) {
            logger.error('hostDB:upsertHost:', error.message || error, host);
            return { error: error.message || String(error) };
        }
    }

    // backward compatible wrapper
    async setHost(mac, host) {
        const result = await this.upsertHost(mac, host);
        return result.error ? new Error(result.error) : undefined;
    }

    async setAllhosts(hosts) { //set all host objects as a bundle (e.g., after full network scan)
        const summary = { newDevices: [], newPorts: [], ipChanges: [], total: 0 };
        try {
            for (const mac of Object.keys(hosts)) {
                if (!utils.validateMac(mac)) {
                    logger.debug('setAllhosts: skipping invalid MAC address: ' + mac);
                    continue;
                }
                const result = await this.upsertHost(mac, hosts[mac]);
                if (result.error) continue;
                summary.total += 1;
                if (result.isNew && result.host) summary.newDevices.push(result.host);
                if (result.newPorts.length > 0 && result.host) summary.newPorts.push({ host: result.host, ports: result.newPorts });
                if (result.ipChanged && result.host) summary.ipChanges.push(result.host);
            }
            logger.debug('hostDB:setAllhosts: All hosts are set');
            await this.rebuildARPtable();
            return summary;
        } catch (error) {
            logger.error('setAllhosts:', error);
            return { error: error.message || String(error) };
        }
    }

    /**
     * Apply a discovery sweep: refresh reachability of known hosts and insert
     * devices that were never seen before.
     */
    async applySweep(entries) {
        const summary = { seen: 0, newDevices: [], online: [] };
        try {
            const client = await this.#db();
            const now = Date.now();
            for (const entry of Object.values(entries)) {
                if (!utils.validateMac(entry.mac)) continue;
                const key = this.#macprefix + entry.mac;
                const raw = await client.hGetAll(key);
                if (!raw || Object.keys(raw).length === 0) {
                    const result = await this.upsertHost(entry.mac, {
                        ipaddr: entry.ipaddr,
                        mac: entry.mac,
                        vendor: entry.vendor || '',
                        mdnsname: entry.mdnsname || '',
                        mdnshostname: entry.mdnshostname || '',
                        latency: entry.latency,
                        lastseen: now,
                        online: 1
                    });
                    if (result.host) summary.newDevices.push(result.host);
                    continue;
                }
                const wasOffline = parseInt(raw.online, 10) === 0;
                const data = { latency: String(entry.latency), lastseen: String(now), online: '1' };
                if (entry.ipaddr) data.ipaddr = String(entry.ipaddr);
                if (entry.vendor) data.vendor = String(entry.vendor);
                if (entry.mdnsname && !raw.mdnsname) { data.mdnsname = entry.mdnsname; }
                if (entry.mdnshostname && !raw.mdnshostname) { data.mdnshostname = entry.mdnshostname; }
                await client.hSet(key, data);
                if (entry.ipaddr) await client.set(this.#ipprefix + entry.ipaddr, entry.mac);
                summary.seen += 1;
                if (wasOffline) summary.online.push(this.#normalize(Object.assign({}, raw, data)));
            }
            return summary;
        } catch (error) {
            logger.error('hostDB:applySweep:', error.message || error);
            return summary;
        }
    }

    // mark a host offline (returns true when the state actually changed)
    async markOffline(mac) {
        try {
            if (!utils.validateMac(mac)) return false;
            const client = await this.#db();
            const key = this.#macprefix + mac;
            const online = await client.hGet(key, 'online');
            if (String(online) === '0') return false;
            await client.hSet(key, 'online', '0');
            return true;
        } catch (error) {
            logger.error('hostDB:markOffline:', error.message || error);
            return false;
        }
    }

    async setFields(mac, fields) { // name, tags, notes, archived
        try {
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address: ' + mac);
            const client = await this.#db();
            const data = {};
            for (const [field, value] of Object.entries(fields)) {
                if (typeof value === 'undefined') continue;
                if (field === 'tags') data.tags = JSON.stringify(Array.isArray(value) ? value : String(value).split(',').map(t => t.trim()).filter(Boolean));
                else if (field === 'archived') data.archived = value ? '1' : '0';
                else data[field] = String(value === null ? '' : value);
            }
            if (Object.keys(data).length === 0) return;
            await client.hSet(this.#macprefix + mac, data);
            return;
        } catch (error) {
            logger.error('hostDB:setFields:', error.message || error);
            return error;
        }
    }

    async #recordHistory(mac, entry) {
        try {
            const client = await this.#db();
            const key = this.#histprefix + mac;
            await client.lPush(key, JSON.stringify(entry));
            await client.lTrim(key, 0, 99); // keep the last 100 changes
        } catch (error) {
            logger.debug('hostDB:recordHistory:', error.message || error);
        }
    }

    async getHistory(mac, limit = 50) {
        try {
            if (!utils.validateMac(mac)) return [];
            const client = await this.#db();
            const rows = await client.lRange(this.#histprefix + mac, 0, Math.max(0, limit - 1));
            return rows.map(r => { try { return JSON.parse(r); } catch { return null; } }).filter(Boolean);
        } catch (error) {
            logger.debug('hostDB:getHistory:', error.message || error);
            return [];
        }
    }

    async setparamAll(param, value) { //set one parameter of each host to a specific single value
        try {
            const hostkeys = await this.#keys(this.#macprefix + '*');
            for (const key of hostkeys) {
                const mac = key.replace(this.#macprefix, '');
                await this.set(mac, param, value);
            }
            logger.debug(`hostDB:setparamAll: All hosts '${param}' are set to '${value}'`);
            return null;
        } catch (error) {
            logger.error('hostDB:setparamAll:', error.message || error);
            return error;
        }
    }

    async del(mac) { //delete host
        try {
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address: ' + mac);
            const client = await this.#db();
            const ipaddr = await client.hGet(this.#macprefix + mac, 'ipaddr');
            if (ipaddr) await client.del(this.#ipprefix + ipaddr);
            await client.del(this.#macprefix + mac);
            await client.del(this.#histprefix + mac);
            logger.debug('hostDB:del: deleted host ' + mac);
            return;
        } catch (error) {
            logger.error('hostDB:del:', error.message || error);
            return error;
        }
    }

    async delMany(macs) {
        const deleted = [];
        for (const mac of macs) {
            const result = await this.del(mac);
            if (!(result instanceof Error)) deleted.push(mac);
        }
        return deleted;
    }

    async set(mac, param, value) { //set one host parameter
        try {
            if (typeof (mac) == 'undefined' || mac === null || typeof (param) == 'undefined' || param === null) throw new Error('Wrong parameters supplied');
            if (typeof (value) == 'undefined' || value === null) value = '';
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address: ' + mac);
            const client = await this.#db();
            if (param == 'ports' || param == 'dnsnames' || param == 'tags') value = JSON.stringify(value);
            if (param == 'mac') value = mac; //make sure the mac can't be different from host key
            if (param == 'scanning' || param == 'online' || param == 'archived') value = value ? 1 : 0;
            await client.hSet(this.#macprefix + mac, param, String(value));
            if (param == 'ipaddr' && value != '') {
                await client.set(this.#ipprefix + value, mac); //update ARP table entry on every host IP address update
            }
            return;
        } catch (error) {
            logger.error('hostDB:set:', error.message || error);
            return error;
        }
    }

    async get(mac, param) { //get one host parameter
        try {
            const host = await this.getHost(mac);
            if (!host) return null;
            const value = host[param];
            return typeof value != 'undefined' ? value : null;
        } catch (error) {
            logger.error('hostDB:get:', error.message || error);
            return null;
        }
    }

    // ARP table functions
    async rebuildARPtable() {
        try {
            await this.wipeDBarp();
            const client = await this.#db();
            const hostkeys = await this.#keys(this.#macprefix + '*');
            for (const key of hostkeys) {
                const mac = key.replace(this.#macprefix, '');
                const ipaddr = await client.hGet(key, 'ipaddr');
                if (ipaddr) await client.set(this.#ipprefix + ipaddr, mac);
            }
            logger.debug('hostDB:rebuildARPtable: ARP table is rebuilt');
            return null;
        } catch (error) {
            logger.error('hostDB:rebuildARPtable:', error.message || error);
            return error;
        }
    }

    async getmac(ip) {
        try {
            if (!utils.validateIPaddress(ip)) throw new Error('invalid IP address');
            const client = await this.#db();
            const mac = await client.get(this.#ipprefix + ip);
            if (!mac) return null;
            return mac;
        } catch (error) {
            logger.debug('hostDB:getmac:', error.message || error);
            return null;
        }
    }

    async getip(mac) {
        try {
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address');
            const client = await this.#db();
            const ipaddr = await client.hGet(this.#macprefix + mac, 'ipaddr');
            return ipaddr || null;
        } catch (error) {
            logger.debug('hostDB:getip:', error.message || error);
            return null;
        }
    }

    //stats functions
    async setStats(stats) {
        try {
            if (typeof (stats) == 'undefined' || typeof (stats.runstats) == 'undefined') throw new Error('Stats not defined!');
            const client = await this.#db();
            const statstext = JSON.stringify(stats);
            const keepdays = parseInt(options.get('KEEP_STATS_HISTORY'), 10) || 30;
            const key = this.#statsprefix + stats.runstats.time;
            await client.set(key, statstext, { EX: keepdays * 24 * 3600 }); //set to expire records
            await client.set(this.#statsprefix + 'last', statstext); //set the last value as persistent
            return;
        } catch (error) {
            logger.error('hostDB:setStats:', error.message || error);
            return error;
        }
    }

    async getlastStats() {
        try {
            const client = await this.#db();
            const statstext = await client.get(this.#statsprefix + 'last');
            return statstext ? JSON.parse(statstext) : null;
        } catch (error) {
            logger.error('hostDB:getlastStats:', error.message || error);
            return null;
        }
    }

    async getallStats() {
        try {
            const client = await this.#db();
            const allstats = [];
            const statskeys = (await this.#keys(this.#statsprefix + '*'))
                .filter(key => key !== this.#statsprefix + 'last')
                .sort((a, b) => (parseInt(a.replace(this.#statsprefix, ''), 10) || 0) - (parseInt(b.replace(this.#statsprefix, ''), 10) || 0));
            for (const key of statskeys) {
                const statstext = await client.get(key);
                if (statstext) {
                    try { allstats.push(JSON.parse(statstext)); } catch { /* ignore broken record */ }
                }
            }
            return allstats;
        } catch (error) {
            logger.error('hostDB:getallStats:', error.message || error);
            return null;
        }
    }

    //DB maintenance functions
    async syncDB() {
        try {
            const client = await this.#db();
            await client.bgSave();
        } catch (error) {
            logger.error('hostDB:syncDB:', error.message || error);
        }
    }

    async wipeDBall() { //wipe entire redis database
        try {
            logger.debug('hostDB:wipeDBall: Deleting all DB data');
            await this.wipeDBarp();
            await this.wipeDBhosts();
            await this.wipeDBstats();
            await this.#wipePrefix(this.#histprefix);
            return;
        } catch (error) {
            logger.error('hostDB:wipeDBall:', error.message || error);
        }
    }

    async #wipePrefix(prefix) {
        const client = await this.#db();
        const keys = await this.#keys(prefix + '*');
        if (keys.length > 0) await client.del(keys);
        return keys.length;
    }

    async wipeDBhosts() {
        const n = await this.#wipePrefix(this.#macprefix).catch((error) => logger.error('hostDB:wipeDBhosts:', error));
        logger.debug(`hostDB:wipeDBhosts: Hosts table cleared (${n} keys)`);
    }

    async wipeDBarp() {
        const n = await this.#wipePrefix(this.#ipprefix).catch((error) => logger.error('hostDB:wipeDBarp:', error));
        logger.debug(`hostDB:wipeDBarp: ARP table cleared (${n} keys)`);
    }

    async wipeDBstats() {
        const n = await this.#wipePrefix(this.#statsprefix).catch((error) => logger.error('hostDB:wipeDBstats:', error));
        logger.debug(`hostDB:wipeDBstats: Stats table cleared (${n} keys)`);
    }
}

export default hostDB;
