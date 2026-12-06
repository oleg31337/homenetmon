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
        const client = redis.createClient({ url: options.get('REDIS_URL') || 'redis://localhost:6379' });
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

    // KEYS is fine for a home network sized database, but use SCAN when the
    // client supports it so a large database does not block redis.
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

    async getHost(addr) {
        try {
            let mac = addr;
            if (utils.validateIPaddress(addr)) mac = await this.getmac(addr);
            if (!utils.validateMac(mac)) throw new Error('invalid host address:' + addr);
            const client = await this.#db();
            const host = await client.hGetAll(this.#macprefix + mac);
            if (typeof host.mac != 'undefined') {
                host.ports = this.#parseJSON(host.ports, {tcp:{},udp:{}});
                host.dnsnames = this.#parseJSON(host.dnsnames, []);
                host.latency = parseFloat(host.latency);
                host.lastseen = parseInt(host.lastseen, 10) || 0;
                host.lastscanned = parseInt(host.lastscanned, 10) || 0;
                host.firstseen = parseInt(host.firstseen, 10) || host.lastseen || 0;
                host.scanning = parseInt(host.scanning, 10) || 0;
                return Object.assign({}, host);
            }
            return null;
        } catch (error) {
            logger.debug('hostDB:getHost:', error.message || error);
            return null;
        }
    }

    #parseJSON(value, fallback) {
        if (typeof value == 'undefined' || value === null || value === '') return fallback;
        try { return JSON.parse(value); } catch { return fallback; }
    }

    async getAllHosts() {
        const hosts = {};
        try {
            const hostkeys = await this.#keys(this.#macprefix + '*');
            if (hostkeys.length == 0) return null;
            for (const key of hostkeys) {
                const mac = key.replace(this.#macprefix, '');
                const host = await this.getHost(mac);
                if (host) hosts[mac] = host;
            }
            return hosts;
        } catch (error) {
            logger.error('hostDB:getHosts:', error.message || error);
            return null;
        }
    }

    // set entire host object. Only the fields that are present are written, so
    // a discovery scan can not wipe the ports and names found by a port scan.
    async setHost(mac, host) {
        try {
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address:' + mac);
            if (typeof host !== 'object' || host === null) throw new Error('invalid host object');
            const client = await this.#db();
            const key = this.#macprefix + mac;
            const data = {};
            for (const [field, value] of Object.entries(host)) {
                if (typeof value === 'undefined' || value === null) continue;
                if (field === 'ports' || field === 'dnsnames') {
                    data[field] = JSON.stringify(value);
                } else if (field === 'scanning') {
                    data[field] = value ? '1' : '0';
                } else {
                    data[field] = String(value);
                }
            }
            data.mac = mac; //make sure the mac address matches
            if (typeof data.ports === 'undefined' && typeof host.ports !== 'undefined') data.ports = '[]';
            if (typeof data.dnsnames === 'undefined' && typeof host.dnsnames !== 'undefined') data.dnsnames = '[]';
            if (typeof data.scanning === 'undefined') data.scanning = '0';
            if (host.firstseen === undefined) {
                const exists = await client.hExists(key, 'firstseen');
                if (!exists) data.firstseen = String(Date.now());
            }
            await client.hSet(key, data);
            if (typeof (data.ipaddr) != 'undefined' && data.ipaddr != '') {
                await client.set(this.#ipprefix + data.ipaddr, mac); //update ARP table entry on every host update
            }
            return;
        } catch (error) {
            logger.error('hostDB:setHost:', error.message || error, host);
            return error;
        }
    }

    async setAllhosts(hosts) { //set all host objects as a bundle (e.g., after full network scan)
        try {
            for (const mac of Object.keys(hosts)) {
                if (utils.validateMac(mac)) {
                    await this.setHost(mac, hosts[mac]);
                } else {
                    logger.debug('setAllhosts: skipping invalid MAC address: ' + mac);
                }
            }
            logger.debug('hostDB:setAllhosts: All hosts are set');
            await this.rebuildARPtable();
            return null;
        } catch (error) {
            logger.error('setAllhosts:', error);
            return error;
        }
    }

    // Update reachability data only (used by the fast periodic sweep).
    async updateReachability(entries) {
        try {
            const client = await this.#db();
            const now = Date.now();
            for (const entry of Object.values(entries)) {
                if (!utils.validateMac(entry.mac)) continue;
                const key = this.#macprefix + entry.mac;
                const exists = await client.exists(key);
                if (!exists) continue; // unknown device, a full scan will add it
                const data = { latency: String(entry.latency), lastseen: String(now) };
                if (entry.ipaddr) data.ipaddr = String(entry.ipaddr);
                await client.hSet(key, data);
                if (entry.ipaddr) await client.set(this.#ipprefix + entry.ipaddr, entry.mac);
            }
            return null;
        } catch (error) {
            logger.error('hostDB:updateReachability:', error.message || error);
            return error;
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
            logger.debug('hostDB:del: deleted host ' + mac);
            return;
        } catch (error) {
            logger.error('hostDB:del:', error.message || error);
            return error;
        }
    }

    async set(mac, param, value) { //set one host parameter
        try {
            if (typeof (mac) == 'undefined' || mac === null || typeof (param) == 'undefined' || param === null) throw new Error('Wrong parameters supplied');
            if (typeof (value) == 'undefined' || value === null) value = '';
            if (!utils.validateMac(mac)) throw new Error('invalid MAC address: ' + mac);
            const client = await this.#db();
            if (param == 'ports' || param == 'dnsnames') value = JSON.stringify(value);
            if (param == 'mac') value = mac; //make sure the mac can't be different from host key
            if (param == 'scanning') value = value ? 1 : 0; //convert true/false to 1/0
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
