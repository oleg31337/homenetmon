import mdnsFactory from 'multicast-dns';
import appLogger from './applogger.mjs';

const logger = new appLogger();

// Service types worth asking for explicitly: many devices answer a direct PTR
// query but not the _services._dns-sd._udp.local enumeration.
const COMMON_TYPES = [
    '_http._tcp.local', '_https._tcp.local', '_ipp._tcp.local', '_printer._tcp.local',
    '_airplay._tcp.local', '_raop._tcp.local', '_googlecast._tcp.local', '_spotify-connect._tcp.local',
    '_workstation._tcp.local', '_smb._tcp.local', '_device-info._tcp.local', '_hap._tcp.local',
    '_mqtt._tcp.local', '_esphomelib._tcp.local', '_home-assistant._tcp.local', '_ssh._tcp.local',
    '_companion-link._tcp.local', '_mediaremotetv._tcp.local', '_netauth._tcp.local', '_privet._tcp.local'
];

function instanceName(fqdn) {
    const match = /^(.*)\._[^.]+\._(?:tcp|udp)\.local\.?$/i.exec(fqdn);
    if (match) return match[1];
    return String(fqdn).replace(/\.local\.?$/i, '');
}

/**
 * Browse mDNS/DNS-SD for a few seconds and return the addresses found.
 * Replaces the unmaintained dnssd2/native-mdns bindings with pure JS.
 *
 * @returns {Promise<Object>} { "<ip>": { name, host } }
 */
export default function mdnsBrowse({ iface, timeout = 3500 } = {}) {
    return new Promise((resolve) => {
        const instances = new Map();  // instance fqdn -> { name, target, port, type }
        const aliases = new Map();    // hostname -> Set of addresses
        let finished = false;
        let mdns;

        const finish = () => {
            if (finished) return;
            finished = true;
            const hosts = {};
            for (const [fqdn, info] of instances) {
                const target = (info.target || fqdn).replace(/\.$/, '');
                const addresses = aliases.get(target) || aliases.get(target.toLowerCase());
                if (!addresses) continue;
                for (const address of addresses) {
                    if (/^fe80:/i.test(address) || address === '::1') continue; // link local noise
                    if (!hosts[address]) {
                        hosts[address] = { name: info.name || instanceName(fqdn), host: target.replace(/\.local$/i, '') };
                    }
                }
            }
            try { mdns && mdns.destroy(); } catch { /* ignore */ }
            logger.debug(`mDNS scan complete. found ${Object.keys(hosts).length} addresses`);
            resolve(hosts);
        };

        try {
            // Binding to a specific interface IP prevents multicast replies from
            // being delivered; let the OS pick the interface (0.0.0.0 works).
            mdns = mdnsFactory({ interface: '0.0.0.0', reuseAddr: true, ttl: 255 });
        } catch (error) {
            logger.error('mdnsBrowse: cannot open the mDNS socket: ' + (error.message || error));
            return resolve({});
        }

        mdns.on('error', (error) => logger.debug('mdnsBrowse: ' + (error.message || error)));

        const handleRecords = (records) => {
            for (const record of records || []) {
                if (!record || !record.name) continue;
                const name = record.name;
                if (record.type === 'PTR') {
                    const target = String(record.data);
                    if (name === '_services._dns-sd._udp.local') {
                        try { mdns.query({ questions: [{ name: target, type: 'PTR' }] }); } catch { /* ignore */ }
                    } else if (/\._(tcp|udp)\.local\.?$/i.test(target)) {
                        if (!instances.has(target)) instances.set(target, { name: instanceName(target), type: name });
                        try {
                            mdns.query({ questions: [{ name: target, type: 'SRV' }] });
                            mdns.query({ questions: [{ name: target, type: 'TXT' }] });
                        } catch { /* ignore */ }
                    }
                } else if (record.type === 'SRV') {
                    const data = record.data || {};
                    const existing = instances.get(name) || { name: instanceName(name) };
                    existing.target = String(data.target || '').replace(/\.$/, '');
                    existing.port = data.port;
                    instances.set(name, existing);
                    if (existing.target) {
                        try { mdns.query({ questions: [{ name: existing.target, type: 'A' }] }); } catch { /* ignore */ }
                    }
                } else if (record.type === 'A' || record.type === 'AAAA') {
                    const addr = String(record.data);
                    const key = name.replace(/\.$/, '');
                    if (!aliases.has(key)) aliases.set(key, new Set());
                    aliases.get(key).add(addr);
                }
            }
        };

        mdns.on('response', (packet) => {
            handleRecords(packet.answers);
            handleRecords(packet.additionals);
            handleRecords(packet.authorities);
        });

        try {
            mdns.query({ questions: [{ name: '_services._dns-sd._udp.local', type: 'PTR' }] });
            for (const type of COMMON_TYPES) {
                mdns.query({ questions: [{ name: type, type: 'PTR' }] });
            }
        } catch (error) {
            logger.debug('mdnsBrowse: query failed: ' + (error.message || error));
        }

        // ask again for unresolved hosts, then finish
        setTimeout(() => {
            for (const info of instances.values()) {
                if (!info.target) continue;
                try { mdns.query({ questions: [{ name: info.target, type: 'A' }] }); } catch { /* ignore */ }
            }
        }, Math.max(200, timeout - 900));

        setTimeout(finish, timeout);
    });
}
