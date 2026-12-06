import appLogger from './applogger.mjs';
import appOptions from './appoptions.mjs';

const logger = new appLogger();
const options = new appOptions();

/**
 * Background reachability monitor.
 *
 * One ARP sweep per interval replaces the old "browser pings every host"
 * scheme. It also owns the host state machine here: a device that stops
 * answering is marked offline once (and only once), which is what makes
 * notifications possible without flooding.
 */
class monitor {
    #netscan = null;
    #hostdb = null;
    #notifier = null;
    #isBusy = null;
    #timer = null;
    #running = false;
    #stopped = true;
    #lastArchive = 0;
    state = { running: false, lastrun: 0, lastseen: 0, error: '', ticks: 0 };

    constructor({ netscan, hostdb, notifier, isBusy }) {
        this.#netscan = netscan;
        this.#hostdb = hostdb;
        this.#notifier = notifier;
        this.#isBusy = typeof isBusy === 'function' ? isBusy : () => netscan.isScanning();
    }

    get intervalMs() {
        const seconds = parseInt(options.get('MONITOR_INTERVAL'), 10);
        if (!Number.isFinite(seconds) || seconds <= 0) return 0;
        return Math.max(10, seconds) * 1000;
    }

    get offlineAfterMs() {
        const seconds = parseInt(options.get('MONITOR_INTERVAL'), 10) || 30;
        return Math.max(180, seconds * 4) * 1000;
    }

    start() {
        this.#stopped = false;
        if (this.#timer) clearTimeout(this.#timer);
        if (this.intervalMs === 0) {
            logger.log('monitor: disabled (MONITOR_INTERVAL=0)');
            return;
        }
        logger.log(`monitor: refreshing host state every ${this.intervalMs / 1000}s`);
        const loop = async () => {
            if (this.#stopped) return;
            try { await this.tick(); } catch (error) { logger.error('monitor: tick failed', error); }
            if (this.#stopped) return;
            this.#timer = setTimeout(loop, this.intervalMs);
        };
        this.#timer = setTimeout(loop, 2000);
    }

    restart() {
        if (this.#stopped) return;
        if (this.#timer) clearTimeout(this.#timer);
        this.start();
    }

    stop() {
        this.#stopped = true;
        if (this.#timer) clearTimeout(this.#timer);
        this.#timer = null;
    }

    async tick({ force = false } = {}) {
        if (this.#running) return null;
        // never sweep while a scan (which is itself an nmap run) is in progress:
        // two concurrent ARP sweeps make both of them several times slower
        if (!force && this.#isBusy()) return null;
        this.#running = true;
        this.state.running = true;
        const started = Date.now();
        try {
            const before = await this.#hostdb.countHosts();
            const sweep = await this.#netscan.sweepDiscovery({ mdns: false });
            const summary = await this.#hostdb.applySweep(sweep.hosts);
            const now = Date.now();

            // devices that were online but are not in this sweep and have been
            // silent for longer than the offline threshold
            const hosts = await this.#hostdb.getAllHosts() || {};
            for (const host of Object.values(hosts)) {
                if (!host.online) continue;
                if (sweep.hosts[host.mac]) continue;
                if (now - (host.lastseen || 0) < this.offlineAfterMs) continue;
                const changed = await this.#hostdb.markOffline(host.mac);
                if (changed) {
                    host.online = 0;
                    this.#notifier.hostDown(host);
                }
            }

            // notifications (never on the very first sweep, that is the bootstrap)
            if (before > 0) {
                for (const host of summary.newDevices) this.#notifier.newDevice(host);
                for (const host of summary.online) this.#notifier.hostUp(host);
            }

            this.state.lastrun = now;
            this.state.lastseen = summary.seen;
            this.state.error = '';
            this.state.ticks += 1;
            logger.debug(`monitor: sweep done in ${Date.now() - started}ms, ${summary.seen} hosts seen, ${summary.newDevices.length} new`);

            await this.#maybeArchive();
            return summary;
        } catch (error) {
            this.state.error = error.message || String(error);
            logger.error('monitor: ' + this.state.error);
            return null;
        } finally {
            this.#running = false;
            this.state.running = false;
        }
    }

    // archive hosts that have not been seen for AUTO_ARCHIVE_DAYS days
    async #maybeArchive() {
        const days = parseInt(options.get('AUTO_ARCHIVE_DAYS'), 10);
        if (!Number.isFinite(days) || days <= 0) return;
        if (Date.now() - this.#lastArchive < 6 * 3600 * 1000) return;
        this.#lastArchive = Date.now();
        const hosts = await this.#hostdb.getAllHosts() || {};
        const cutoff = Date.now() - days * 24 * 3600 * 1000;
        let archived = 0;
        for (const host of Object.values(hosts)) {
            if (host.archived) continue;
            if (host.online) continue;
            if ((host.lastseen || 0) > cutoff) continue;
            await this.#hostdb.setFields(host.mac, { archived: 1 });
            archived += 1;
        }
        if (archived > 0) logger.log(`monitor: archived ${archived} hosts not seen for ${days} days`);
    }
}

export default monitor;
