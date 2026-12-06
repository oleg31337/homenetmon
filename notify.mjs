import net from 'net';
import appOptions from './appoptions.mjs';
import appLogger from './applogger.mjs';

const options = new appOptions();
const logger = new appLogger();

/**
 * Notification fan-out: webhook, Zabbix trapper (zabbix_sender protocol) and
 * SMTP e-mail. Every channel is optional and failures never break a scan.
 */
class notifier {
    #transport = null;      // nodemailer transport (lazy)
    #transportKey = '';
    #lastSent = new Map();  // simple de-duplication per host+event

    get channels() {
        const list = [];
        if (options.get('NOTIFY_WEBHOOK_URL')) list.push('webhook');
        if (options.get('NOTIFY_ZABBIX_SERVER')) list.push('zabbix');
        if (options.get('NOTIFY_SMTP_HOST') && options.get('NOTIFY_EMAIL_TO')) list.push('email');
        return list;
    }

    get enabled() {
        return this.channels.length > 0;
    }

    eventAllowed(kind) {
        const map = {
            new_device: 'NOTIFY_ON_NEW_DEVICE',
            host_down: 'NOTIFY_ON_HOST_DOWN',
            host_up: 'NOTIFY_ON_HOST_UP',
            new_port: 'NOTIFY_ON_NEW_PORT'
        };
        const key = map[kind];
        if (!key) return true;
        return String(options.get(key)) !== '0';
    }

    /**
     * @param {{kind:string, title:string, message:string, host?:object}} event
     */
    async send(event) {
        if (!this.enabled) return;
        if (!this.eventAllowed(event.kind)) return;
        const dedupeKey = event.kind + ':' + (event.host ? event.host.mac : '') + ':' + event.message;
        if (this.#lastSent.has(dedupeKey) && Date.now() - this.#lastSent.get(dedupeKey) < 60000) return;
        this.#lastSent.set(dedupeKey, Date.now());
        const jobs = [];
        if (options.get('NOTIFY_WEBHOOK_URL')) jobs.push(this.#webhook(event));
        if (options.get('NOTIFY_ZABBIX_SERVER')) jobs.push(this.#zabbix(event));
        if (options.get('NOTIFY_SMTP_HOST') && options.get('NOTIFY_EMAIL_TO')) jobs.push(this.#email(event));
        await Promise.allSettled(jobs);
    }

    async #webhook(event) {
        const url = options.get('NOTIFY_WEBHOOK_URL');
        const payload = {
            title: event.title,
            message: event.message,
            text: event.message, // ntfy uses "message", some bridges use "text"
            event: event.kind,
            host: event.host ? {
                name: event.host.name || '',
                ip: event.host.ipaddr || '',
                mac: event.host.mac || '',
                vendor: event.host.vendor || ''
            } : undefined,
            timestamp: new Date().toISOString()
        };
        try {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 8000);
            const resp = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
                signal: controller.signal
            });
            clearTimeout(timer);
            if (!resp.ok) logger.error(`notify: webhook answered ${resp.status}`);
        } catch (error) {
            logger.error('notify: webhook failed: ' + (error.message || error));
        }
    }

    // Zabbix sender protocol: "ZBXD\x01" + 8 byte little endian length + json
    async #zabbix(event) {
        const server = options.get('NOTIFY_ZABBIX_SERVER');
        const [host, port] = String(server).split(':');
        const payload = {
            request: 'sender data',
            data: [{
                host: options.get('NOTIFY_ZABBIX_HOST') || 'homenetmon',
                key: options.get('NOTIFY_ZABBIX_KEY') || 'homenetmon.event',
                value: event.kind === 'host_down' ? 0 : 1,
                clock: Math.floor(Date.now() / 1000)
            }]
        };
        const body = Buffer.from(JSON.stringify(payload), 'utf8');
        const header = Buffer.alloc(13);
        header.write('ZBXD\x01', 0, 'binary');
        header.writeBigUInt64LE(BigInt(body.length), 5);
        await new Promise((resolve) => {
            const socket = new net.Socket();
            let finished = false;
            const finish = (error) => {
                if (finished) return;
                finished = true;
                try { socket.destroy(); } catch { /* ignore */ }
                if (error) logger.error('notify: zabbix failed: ' + error);
                resolve();
            };
            socket.setTimeout(5000, () => finish('timeout'));
            socket.on('error', (error) => finish(error.message));
            socket.connect(parseInt(port, 10) || 10051, host, () => {
                socket.write(Buffer.concat([header, body]), () => finish());
            });
        });
    }

    async #email(event) {
        try {
            await this.#ensureTransport();
            const from = options.get('NOTIFY_EMAIL_FROM') || options.get('NOTIFY_SMTP_USER') || 'homenetmon@localhost';
            const to = options.get('NOTIFY_EMAIL_TO');
            await this.#transport.sendMail({
                from,
                to,
                subject: event.title,
                text: event.message
            });
        } catch (error) {
            logger.error('notify: email failed: ' + (error.message || error));
        }
    }

    async #ensureTransport() {
        const key = [
            options.get('NOTIFY_SMTP_HOST'), options.get('NOTIFY_SMTP_PORT'),
            options.get('NOTIFY_SMTP_USER'), options.get('NOTIFY_SMTP_SECURE')
        ].join('|');
        if (this.#transport && this.#transportKey === key) return;
        let nodemailer;
        try {
            nodemailer = (await import('nodemailer')).default;
        } catch {
            throw new Error('nodemailer is not installed; run npm install');
        }
        this.#transport = nodemailer.createTransport({
            host: options.get('NOTIFY_SMTP_HOST'),
            port: parseInt(options.get('NOTIFY_SMTP_PORT'), 10) || 587,
            secure: String(options.get('NOTIFY_SMTP_SECURE')) === '1',
            auth: options.get('NOTIFY_SMTP_USER')
                ? { user: options.get('NOTIFY_SMTP_USER'), pass: options.get('NOTIFY_SMTP_PASS') }
                : undefined
        });
        this.#transportKey = key;
    }

    // convenience helpers used by the monitor
    hostDown(host) {
        const label = this.#label(host);
        return this.send({
            kind: 'host_down',
            title: `Host offline: ${label}`,
            message: `${label} (${host.ipaddr}) has not answered for a while.`,
            host
        });
    }

    hostUp(host) {
        const label = this.#label(host);
        return this.send({
            kind: 'host_up',
            title: `Host online: ${label}`,
            message: `${label} (${host.ipaddr}) is reachable again.`,
            host
        });
    }

    newDevice(host) {
        const label = this.#label(host);
        return this.send({
            kind: 'new_device',
            title: `New device: ${label}`,
            message: `${label} appeared on the network: ${host.ipaddr} ${host.mac} ${host.vendor || ''}`.trim(),
            host
        });
    }

    newPorts(host, ports) {
        const label = this.#label(host);
        return this.send({
            kind: 'new_port',
            title: `New open ports on ${label}`,
            message: `${label} (${host.ipaddr}) opened: ${ports.join(', ')}`,
            host
        });
    }

    #label(host) {
        if (!host) return 'unknown host';
        return host.name || (host.dnsnames && host.dnsnames[0]) || host.mdnsname || host.ipaddr || host.mac;
    }
}

export default notifier;
