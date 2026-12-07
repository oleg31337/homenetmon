import fs from 'fs';
import path from 'path';
import appLogger from './applogger.mjs'; //logging routines
import appUtils from './apputils.mjs'; //utility functions

const logger = new appLogger();
const utils = new appUtils();

// Options that may be supplied through the environment (docker .env) instead of
// the json file. Secrets never belong in app-options.json.
const ENV_KEYS = [
    'HTTPport', 'SUBNET', 'NMAP_SPEED', 'NMAP_PORTS', 'NMAP_UDP_PORTS', 'NMAP_TIMEOUT',
    'MONITOR_INTERVAL', 'KEEP_STATS_HISTORY', 'AUTO_ARCHIVE_DAYS', 'IPV6_ENABLE',
    'SERVICE_DETECT', 'SCAN_ON_START',
    'ADMIN_PASSWORD', 'ADMIN_PASSWORD_HASH', 'SESSION_SECRET',
    'NOTIFY_WEBHOOK_URL', 'NOTIFY_ZABBIX_SERVER', 'NOTIFY_ZABBIX_HOST', 'NOTIFY_ZABBIX_KEY',
    'NOTIFY_SMTP_HOST', 'NOTIFY_SMTP_PORT', 'NOTIFY_SMTP_SECURE', 'NOTIFY_SMTP_USER',
    'NOTIFY_SMTP_PASS', 'NOTIFY_EMAIL_FROM', 'NOTIFY_EMAIL_TO',
    'NOTIFY_ON_NEW_DEVICE', 'NOTIFY_ON_HOST_DOWN', 'NOTIFY_ON_HOST_UP', 'NOTIFY_ON_NEW_PORT'
];

const NUMERIC_KEYS = [
    'HTTPport', 'NMAP_SPEED', 'NMAP_PORTS', 'NMAP_UDP_PORTS', 'NMAP_TIMEOUT', 'MONITOR_INTERVAL',
    'KEEP_STATS_HISTORY', 'AUTO_ARCHIVE_DAYS', 'IPV6_ENABLE', 'SERVICE_DETECT', 'SCAN_ON_START',
    'NOTIFY_SMTP_PORT', 'NOTIFY_SMTP_SECURE',
    'NOTIFY_ON_NEW_DEVICE', 'NOTIFY_ON_HOST_DOWN', 'NOTIFY_ON_HOST_UP', 'NOTIFY_ON_NEW_PORT'
];

class appOptions {
    #options = {}; //define internal properties
    #optionsfilelastmod = ''; //define last modification time of the options file
    #defaults = {
        HTTPport: 30450,
        APP_SESSION_SECRET: utils.randomString(40),
        SUBNET: '192.168.1.0/24',
        NMAP_SPEED: 5, // maximum speed by default
        NMAP_PORTS: 1000, // scan only 1000 popular TCP ports by default
        NMAP_UDP_PORTS: 20, // UDP scanning is very slow, so only the 20 most common UDP ports
        NMAP_TIMEOUT: 0, // hard wall clock limit per nmap run, seconds. 0 = no limit, let it finish
        NMAP_IDLE_TIMEOUT: 900, // kill nmap only when it stops producing output for this many seconds
        MIGRATION_SCAN_TIMEOUT: 1, // marks the inactivity-watchdog migration as done
        NMAP_CMD_SCAN: "/usr/bin/nmap --privileged -oX - -sS -sU --max-retries 5 --script nbstat --system-dns",
        NMAP_CMD_SWEEP: "/usr/bin/nmap --privileged -oX - -sn -PR --max-retries 2 --script nbstat --system-dns",
        NPING_CMD: "/usr/bin/nping --privileged --arp -c10 --rate=100",
        NMAP_CRON: "30 03 * * *",// default full scan schedule at 3:30am
        NMAP_CRON_ENABLE: 0, //disable scheduled scanning by default
        MONITOR_INTERVAL: 30, // how often host reachability is refreshed, seconds. 0 disables the monitor loop.
        REDIS_URL: "redis://127.0.0.1:30451", // non-standard redis port, this is for docker container to run on host network
        KEEP_STATS_HISTORY: 30, //keep 30 days of scan stats history by default
        FIRST_RUN: 1, //first run indicator, will show settings menu in browser on the first start
        // --- 2.2 ---
        SERVICE_DETECT: 0, // -sV service/version detection on open ports
        IPV6_ENABLE: 1, // enrich hosts with addresses from the IPv6 neighbour table
        AUTO_ARCHIVE_DAYS: 0, // archive hosts not seen for N days, 0 = never
        SCAN_ON_START: 0, // run a discovery scan on startup
        ADMIN_PASSWORD: '', // plaintext password, prefer ADMIN_PASSWORD_HASH
        ADMIN_PASSWORD_HASH: '', // scrypt$N$r$p$salt$hash
        SESSION_SECRET: '', // secret for signing the auth cookie
        NOTIFY_WEBHOOK_URL: '',
        NOTIFY_ZABBIX_SERVER: '',
        NOTIFY_ZABBIX_HOST: '',
        NOTIFY_ZABBIX_KEY: 'homenetmon.event',
        NOTIFY_SMTP_HOST: '',
        NOTIFY_SMTP_PORT: 587,
        NOTIFY_SMTP_SECURE: 0,
        NOTIFY_SMTP_USER: '',
        NOTIFY_SMTP_PASS: '',
        NOTIFY_EMAIL_FROM: '',
        NOTIFY_EMAIL_TO: '',
        NOTIFY_ON_NEW_DEVICE: 1,
        NOTIFY_ON_HOST_DOWN: 1,
        NOTIFY_ON_HOST_UP: 1,
        NOTIFY_ON_NEW_PORT: 1
    };

    constructor() {
        if (process.platform == 'win32') { // if we are on Windows, then omit full path as nmap is added to system path by default
            this.#defaults.NMAP_CMD_SCAN = "nmap.exe --privileged -oX - -sU -sS --max-retries 5 --script nbstat --system-dns"
            this.#defaults.NMAP_CMD_SWEEP = "nmap.exe --privileged -oX - -sn -PR --max-retries 2 --system-dns --script nbstat"
            this.#defaults.NPING_CMD = "nping.exe --privileged --arp -c10 --rate=100" //10 attempts to ARP ping
        }
        this.readOptionsFromFile();
    }

    optionsFilePath() {
        return process.env.OPTIONS_FILE || path.join(process.env.DATA_PATH || '', 'app-options.json');
    }

    get(option) {
        this.#rereadOptions(); //make sure options are in sync
        if (ENV_KEYS.includes(option) && this.envSet(option)) {
            return this.#fromEnv(option, process.env[option]);
        }
        if (typeof (this.#options[option]) != 'undefined') {
            return this.#options[option];
        }
        else {
            logger.error(`AppOptions: The option ${option} does not exist!`);
            return null;
        }
    }

    #fromEnv(option, value) {
        if (NUMERIC_KEYS.includes(option)) {
            const num = parseInt(value, 10);
            return Number.isFinite(num) ? num : this.#defaults[option];
        }
        return String(value);
    }

    envSet(name) {
        return typeof process.env[name] !== 'undefined' && process.env[name] !== '';
    }

    all() {
        this.#rereadOptions();
        return Object.assign({}, this.#options);
    }

    set(option, value) {
        this.#rereadOptions(); //make sure options are in sync
        if (Object.keys(this.#defaults).includes(option)) { // compare schema to default options
            this.#options[option] = value;
            this.writeOptionsToFile();
        } else {
            logger.error(`AppOptions: The option ${option} does not exist!`);
        }
    }

    setMany(values) {
        this.#rereadOptions();
        let changed = false;
        for (const [option, value] of Object.entries(values)) {
            if (!Object.keys(this.#defaults).includes(option)) {
                logger.error(`AppOptions: The option ${option} does not exist!`);
                continue;
            }
            this.#options[option] = value;
            changed = true;
        }
        if (changed) this.writeOptionsToFile();
    }

    // Ensure a stable session secret even on installations that never set one.
    sessionSecret() {
        if (this.envSet('SESSION_SECRET')) return process.env.SESSION_SECRET;
        const stored = this.get('SESSION_SECRET');
        if (stored) return stored;
        const secret = utils.randomString(48);
        this.set('SESSION_SECRET', secret);
        logger.log('AppOptions: generated a new SESSION_SECRET');
        return secret;
    }

    // Older versions used nmap --top-ports, which some nmap builds reject
    // outright (Alpine, used by the docker image). Replace the old default
    // sweep command with the new ARP based one, and fill in new options.
    #migrate() {
        let changed = false;
        // 2.2.3: the old fixed one-hour cap killed legitimate long scans. Scans now
        // run until nmap finishes; only a silent nmap is stopped. This has to run
        // BEFORE the defaults are filled in, otherwise NMAP_IDLE_TIMEOUT already
        // exists and the old cap looks deliberate.
        if (!this.#options.MIGRATION_SCAN_TIMEOUT) {
            if (String(this.#options.NMAP_TIMEOUT) === '3600') {
                logger.log('AppOptions: replacing the 1 hour scan cap with an inactivity watchdog (NMAP_TIMEOUT=0, NMAP_IDLE_TIMEOUT=900)');
                this.#options.NMAP_TIMEOUT = 0;
            }
            if (typeof (this.#options.NMAP_IDLE_TIMEOUT) === 'undefined') {
                this.#options.NMAP_IDLE_TIMEOUT = this.#defaults.NMAP_IDLE_TIMEOUT;
            }
            this.#options.MIGRATION_SCAN_TIMEOUT = 1;
            changed = true;
        }
        for (const key of Object.keys(this.#defaults)) {
            if (typeof (this.#options[key]) === 'undefined') {
                this.#options[key] = this.#defaults[key];
                changed = true;
            }
        }
        if (typeof (this.#options.NMAP_CMD_SWEEP) === 'string' &&
            this.#options.NMAP_CMD_SWEEP.includes('--top-ports') &&
            this.#options.NMAP_CMD_SWEEP.includes('nbstat')) {
            logger.log('AppOptions: upgrading the default discovery command to the ARP based one');
            this.#options.NMAP_CMD_SWEEP = this.#defaults.NMAP_CMD_SWEEP;
            changed = true;
        }
        if (changed) this.writeOptionsToFile();
    }

    #rereadOptions() { // re-read options file only if it is changed on disk
        if (fs.existsSync(this.optionsFilePath())) {
            const stats = fs.statSync(this.optionsFilePath());
            if (stats.mtime.getTime() != this.#optionsfilelastmod) this.readOptionsFromFile(); //re-read options file if mtime is different
        }
        else this.readOptionsFromFile(); //make sure the file is re-created by reading procedure
    }

    readOptionsFromFile() {
        try {
            if (fs.existsSync(this.optionsFilePath())) {
                const optionsData = fs.readFileSync(this.optionsFilePath());
                const stats = fs.statSync(this.optionsFilePath());
                this.#optionsfilelastmod = stats.mtime.getTime();
                //logger.debug('options mtime',stats.mtime.getTime());
                logger.debug('AppOptions: Options file found and loaded')
                this.#options = JSON.parse(optionsData);
                this.#migrate();
                return;
            } else {
                logger.debug('AppOptions: Options file not found, using defaults')
                this.#options = Object.assign({}, this.#defaults);
                this.writeOptionsToFile();
                return;
            }
        } catch (error) {
            logger.error('AppOptions: Error reading options from file:', error);
            return null;
        }
    }

    writeOptionsToFile() {
        const optionsData = JSON.stringify(this.#options, null, 2);
        try {
            fs.writeFileSync(this.optionsFilePath(), optionsData);
            const stats = fs.statSync(this.optionsFilePath());
            this.#optionsfilelastmod = stats.mtime.getTime();
        } catch (error) {
            logger.error('AppOptions: Error writing options to file:', error);
        }
    }
}

export default appOptions;
