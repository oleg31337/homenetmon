import path from 'path';
import http from 'http';
import fs from 'fs';
import express from 'express';
import cron from 'cron';
import { fileURLToPath } from 'url';

import appLogger from './applogger.mjs'; //logging class
import appOptions from './appoptions.mjs'; //options class
import hostDB from './hostdb.mjs'; //host data mgmt class
import appUtils from './apputils.mjs'; //utility functions
import netScanner from './netscanner.mjs' //network scanning functions

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const options = new appOptions(); //define options class
const hostdb = new hostDB(); // define hosts class
const logger = new appLogger();// define logger class
const utils = new appUtils();//define utils class
const netscan = new netScanner();//define network scanning class

const VERSION = (() => {
  try { return JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8')).version; }
  catch { return 'unknown'; }
})();

// state of the currently running (or last) scan job, reported to the web UI
const scanState = {
  running: false,
  type: '',      // discovery | portscan
  scope: '',     // subnet | host
  target: '',
  started: 0,
  finished: 0,
  hosts: 0,
  error: ''
};

const nmapCron = new cron.CronJob(options.get('NMAP_CRON'), scheduledScan); //cron object

const app = express(); // initialize Express app
app.disable('x-powered-by');
app.set('trust proxy', 1); // support for the app behind reverse proxy
app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: true, limit: '5mb' }));
app.use('/', express.static(path.join(__dirname, 'public'), {
  etag: true,
  maxAge: 0,
  setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache')
})); // supply local public content (html,css, scripts, etc.)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
function fail(res, message, status = 200) {
  return res.status(status).json({ err: ['Error', message] });
}

function ok(res, message, extra = {}) {
  return res.json(Object.assign({ msg: message }, extra));
}

function asString(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function scanBusy() {
  return netscan.isScanning() || scanState.running;
}

async function runScan(target, type, opts) {
  const scope = (target === 'subnet' || utils.validateIPsubnet(target)) ? 'subnet' : 'host';
  scanState.running = true;
  scanState.type = type === 'discovery' ? 'discovery' : 'portscan';
  scanState.scope = scope;
  scanState.target = target;
  scanState.started = Date.now();
  scanState.finished = 0;
  scanState.error = '';
  scanState.hosts = 0;
  if (scope === 'host') {
    const mac = await hostdb.getmac(target);
    if (mac) await hostdb.set(mac, 'scanning', 1); // show progress in the UI right away
  }
  try {
    const results = await netscan.portScan(target, type, opts);
    const hostcount = results && results.hosts ? Object.keys(results.hosts).length : 0;
    scanState.hosts = hostcount;
    if (hostcount > 0) {
      await hostdb.setAllhosts(results.hosts);
      await hostdb.setStats(results.stats);
    }
    else if (results && results.stats && results.stats.runstats) {
      await hostdb.setStats(results.stats);
    }
    logger.log(`scan finished: ${scope} ${target}, ${hostcount} hosts`);
    return hostcount;
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    if (message === 'nmap was killed') {
      logger.log('scan aborted by user');
    } else {
      logger.error('scan failed: ' + message);
      scanState.error = message;
    }
    return -1;
  } finally {
    if (scope === 'host') {
      const mac = await hostdb.getmac(target);
      if (mac) await hostdb.set(mac, 'scanning', 0);
    }
    scanState.running = false;
    scanState.finished = Date.now();
  }
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------
app.get('/api/healthcheck', async (req, res) => {
  const dbup = await hostdb.healthCheck();
  if (dbup) return res.json({ msg: 'ok' });
  return res.status(500).json({ err: ['Error', 'database unavailable'] });
});

app.get('/api/status', async (req, res) => {
  try {
    const hosts = await hostdb.getAllHosts() || {};
    const list = Object.values(hosts);
    const offlineafter = Math.max(180, (parseInt(options.get('MONITOR_INTERVAL'), 10) || 30) * 4) * 1000;
    const now = Date.now();
    const online = list.filter(h => now - (h.lastseen || 0) < offlineafter).length;
    return res.json({
      scanning: scanBusy(),
      scan: scanState,
      hosts: { total: list.length, online: online, offline: list.length - online },
      lastscan: await hostdb.getlastStats(),
      subnet: options.get('SUBNET'),
      localip: netscan.localprimaryip,
      localsubnet: netscan.localprimarysubnet,
      version: VERSION,
      nmapversion: await netscan.nmapVersion(),
      monitorinterval: parseInt(options.get('MONITOR_INTERVAL'), 10) || 0,
      offlineafter: offlineafter,
      now: now,
      uptime: Math.round(process.uptime())
    });
  } catch (error) {
    logger.error('/api/status:', error);
    return fail(res, 'Unable to read application status');
  }
});

app.get('/api/hosts', async (req, res) => { // hosts plus server time
  try {
    const hosts = await hostdb.getAllHosts() || {};
    return res.json({ now: Date.now(), hosts: hosts });
  } catch (error) {
    logger.error('/api/hosts:', error);
    return fail(res, 'Unable to read hosts');
  }
});

app.get('/api/gethosts', async (req, res) => { // kept for import/export compatibility
  try {
    const hosts = await hostdb.getAllHosts();
    return res.json(hosts == null ? {} : hosts);
  } catch (error) {
    logger.error('/api/gethosts:', error);
    return fail(res, 'Unable to read hosts');
  }
});

app.get('/api/gethost', async (req, res) => { // Parameters: url query: address (ip or mac)
  const addr = asString(req.query.address);
  if (addr === '') return fail(res, 'Malformed address');
  const host = await hostdb.getHost(addr);
  if (!host) return fail(res, 'No host data for ' + addr);
  // guess a friendly name if the user never set one
  if (!host.name || host.name.trim() === '') {
    let guess = '';
    if (host.dnsnames && host.dnsnames.length > 0 && host.dnsnames[0] !== '') guess = host.dnsnames[0];
    else if ((host.netbiosname || '').trim() !== '') guess = host.netbiosname.trim();
    else if ((host.mdnsname || '').trim() !== '') guess = host.mdnsname.trim();
    else if ((host.mdnshostname || '').trim() !== '') guess = host.mdnshostname.trim();
    if (guess !== '') {
      host.name = guess;
      await hostdb.set(host.mac, 'name', guess);
    }
  }
  const latency = await netscan.pingHost(host.ipaddr);
  host.latency = latency;
  await hostdb.set(host.mac, 'latency', latency);
  if (latency >= 0) { //set last seen date if host is online
    host.lastseen = Date.now();
    await hostdb.set(host.mac, 'lastseen', host.lastseen);
  }
  return res.json(host);
});

app.post('/api/ping', async (req, res) => { // Parameters: body:{"ip":"x.x.x.x"}
  const ipaddr = asString(req.body.ip);
  if (!utils.validateIPaddress(ipaddr)) return fail(res, 'Malformed IP address');
  const latency = await netscan.pingHost(ipaddr);
  if (latency >= 0) {
    const mac = await hostdb.getmac(ipaddr);
    if (mac) {
      await hostdb.set(mac, 'lastseen', Date.now());
      await hostdb.set(mac, 'latency', latency);
    }
  }
  return res.json({ msg: 'ok', latency: latency });
});

// Fast refresh of reachability for the whole subnet. Uses one nmap ARP sweep
// plus the kernel arp table instead of pinging every host from the browser.
let lastSweepBy = 0;
app.post('/api/pingall', async (req, res) => {
  try {
    if (scanBusy()) return res.json({ err: ['Busy', 'A network scan is in progress'] });
    if (Date.now() - lastSweepBy < 5000) return res.json({ msg: 'throttled' });
    lastSweepBy = Date.now();
    const sweep = await netscan.sweepDiscovery();
    await hostdb.updateReachability(sweep.hosts);
    return res.json({ msg: 'ok', found: Object.keys(sweep.hosts).length });
  } catch (error) {
    logger.error('/api/pingall:', error);
    return fail(res, 'Unable to refresh host status');
  }
});

app.post('/api/netscan', async (req, res) => { // Parameters: body: {"ip": "ipaddress|subnet", "type": "portscan|discovery", "options":{speed,ports,udpports}}
  const ipaddr = asString(req.body.ip);
  if (ipaddr === '') return fail(res, 'Missing IP information');
  const isSubnet = ipaddr === 'subnet' || utils.validateIPsubnet(ipaddr);

  if (ipaddr === 'abort' || req.body.action === 'abort') { //abort mechanism
    if (!netscan.isScanning()) return fail(res, 'Network scan is not running');
    const state = await netscan.abortScan();
    if (state) return res.json({ msg: ['Aborted', 'Network scan was aborted'] });
    return fail(res, 'Error stopping network scan');
  }

  if (!isSubnet && !utils.validateIPaddress(ipaddr)) return fail(res, 'Malformed IP address: ' + ipaddr);
  if (scanBusy()) return res.json({ err: ['Busy', 'Another network scan is in progress.<br/>Please wait a few moments until it is done.'] });

  const opts = (typeof req.body.options == 'object' && req.body.options !== null) ? req.body.options : {};
  const speed = parseInt(opts.speed, 10);
  const ports = parseInt(opts.ports, 10);
  const udpports = parseInt(opts.udpports, 10);
  if (Number.isFinite(speed)) opts.speed = Math.min(5, Math.max(1, speed));
  else delete opts.speed;
  if (Number.isFinite(ports) && ports >= 0) opts.ports = ports;
  else delete opts.ports;
  if (Number.isFinite(udpports) && udpports >= 0) opts.udpports = udpports;

  const type = req.body.type === 'discovery' || opts.ports === 0 ? 'discovery' : 'portscan';
  // start the scan in the background, report progress through /api/status
  runScan(ipaddr, type, opts);
  if (type === 'discovery' || isSubnet) {
    return ok(res, ['Scan started', 'Network scan started. Hosts will appear as they are found.']);
  }
  return ok(res, ['Scan started', 'Host scan started. It will take a few moments to complete.']);
});

app.post('/api/abortscan', async (req, res) => {
  if (!netscan.isScanning()) return fail(res, 'Network scan is not running');
  const state = await netscan.abortScan();
  if (state) return res.json({ msg: ['Aborted', 'Network scan was aborted'] });
  return fail(res, 'Error stopping network scan');
});

app.get('/api/getnmaprun', (req, res) => { // Check nmap running endpoint
  if (!scanBusy()) return res.json({ msg: 'ok' });
  return res.json({ err: ['Busy', 'Another network scan is in progress.<br/>Please wait a few moments until it is done.'] });
});

app.get('/api/getlastscan', async (req, res) => {
  const laststats = await hostdb.getlastStats();
  if (laststats) return res.json(laststats);
  return fail(res, 'Last scan info is not available yet');
});

app.get('/api/getscanhistory', async (req, res) => {
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 30));
  const history = await hostdb.getallStats();
  if (!history) return fail(res, 'Scan history is not available');
  return res.json(history.slice(-limit));
});

app.post('/api/setname', async (req, res) => { // Rename host: mac, newname
  const mac = asString(req.body.mac);
  const newname = asString(req.body.newname);
  if (!utils.validateMac(mac)) return fail(res, 'Malformed MAC address');
  if (newname.length > 64) return fail(res, 'Name is too long (64 characters max)');
  if (/[\u0000-\u001f<>]/.test(newname)) return fail(res, 'Name contains invalid characters');
  const result = await hostdb.set(mac, 'name', newname);
  if (result instanceof Error) return fail(res, 'Error setting new name');
  return ok(res, 'ok');
});

app.post('/api/deletehost', async (req, res) => { // Delete host: mac
  const mac = asString(req.body.mac);
  if (!utils.validateMac(mac)) return fail(res, 'Malformed MAC address');
  const result = await hostdb.del(mac);
  if (result instanceof Error) return fail(res, 'Error deleting host');
  return ok(res, 'ok');
});

app.get('/api/getsettings', async (req, res) => {
  try {
    const subnet = options.get('SUBNET') || '192.168.1.0/24';
    const settings = {
      subnet: subnet.split('/')[0],
      netmask: subnet.split('/')[1] || '24',
      ports: options.get('NMAP_PORTS'),
      udpports: options.get('NMAP_UDP_PORTS'),
      speed: options.get('NMAP_SPEED'),
      cronexpr: options.get('NMAP_CRON'),
      cronenable: options.get('NMAP_CRON_ENABLE'),
      monitorinterval: options.get('MONITOR_INTERVAL'),
      localsubnet: netscan.localsubnet,
      localprimaryip: netscan.localprimaryip,
      localprimarysubnet: netscan.localprimarysubnet,
      firstrun: options.get('FIRST_RUN'), // let frontend know if it is a first run.
      version: VERSION,
      nmapversion: await netscan.nmapVersion()
    };
    return res.json(settings);
  } catch (error) {
    logger.error('/api/getsettings:', error);
    return fail(res, 'Error getting settings. Check application log');
  }
});

app.post('/api/savesettings', async (req, res) => { // Save settings endpoint
  const wantsJSON = req.is('application/json') || (req.headers.accept || '').includes('application/json');
  const respond = (status, payload) => {
    if (wantsJSON) return res.status(status === 200 ? 200 : 400).json(payload);
    return res.redirect('/');
  };
  try {
    const body = req.body || {};
    const subnetaddr = asString(body.subnet).split('/')[0];
    const netmask = asString(body.netmask);
    const cidr = subnetaddr + '/' + netmask;
    if (!utils.validateIPsubnet(cidr)) throw new Error('Invalid subnet address or netmask: ' + cidr);
    const speed = parseInt(body.speed, 10);
    if (!Number.isFinite(speed) || speed < 1 || speed > 5) throw new Error('Invalid scan speed');
    const ports = parseInt(body.ports, 10);
    if (!Number.isFinite(ports) || ports < 1 || ports > 65535) throw new Error('Invalid number of ports');
    const udpports = parseInt(body.udpports, 10);
    if (!Number.isFinite(udpports) || udpports < 0 || udpports > 65535) throw new Error('Invalid number of UDP ports');
    const monitor = parseInt(body.monitorinterval, 10);
    if (!Number.isFinite(monitor) || monitor < 0 || monitor > 3600) throw new Error('Invalid refresh interval');
    const cronexpr = asString(body.cronexpr);
    try { new cron.CronTime(cronexpr); } catch (error) { throw new Error('Invalid cron expression'); }

    const cronenable = typeof body.cronenable == 'undefined' || body.cronenable === false || body.cronenable === 'false' ? 0 : 1;
    options.setMany({
      SUBNET: cidr,
      NMAP_SPEED: speed,
      NMAP_PORTS: ports,
      NMAP_UDP_PORTS: udpports,
      NMAP_CRON: cronexpr,
      NMAP_CRON_ENABLE: cronenable,
      MONITOR_INTERVAL: monitor
    });

    if (cronenable) { // schedule cron job
      nmapCron.setTime(new cron.CronTime(cronexpr));
      nmapCron.start();
      logger.log('Scheduling next automatic full network scan on ' + nmapCron.nextDates().toString());
    } else {
      nmapCron.stop();
      logger.log('Disabling scheduled network scan');
    }

    if (typeof body.firstrun != 'undefined' && (body.firstrun == 'on' || body.firstrun === true || body.firstrun == 1)) {
      options.set('FIRST_RUN', 0); //reset first run status
      if (!scanBusy()) runScan('subnet', 'discovery', { ports: 0 });
    }
    return respond(200, { msg: ['Saved', 'Settings were saved'] });
  } catch (error) {
    logger.error('/api/savesettings:', error);
    return respond(500, { err: ['Error', error.message || 'Unable to save settings'] });
  }
});

app.post('/api/importhostsjson', async (req, res) => { // Import hosts data
  try {
    const hosts = req.body;
    if (typeof hosts !== 'object' || hosts === null || Object.keys(hosts).length === 0) return fail(res, 'Hosts file is empty');
    const clean = {};
    for (const [mac, host] of Object.entries(hosts)) {
      if (!utils.validateMac(mac)) return fail(res, 'Hosts file is invalid: bad MAC address ' + mac);
      if (typeof host !== 'object' || host === null || !host.ipaddr) return fail(res, 'Hosts file is invalid: host ' + mac + ' has no IP address');
      if (!utils.validateIPaddress(host.ipaddr)) return fail(res, 'Hosts file is invalid: bad IP address for ' + mac);
      delete host.scanning;
      clean[mac.toLowerCase()] = host;
      if (host.mac && host.mac.toLowerCase() !== mac.toLowerCase()) return fail(res, 'Hosts file is invalid: MAC mismatch for ' + mac);
    }
    logger.log('/api/importhostsjson: Importing ' + Object.keys(clean).length + ' hosts');
    const state = await hostdb.setAllhosts(clean);
    if (state instanceof Error) return fail(res, 'Error importing hosts. Check app logs.');
    return ok(res, ['Success', 'Hosts file imported successfully']);
  } catch (error) {
    logger.error('/api/importhostsjson:', error);
    return fail(res, 'Hosts file is invalid');
  }
});

app.use((req, res) => { // unknown API route
  return res.status(404).json({ err: ['Error', 'Not found'] });
});

app.use((err, req, res, next) => { // global endpoint error handler, must be last
  logger.error('express: ' + (err && err.stack ? err.stack : err));
  if (res.headersSent) return next(err);
  return res.status(500).json({ err: ['Error', 'Internal server error'] });
});

// ---------------------------------------------------------------------------
// scheduled jobs and lifecycle
// ---------------------------------------------------------------------------
function scheduledScan() { // Function to perform full subnet network scan
  if (scanBusy()) {
    logger.log('scheduledScan: another scan is running, skipping this schedule');
    return;
  }
  logger.log('scheduledScan: Starting scheduled full network scan');
  runScan('subnet', 'portscan', { ports: options.get('NMAP_PORTS'), udpports: options.get('NMAP_UDP_PORTS'), speed: options.get('NMAP_SPEED') });
}

async function appInit() { // main function that loads parameters and starts everything else
  logger.log('Starting homenetmon application version ' + VERSION + ' on ' + process.platform);
  if (options.get('NMAP_CRON_ENABLE') == 1) {
    nmapCron.start();
    logger.log('Scheduling next automatic full network scan on ' + nmapCron.nextDates().toString());
  }
  else logger.log('Scheduled network scan is disabled');
  await hostdb.setparamAll('scanning', 0); //reset scanning status of all hosts in DB
  logger.debug('Starting HTTP server on port ' + options.get('HTTPport'));
  const serverHTTP = http.createServer(app).listen(options.get('HTTPport'), (err) => {
    if (err) {
      logger.error('appInit: Error starting HTTP server', err)
      appShutdown();
      return;
    }
    logger.log('HTTP server started: http://' + (netscan.localprimaryip || 'localhost') + ':' + options.get('HTTPport') + '/');
  });
  return serverHTTP;
}

let shuttingDown = false;
function appShutdown() { //function to gracefully shutdown the app
  if (shuttingDown) return;
  shuttingDown = true;
  logger.log('Caught kill signal, terminating the app');
  const force = setTimeout(() => process.exit(0), 8000); // give the app time to terminate, then kill.
  force.unref();
  (async () => {
    try {
      if (netscan.isScanning()) await netscan.abortScan();
      nmapCron.stop();
      await hostdb.syncDB();
      await hostdb.close();
    } catch (error) {
      logger.error('appShutdown:', error);
    }
    process.exit(0);
  })();
}

process.on('SIGTERM', appShutdown); // register the shutdown function on receiving TERM signal
process.on('SIGINT', appShutdown); // register the shutdown function on receiving INT signal
process.on('unhandledRejection', (error) => {
  logger.error('unhandledRejection: ' + (error && error.stack ? error.stack : error));
});
process.on('uncaughtException', (error) => {
  logger.error('uncaughtException: ' + (error && error.stack ? error.stack : error));
});

appInit();
