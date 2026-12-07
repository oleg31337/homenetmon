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
import notifier from './notify.mjs';
import appAuth from './auth.mjs';
import monitor from './monitor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const options = new appOptions(); //define options class
const hostdb = new hostDB(); // define hosts class
const logger = new appLogger();// define logger class
const utils = new appUtils();//define utils class
const netscan = new netScanner();//define network scanning class
const notify = new notifier();
const auth = new appAuth();
const mon = new monitor({ netscan, hostdb, notifier: notify, isBusy: () => scanBusy() });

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
  hosts: 0,      // hosts stored so far
  error: ''
};
const scanSeen = new Set(); // macs found during the current scan
const bootTime = Date.now();

const nmapCron = new cron.CronJob(options.get('NMAP_CRON'), scheduledScan); //cron object

const app = express(); // initialize Express app
app.disable('x-powered-by');
app.set('trust proxy', 1); // support for the app behind reverse proxy
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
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

function cleanTags(value) {
  const list = Array.isArray(value) ? value : String(value || '').split(',');
  return list.map(t => String(t).trim().replace(/[<>\u0000-\u001f]/g, '')).filter(Boolean).slice(0, 12);
}

// Enrich a scan result with data nmap does not provide and persist it.
// Returns the notification events produced by this batch.
async function recordHosts(hosts) {
  const events = { newDevices: [], newPorts: [] };
  const neighbours = netscan.readNeighbour6();
  for (const host of hosts) {
    try {
      if (!host.mac) continue;
      if (!host.vendor) host.vendor = netscan.vendorFor(host.mac);
      if (!host.ipaddr6 && neighbours[host.mac]) host.ipaddr6 = neighbours[host.mac];
      host.online = 1; // nmap just saw it
      const result = await hostdb.upsertHost(host.mac, host);
      if (result.error) continue;
      scanSeen.add(host.mac);
      if (result.isNew && result.host) events.newDevices.push(result.host);
      if (result.newPorts && result.newPorts.length > 0 && result.host) {
        events.newPorts.push({ host: result.host, ports: result.newPorts });
      }
    } catch (error) {
      logger.error('recordHosts: ' + (error.message || error));
    }
  }
  scanState.hosts = scanSeen.size;
  return events;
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
  scanSeen.clear();
  const hostsBefore = await hostdb.countHosts();
  if (scope === 'host') {
    const mac = await hostdb.getmac(target);
    if (mac) await hostdb.set(mac, 'scanning', 1); // show progress in the UI right away
  }
  const events = { newDevices: [], newPorts: [] };
  try {
    // let a monitor sweep that is already running finish first: two nmap runs
    // on the same subnet slow each other down badly
    for (let i = 0; i < 100 && netscan.isSweeping(); i++) {
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    const results = await netscan.portScan(target, type, opts, {
      // progressive: every host is stored as soon as nmap reports it, so the UI
      // fills in during a long scan and an abort keeps what was already found
      onHosts: async (hosts) => {
        const batch = await recordHosts(hosts);
        events.newDevices.push(...batch.newDevices);
        events.newPorts.push(...batch.newPorts);
      }
    });
    const hostcount = results && results.hosts ? Object.keys(results.hosts).length : 0;
    if (hostcount > 0) {
      const batch = await recordHosts(Object.values(results.hosts));
      events.newDevices.push(...batch.newDevices);
      events.newPorts.push(...batch.newPorts);
      await hostdb.rebuildARPtable();
    }
    if (results && results.stats && results.stats.runstats) await hostdb.setStats(results.stats);
    scanState.hosts = scanSeen.size;
    logger.log(`scan finished: ${scope} ${target}, ${hostcount} hosts`);

    // notifications (never for the first scan on an empty database)
    if (hostsBefore > 0) {
      const seenIds = new Set();
      for (const host of events.newDevices) {
        if (seenIds.has(host.mac)) continue;
        seenIds.add(host.mac);
        notify.newDevice(host);
      }
      for (const change of events.newPorts) notify.newPorts(change.host, change.ports);
    }
    return hostcount;
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    if (message === 'nmap was killed') {
      logger.log(`scan aborted by user (${scanSeen.size} hosts kept)`);
    } else {
      logger.error('scan failed: ' + message);
      scanState.error = message;
    }
    return scanSeen.size;
  } finally {
    if (scope === 'host') {
      const mac = await hostdb.getmac(target);
      if (mac) await hostdb.set(mac, 'scanning', 0);
    }
    scanState.running = false;
    scanState.finished = Date.now();
  }
}

// sequential queue for "scan these hosts" requests
const queue = [];
let queueRunning = false;

async function drainQueue() {
  if (queueRunning) return;
  queueRunning = true;
  try {
    while (queue.length > 0) {
      const job = queue.shift();
      const host = await hostdb.getHost(job.mac);
      if (!host || !host.ipaddr) continue;
      await runScan(host.ipaddr, 'portscan', job.options);
    }
  } finally {
    queueRunning = false;
  }
}

function enqueueHostScans(macs, opts) {
  for (const mac of macs) queue.push({ mac, options: opts });
  drainQueue();
  return macs.length;
}

// ---------------------------------------------------------------------------
// auth endpoints (public)
// ---------------------------------------------------------------------------
app.get('/api/auth', (req, res) => auth.status(req, res));
app.post('/api/login', (req, res) => auth.login(req, res));
app.post('/api/logout', (req, res) => auth.logout(req, res));

app.use('/api', auth.middleware());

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
    const limit = mon.offlineAfterMs;
    const now = Date.now();
    const active = list.filter(h => !h.archived);
    const online = active.filter(h => h.online && now - (h.lastseen || 0) < limit).length;
    // what nmap was actually asked to do: the UI shows this so the dialog
    // parameters can be checked against the real command line
    const lastrun = netscan.lastrun || {};
    const lastparams = netscan.lastparams || {};
    const laststats = netscan.lastscan || {};
    const nmapinfo = {
      command: netscan.lastcommand || '',
      exitcode: typeof lastrun.code === 'number' ? lastrun.code : null,
      stderr: lastrun.role === 'scan' ? String(lastrun.stderr || '').slice(-600) : '',
      ports: lastparams.ports,
      udpports: lastparams.udpports,
      servicedetect: lastparams.servicedetect,
      speed: lastparams.speed,
      hosts_up: (laststats.hosts && laststats.hosts.up) || null,
      hosts_total: (laststats.hosts && laststats.hosts.total) || null,
      elapsed: laststats.runstats ? laststats.runstats.elapsed : null,
      idle: netscan.runningSince ? Math.round((Date.now() - (netscan.lastActivity || netscan.runningSince)) / 1000) : null,
      quiet: netscan.runningSince ? Math.round((Date.now() - (netscan.lastOutput || netscan.runningSince)) / 1000) : null,
      running: netscan.runningSince ? Math.round((Date.now() - netscan.runningSince) / 1000) : null,
      timeout: parseInt(options.get('NMAP_TIMEOUT'), 10) || 0,
      idletimeout: parseInt(options.get('NMAP_IDLE_TIMEOUT'), 10) || 0,
      probes: (parseInt(lastparams.ports, 10) || 0) + (parseInt(lastparams.udpports, 10) || 0) > 0 && laststats.hosts && laststats.hosts.up
        ? ((parseInt(lastparams.ports, 10) || 0) + (parseInt(lastparams.udpports, 10) || 0)) * parseInt(laststats.hosts.up, 10)
        : null
    };
    return res.json({
      scanning: scanBusy(),
      scan: Object.assign({}, scanState, { nmap: nmapinfo }),
      queue: queue.length,
      monitor: mon.state,
      hosts: { total: active.length, online, offline: active.length - online, archived: list.length - active.length },
      lastscan: await hostdb.getlastStats(),
      subnet: options.get('SUBNET'),
      localip: netscan.localprimaryip,
      localsubnet: netscan.localprimarysubnet,
      localipv6: netscan.localipv6,
      version: VERSION,
      nmapversion: await netscan.nmapVersion(),
      monitorinterval: parseInt(options.get('MONITOR_INTERVAL'), 10) || 0,
      offlineafter: limit,
      auth: { required: auth.enabled },
      notifications: notify.channels,
      now: now,
      uptime: Math.round((now - bootTime) / 1000)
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
    host.online = 1;
    await hostdb.set(host.mac, 'lastseen', host.lastseen);
    await hostdb.set(host.mac, 'online', 1);
  }
  return res.json(host);
});

app.get('/api/hosthistory', async (req, res) => {
  const mac = asString(req.query.mac);
  if (!utils.validateMac(mac)) return fail(res, 'Malformed MAC address');
  const host = await hostdb.getHost(mac);
  if (!host) return fail(res, 'No host data for ' + mac);
  const history = await hostdb.getHistory(mac, 50);
  return res.json({ host, history });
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
      await hostdb.set(mac, 'online', 1);
    }
  }
  return res.json({ msg: 'ok', latency: latency });
});

// On-demand reachability refresh. One ARP sweep on the server instead of one
// ping request per host per browser tab.
let lastSweepBy = 0;
app.post('/api/pingall', async (req, res) => {
  try {
    if (scanBusy()) return res.json({ err: ['Busy', 'A network scan is in progress'] });
    if (Date.now() - lastSweepBy < 5000) return res.json({ msg: 'throttled' });
    lastSweepBy = Date.now();
    const oldCount = await hostdb.countHosts();
    const sweep = await netscan.sweepDiscovery({ mdns: false });
    const summary = await hostdb.applySweep(sweep.hosts);
    if (oldCount > 0) for (const host of summary.newDevices) notify.newDevice(host);
    for (const host of summary.online) notify.hostUp(host);
    return res.json({ msg: 'ok', found: Object.keys(sweep.hosts).length, new: summary.newDevices.length });
  } catch (error) {
    logger.error('/api/pingall:', error);
    return fail(res, 'Unable to refresh host status');
  }
});

app.post('/api/wake', async (req, res) => {
  const mac = asString(req.body.mac);
  if (!utils.validateMac(mac)) return fail(res, 'Malformed MAC address');
  try {
    const results = await netscan.sendWol(mac);
    const sent = results.filter(r => r.ok).length;
    if (sent === 0) return fail(res, 'Unable to send the wake-on-lan packet');
    return res.json({ msg: ['Wake packet sent', `${sent} broadcast(s) sent for ${mac}`], results });
  } catch (error) {
    return fail(res, error.message || 'Wake-on-LAN failed');
  }
});

app.post('/api/hostmeta', async (req, res) => { // name, tags, notes, archived
  const mac = asString(req.body.mac);
  if (!utils.validateMac(mac)) return fail(res, 'Malformed MAC address');
  const host = await hostdb.getHost(mac);
  if (!host) return fail(res, 'No such host');
  const fields = {};
  if (typeof req.body.name !== 'undefined') {
    const name = asString(req.body.name);
    if (name.length > 64) return fail(res, 'Name is too long (64 characters max)');
    if (/[<>\u0000-\u001f]/.test(name)) return fail(res, 'Name contains invalid characters');
    fields.name = name;
  }
  if (typeof req.body.tags !== 'undefined') fields.tags = cleanTags(req.body.tags);
  if (typeof req.body.notes !== 'undefined') {
    const notes = asString(req.body.notes);
    if (notes.length > 2000) return fail(res, 'Notes are too long (2000 characters max)');
    fields.notes = notes;
  }
  if (typeof req.body.archived !== 'undefined') fields.archived = req.body.archived ? 1 : 0;
  if (Object.keys(fields).length === 0) return fail(res, 'Nothing to update');
  const result = await hostdb.setFields(mac, fields);
  if (result instanceof Error) return fail(res, 'Error saving host');
  return ok(res, 'ok', { host: await hostdb.getHost(mac) });
});

app.post('/api/netscan', async (req, res) => { // Parameters: body: {"ip": "ipaddress|subnet", "type": "portscan|discovery", "options":{speed,ports,udpports,servicedetect}}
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
  if (typeof opts.servicedetect !== 'undefined') opts.servicedetect = (opts.servicedetect === true || opts.servicedetect === 'true' || opts.servicedetect === 1) ? 1 : 0;

  const type = req.body.type === 'discovery' || opts.ports === 0 ? 'discovery' : 'portscan';
  // start the scan in the background, report progress through /api/status
  runScan(ipaddr, type, opts);
  if (type === 'discovery' || isSubnet) {
    return ok(res, ['Scan started', 'Network scan started. Hosts will appear as they are found.']);
  }
  return ok(res, ['Scan started', 'Host scan started. It will take a few moments to complete.']);
});

app.post('/api/bulkscan', async (req, res) => { // scan a list of hosts (sequentially)
  const macs = Array.isArray(req.body.macs) ? req.body.macs.filter(m => utils.validateMac(m)) : [];
  if (macs.length === 0) return fail(res, 'No valid hosts selected');
  if (scanBusy()) return res.json({ err: ['Busy', 'Another network scan is in progress'] });
  const opts = {
    speed: parseInt(req.body.speed, 10) || options.get('NMAP_SPEED'),
    ports: parseInt(req.body.ports, 10) || options.get('NMAP_PORTS'),
    udpports: Number.isFinite(parseInt(req.body.udpports, 10)) ? parseInt(req.body.udpports, 10) : 0,
    servicedetect: req.body.servicedetect ? 1 : 0
  };
  enqueueHostScans(macs, opts);
  return ok(res, ['Scan queued', `${macs.length} host(s) queued for a port scan`]);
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

app.post('/api/setname', async (req, res) => { // kept for compatibility: mac, newname
  const mac = asString(req.body.mac);
  const newname = asString(req.body.newname);
  if (!utils.validateMac(mac)) return fail(res, 'Malformed MAC address');
  if (newname.length > 64) return fail(res, 'Name is too long (64 characters max)');
  if (/[<>\u0000-\u001f]/.test(newname)) return fail(res, 'Name contains invalid characters');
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

app.post('/api/bulkdelete', async (req, res) => {
  const macs = Array.isArray(req.body.macs) ? req.body.macs.filter(m => utils.validateMac(m)) : [];
  if (macs.length === 0) return fail(res, 'No valid hosts selected');
  const deleted = await hostdb.delMany(macs);
  return ok(res, ['Deleted', `${deleted.length} host(s) removed`], { deleted });
});

app.post('/api/bulktag', async (req, res) => {
  const macs = Array.isArray(req.body.macs) ? req.body.macs.filter(m => utils.validateMac(m)) : [];
  if (macs.length === 0) return fail(res, 'No valid hosts selected');
  const tags = cleanTags(req.body.tags);
  const mode = req.body.mode === 'remove' ? 'remove' : 'add';
  for (const mac of macs) {
    const host = await hostdb.getHost(mac);
    if (!host) continue;
    let next = host.tags || [];
    if (mode === 'add') next = Array.from(new Set([...next, ...tags]));
    else next = next.filter(t => !tags.includes(t));
    await hostdb.setFields(mac, { tags: next });
  }
  return ok(res, ['Tags updated', `${macs.length} host(s) updated`]);
});

app.post('/api/bulkarchive', async (req, res) => {
  const macs = Array.isArray(req.body.macs) ? req.body.macs.filter(m => utils.validateMac(m)) : [];
  if (macs.length === 0) return fail(res, 'No valid hosts selected');
  const archived = req.body.archived ? 1 : 0;
  for (const mac of macs) await hostdb.setFields(mac, { archived });
  return ok(res, [archived ? 'Archived' : 'Restored', `${macs.length} host(s) updated`]);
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
      servicedetect: options.get('SERVICE_DETECT'),
      ipv6enable: options.get('IPV6_ENABLE'),
      autoarchive: options.get('AUTO_ARCHIVE_DAYS'),
      nmaptimeout: parseInt(options.get('NMAP_TIMEOUT'), 10) || 0,
      nmapidle: parseInt(options.get('NMAP_IDLE_TIMEOUT'), 10) || 0,
      localsubnet: netscan.localsubnet,
      localprimaryip: netscan.localprimaryip,
      localprimarysubnet: netscan.localprimarysubnet,
      localipv6: netscan.localipv6,
      firstrun: options.get('FIRST_RUN'), // let frontend know if it is a first run.
      version: VERSION,
      nmapversion: await netscan.nmapVersion(),
      auth: { required: auth.enabled, passwordFromEnv: options.envSet('ADMIN_PASSWORD_HASH') || options.envSet('ADMIN_PASSWORD') },
      notifications: notify.channels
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
    const archiveDays = parseInt(body.autoarchive, 10);
    if (!Number.isFinite(archiveDays) || archiveDays < 0 || archiveDays > 3650) throw new Error('Invalid archive period');
    // scan timeouts: 0 = unlimited. Only the idle watchdog is on by default,
    // legitimate multi-hour scans must not be cut short.
    const nmapTimeout = typeof body.nmaptimeout === 'undefined' ? (parseInt(options.get('NMAP_TIMEOUT'), 10) || 0) : parseInt(body.nmaptimeout, 10);
    if (!Number.isFinite(nmapTimeout) || nmapTimeout < 0 || nmapTimeout > 604800) throw new Error('Invalid maximum scan time');
    const nmapIdle = typeof body.nmapidle === 'undefined' ? (parseInt(options.get('NMAP_IDLE_TIMEOUT'), 10) || 0) : parseInt(body.nmapidle, 10);
    if (!Number.isFinite(nmapIdle) || nmapIdle < 0 || nmapIdle > 86400) throw new Error('Invalid hang timeout');
    const cronexpr = asString(body.cronexpr);
    try { new cron.CronTime(cronexpr); } catch (error) { throw new Error('Invalid cron expression'); }

    const cronenable = typeof body.cronenable == 'undefined' || body.cronenable === false || body.cronenable === 'false' ? 0 : 1;
    const servicedetect = (body.servicedetect === true || body.servicedetect === 'true' || body.servicedetect === 1) ? 1 : 0;
    const ipv6enable = typeof body.ipv6enable == 'undefined' ? options.get('IPV6_ENABLE') : ((body.ipv6enable === true || body.ipv6enable === 'true' || body.ipv6enable === 1) ? 1 : 0);
    options.setMany({
      SUBNET: cidr,
      NMAP_SPEED: speed,
      NMAP_PORTS: ports,
      NMAP_UDP_PORTS: udpports,
      NMAP_CRON: cronexpr,
      NMAP_CRON_ENABLE: cronenable,
      NMAP_TIMEOUT: nmapTimeout,
      NMAP_IDLE_TIMEOUT: nmapIdle,
      MONITOR_INTERVAL: monitor,
      SERVICE_DETECT: servicedetect,
      IPV6_ENABLE: ipv6enable,
      AUTO_ARCHIVE_DAYS: archiveDays
    });

    if (cronenable) { // schedule cron job
      nmapCron.setTime(new cron.CronTime(cronexpr));
      nmapCron.start();
      logger.log('Scheduling next automatic full network scan on ' + nmapCron.nextDates().toString());
    } else {
      nmapCron.stop();
      logger.log('Disabling scheduled network scan');
    }
    mon.restart();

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
    if (state instanceof Error || state.error) return fail(res, 'Error importing hosts. Check app logs.');
    return ok(res, ['Success', 'Hosts file imported successfully']);
  } catch (error) {
    logger.error('/api/importhostsjson:', error);
    return fail(res, 'Hosts file is invalid');
  }
});

// CSV import: the columns exported by the UI (IP, MAC, optional name/tags/vendor).
app.post('/api/importcsv', async (req, res) => {
  const csv = asString(req.body.csv);
  if (!csv) return fail(res, 'CSV is empty');
  try {
    const rows = utils.parseCSV(csv);
    if (rows.length < 2) return fail(res, 'CSV has no data rows');
    const header = rows[0].map(h => h.toLowerCase().replace(/\s+/g, ''));
    const col = (names) => header.findIndex(h => names.includes(h));
    const ipCol = col(['ipaddress', 'ip']);
    const macCol = col(['macaddress', 'mac']);
    const nameCol = col(['customname', 'name']);
    const tagsCol = col(['tags']);
    const vendorCol = col(['vendor']);
    if (ipCol < 0 || macCol < 0) return fail(res, 'CSV must have IP Address and MAC Address columns');
    const hosts = {};
    let skipped = 0;
    for (const row of rows.slice(1)) {
      const ipaddr = String(row[ipCol] || '').trim();
      const mac = String(row[macCol] || '').trim().toLowerCase();
      if (!utils.validateIPaddress(ipaddr) || !utils.validateMac(mac)) { skipped += 1; continue; }
      hosts[mac] = {
        ipaddr,
        mac,
        name: nameCol >= 0 ? String(row[nameCol] || '').trim() : '',
        tags: tagsCol >= 0 ? cleanTags(row[tagsCol]) : [],
        vendor: vendorCol >= 0 ? String(row[vendorCol] || '').trim() : ''
      };
    }
    if (Object.keys(hosts).length === 0) return fail(res, 'No valid rows found in the CSV');
    const state = await hostdb.setAllhosts(hosts);
    if (state instanceof Error || state.error) return fail(res, 'Error importing hosts');
    return ok(res, ['Imported', `${Object.keys(hosts).length} host(s) imported, ${skipped} row(s) skipped`]);
  } catch (error) {
    logger.error('/api/importcsv:', error);
    return fail(res, 'Unable to parse the CSV file');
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
  runScan('subnet', 'portscan', {
    ports: options.get('NMAP_PORTS'),
    udpports: options.get('NMAP_UDP_PORTS'),
    speed: options.get('NMAP_SPEED'),
    servicedetect: options.get('SERVICE_DETECT')
  });
}

async function appInit() { // main function that loads parameters and starts everything else
  logger.log('Starting homenetmon application version ' + VERSION + ' on ' + process.platform);
  logger.log('Authentication is ' + (auth.enabled ? 'ENABLED' : 'disabled'));
  if (notify.enabled) logger.log('Notifications: ' + notify.channels.join(', '));
  if (options.get('NMAP_CRON_ENABLE') == 1) {
    nmapCron.start();
    logger.log('Scheduling next automatic full network scan on ' + nmapCron.nextDates().toString());
  }
  else logger.log('Scheduled network scan is disabled');
  await hostdb.setparamAll('scanning', 0); //reset scanning status of all hosts in DB
  mon.start();
  logger.debug('Starting HTTP server on port ' + options.get('HTTPport'));
  const serverHTTP = http.createServer(app).listen(options.get('HTTPport'), (err) => {
    if (err) {
      logger.error('appInit: Error starting HTTP server', err)
      appShutdown();
      return;
    }
    logger.log('HTTP server started: http://' + (netscan.localprimaryip || 'localhost') + ':' + options.get('HTTPport') + '/');
  });
  if (String(options.get('SCAN_ON_START')) === '1') {
    setTimeout(() => { if (!scanBusy()) runScan('subnet', 'discovery', { ports: 0 }); }, 3000);
  }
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
      mon.stop();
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
