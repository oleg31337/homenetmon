/*
 * homenetmon web UI
 * Vanilla JS renderer, jQuery is only used for the Semantic UI modal component.
 */
'use strict';

/* ---------------------------------------------------- saved scan parameters
 * The scan dialog remembers the last parameters per subnet, in this browser
 * only (localStorage). Switching the configured subnet keeps its own set.
 */
var SCANOPT_KEY = 'hnm.scanopts';

function scanOptsStore() {
    try { return JSON.parse(localStorage.getItem(SCANOPT_KEY) || '{}') || {}; } catch (e) { return {}; }
}

function currentSubnetKey() {
    return (S.status && (S.status.subnet || '')) || 'default';
}

function savedScanOpts() {
    return scanOptsStore()[currentSubnetKey()] || null;
}

function rememberScanOpts(mode, opts) {
    try {
        var all = scanOptsStore();
        all[currentSubnetKey()] = {
            mode: mode, speed: opts.speed, ports: opts.ports,
            udpports: opts.udpports, servicedetect: opts.servicedetect
        };
        localStorage.setItem(SCANOPT_KEY, JSON.stringify(all));
    } catch (e) { /* private mode, ignore */ }
}

var S = {
    hosts: {},          // mac -> host
    now: 0,             // server time of the last hosts fetch
    status: null,       // /api/status payload
    settings: null,     // /api/getsettings payload
    filter: localStorage.getItem('hnm.filter') || 'all',
    search: '',
    sort: JSON.parse(localStorage.getItem('hnm.sort') || '{"key":"ip","dir":1}'),
    scanning: false,
    dataSignature: '',
    editing: false,
    pendingRender: false,
    booted: false,
    lastStatusPoll: 0,
    lastSweep: 0,
    selected: new Set(),
    drawerMac: null,
    drawerHistory: null,
    auth: { required: false, authenticated: true }
};

/* ------------------------------------------------------------------ utils */
function esc(value) {
    return String(value === undefined || value === null ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function attr(value) { return esc(value); }

function ip2int(ip) {
    var d = String(ip || '').split('.');
    if (d.length !== 4) return 0;
    return (((((+d[0]) * 256) + (+d[1])) * 256) + (+d[2])) * 256 + (+d[3]);
}

function ago(ms) {
    if (!ms) return 'never';
    var s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
}

function datetime(ms) {
    if (!ms) return '—';
    return new Date(ms).toLocaleString();
}

function secondsToHms(d) {
    d = Number(d) || 0;
    var h = Math.floor(d / 3600), m = Math.floor(d % 3600 / 60), s = Math.floor(d % 60);
    var out = [];
    if (h) out.push(h + 'h');
    if (m) out.push(m + 'm');
    if (s || out.length === 0) out.push(s + 's');
    return out.join(' ');
}

function toast(message, kind) {
    var wrap = document.getElementById('toasts');
    var el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    if (Array.isArray(message)) {
        el.innerHTML = '<b>' + esc(message[0]) + '</b><span>' + esc(message[1] || '') + '</span>';
    } else {
        el.innerHTML = '<b>' + esc(message) + '</b>';
    }
    wrap.appendChild(el);
    setTimeout(function () { el.remove(); }, kind === 'error' ? 7000 : 3500);
}

function unauthorized() {
    S.auth.authenticated = false;
    document.getElementById('login').classList.remove('hidden');
    document.getElementById('loginError').textContent = 'Please sign in to continue';
}

async function api(url, options) {
    var resp = await fetch(url, options);
    if (resp.status === 401) { unauthorized(); throw new Error('Not authenticated'); }
    var text = await resp.text();
    var data;
    try { data = text ? JSON.parse(text) : {}; }
    catch (e) { throw new Error('Bad response from the server'); }
    return data;
}

function post(url, body) {
    return api(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body || {})
    });
}

function isOffline(host) {
    if (S.scanning) return false; // no fresh reachability data while a scan runs
    if (host.archived) return true;
    if (host.online === 0) return true;
    var limit = (S.status && S.status.offlineafter) ? S.status.offlineafter : 300000;
    return !host.lastseen || (Date.now() - host.lastseen) > limit;
}

/* ------------------------------------------------------------------ ports */
var WEB_PORTS = [80, 81, 443, 1880, 3000, 5000, 5001, 8000, 8008, 8009, 8080, 8081, 8088, 8090, 8123, 8443, 8888, 9000, 9090, 10080, 30450];
var RISK_PORTS = [21, 23, 139, 445, 512, 513, 514, 3389, 5900, 5901, 2375, 6379, 11211, 27017, 3306, 5432, 9200];
var DB_PORTS = [1433, 1521, 3306, 5432, 6379, 27017, 9042, 9200];

function portClass(port) {
    if (DB_PORTS.indexOf(port) >= 0) return 'db';
    if (RISK_PORTS.indexOf(port) >= 0) return 'risk';
    if (WEB_PORTS.indexOf(port) >= 0 || port === 22 || port === 53 || port === 631 || port === 9100) return 'web';
    return '';
}

function portLink(host, port, proto) {
    var scheme = '';
    if (proto !== 'tcp') return null;
    if (port === 443 || port === 8443 || port === 5001 || port === 8444) scheme = 'https';
    else if (WEB_PORTS.indexOf(port) >= 0) scheme = 'http';
    else if (port === 22) scheme = 'ssh';
    else if (port === 21) scheme = 'ftp';
    else if (port === 554 || port === 8554) scheme = 'rtsp';
    if (!scheme) return null;
    return scheme + '://' + host.ipaddr + ':' + port;
}

function serviceTitle(port, proto, svc) {
    var parts = [port + '/' + proto];
    if (svc.name) parts.push(svc.name);
    if (svc.product || svc.version) parts.push([svc.product, svc.version].filter(Boolean).join(' '));
    if (svc.desc) parts.push('— ' + svc.desc);
    return parts.join(' ');
}

function renderPorts(host) {
    var tcp = (host.ports && host.ports.tcp) || {};
    var udp = (host.ports && host.ports.udp) || {};
    var tcpPorts = Object.keys(tcp).map(Number).sort(function (a, b) { return a - b; });
    var udpPorts = Object.keys(udp).map(Number).sort(function (a, b) { return a - b; });
    if (tcpPorts.length === 0 && udpPorts.length === 0) {
        if (parseInt(host.scanning, 10) === 1) {
            return '<span class="scanning-tag"><i class="notched circle loading icon"></i>Scanning…</span>';
        }
        return host.lastscanned
            ? '<span class="noports">no open ports</span>'
            : '<span class="noports">not port scanned yet</span>';
    }
    var html = '<div class="ports">';
    var render = function (port, proto) {
        var svc = (proto === 'tcp' ? tcp[port] : udp[port]) || {};
        var title = serviceTitle(port, proto, svc);
        var cls = 'port ' + portClass(port) + (proto === 'udp' ? ' udp' : '');
        var link = portLink(host, port, proto);
        var inner = esc(port) + (proto === 'udp' ? '<span style="font-size:9px;opacity:.6">/u</span>' : '');
        if (link) return '<span class="' + cls + '" title="' + attr(title) + '"><a href="' + attr(link) + '" target="_blank" rel="noopener">' + inner + '</a></span>';
        return '<span class="' + cls + '" title="' + attr(title) + '">' + inner + '</span>';
    };
    tcpPorts.forEach(function (p) { html += render(p, 'tcp'); });
    udpPorts.forEach(function (p) { html += render(p, 'udp'); });
    html += '</div>';
    var total = tcpPorts.length + udpPorts.length;
    html += '<div class="portcount">' + total + ' open port' + (total === 1 ? '' : 's') +
        ' · last scanned ' + esc(ago(host.lastscanned)) + '</div>';
    return html;
}

function deviceIcon(host) {
    var ports = Object.keys((host.ports && host.ports.tcp) || {}).map(Number);
    var vendor = (host.vendor || '').toLowerCase();
    if (ports.indexOf(9100) >= 0 || ports.indexOf(631) >= 0 || ports.indexOf(515) >= 0) return 'print';
    if (ports.indexOf(554) >= 0 || ports.indexOf(8554) >= 0 || /hikvision|dahua|axis|reolink/.test(vendor)) return 'video camera';
    if (/synology|qnap|truenas|buffalo|western digital/.test(vendor) || (ports.indexOf(445) >= 0 && (ports.indexOf(5000) >= 0 || ports.indexOf(5001) >= 0))) return 'hdd';
    if (/ubiquiti|tp-link|netgear|asus|d-link|mikrotik|cisco|aruba|zyxel|avm/.test(vendor)) return 'wifi';
    if (ports.indexOf(8009) >= 0 || ports.indexOf(9080) >= 0 || /roku|samsung|lge|vizio|sonos/.test(vendor)) return 'tv';
    if (/apple/.test(vendor)) return 'apple';
    if (/raspberry/.test(vendor)) return 'microchip';
    if (ports.indexOf(3389) >= 0) return 'windows';
    if (ports.indexOf(22) >= 0 && ports.length <= 3) return 'terminal';
    if (ports.length >= 4) return 'server';
    if (/intel|realtek|dell|hp|lenovo|gigabyte|asustek/.test(vendor)) return 'laptop';
    return 'microchip';
}

function detectedNames(host) {
    var names = [];
    if (host.netbiosname) names.push(host.netbiosname);
    if (host.mdnsname) names.push(host.mdnsname);
    if (host.mdnshostname) names.push(host.mdnshostname);
    (host.dnsnames || []).forEach(function (n) { if (names.indexOf(n) < 0) names.push(n); });
    return names;
}

function displayName(host) {
    return (host.name || '').trim() || detectedNames(host)[0] || host.ipaddr;
}

/* ------------------------------------------------------------------ filter / sort */
function hostHaystack(host) {
    if (!host._hay) {
        var parts = [host.ipaddr, host.ipaddr6, host.mac, host.name, host.vendor, host.netbiosname, host.mdnsname, host.mdnshostname]
            .concat(host.dnsnames || []).concat(host.tags || []);
        var ports = host.ports || {};
        ['tcp', 'udp'].forEach(function (proto) {
            Object.keys(ports[proto] || {}).forEach(function (port) {
                parts.push(port);
                var svc = ports[proto][port] || {};
                if (svc.name) parts.push(svc.name);
                if (svc.product) parts.push(svc.product);
            });
        });
        host._hay = parts.filter(Boolean).join(' ').toLowerCase();
    }
    return host._hay;
}

function hostPortCount(host) {
    var p = host.ports || {};
    return Object.keys(p.tcp || {}).length + Object.keys(p.udp || {}).length;
}

function visibleHosts() {
    var list = Object.keys(S.hosts).map(function (mac) { return S.hosts[mac]; }).filter(Boolean);
    var needle = S.search.trim().toLowerCase();
    return list.filter(function (host) {
        if (S.filter === 'archived') { if (!host.archived) return false; }
        else if (host.archived) return false;
        if (S.filter === 'online' && isOffline(host)) return false;
        if (S.filter === 'offline' && !isOffline(host)) return false;
        if (S.filter === 'ports' && hostPortCount(host) === 0) return false;
        if (needle !== '') {
            // every word must match, so "192.168 ssh" works
            return needle.split(/\s+/).every(function (word) { return hostHaystack(host).indexOf(word) >= 0; });
        }
        return true;
    });
}

function sortHosts(list) {
    var key = S.sort.key, dir = S.sort.dir;
    var value = function (host) {
        switch (key) {
            case 'name': return (host.name || detectedNames(host)[0] || '').toLowerCase();
            case 'ip': return ip2int(host.ipaddr);
            case 'mac': return host.mac || '';
            case 'ports': return hostPortCount(host);
            case 'lastseen': return host.lastseen || 0;
            case 'status': return isOffline(host) ? 0 : 1;
            default: return 0;
        }
    };
    return list.sort(function (a, b) {
        var va = value(a), vb = value(b);
        if (va === '' && typeof vb === 'string') return 1;   // unnamed hosts go last
        if (vb === '' && typeof va === 'string') return -1;
        if (va < vb) return -1 * dir;
        if (va > vb) return 1 * dir;
        return ip2int(a.ipaddr) - ip2int(b.ipaddr);
    });
}

/* ------------------------------------------------------------------ render */
function render() {
    renderTopbar();
    renderTable();
    renderBulkBar();
    renderFooter();
    if (S.drawerMac) renderDrawer();
    S.dataSignature = signature();
}

function signature() {
    return JSON.stringify(Object.keys(S.hosts).sort().map(function (mac) {
        var h = S.hosts[mac];
        return [h.mac, h.ipaddr, h.ipaddr6, h.name, h.tags, h.lastseen, h.latency, h.online, h.scanning, h.archived, hostPortCount(h)];
    }));
}

function renderTopbar() {
    var st = S.status;
    var subnetLabel = document.getElementById('subnetLabel');
    if (st) subnetLabel.textContent = st.subnet || '—';
    var hosts = Object.keys(S.hosts).filter(function (mac) { return !S.hosts[mac].archived; }).length;
    var online = 0;
    Object.keys(S.hosts).forEach(function (mac) {
        if (!S.hosts[mac].archived && !isOffline(S.hosts[mac])) online++;
    });
    document.getElementById('statsBar').innerHTML =
        '<span><span class="dot"></span><b>' + online + '</b> online</span>' +
        '<span><span class="dot off"></span><b>' + (hosts - online) + '</b> offline</span>' +
        '<span><b>' + hosts + '</b> total</span>';

    var scanBtn = document.getElementById('scanBtn');
    if (S.scanning) {
        scanBtn.className = 'btn danger';
        scanBtn.innerHTML = '<i class="stop icon"></i><span>Abort scan</span>';
    } else {
        scanBtn.className = 'btn primary';
        scanBtn.innerHTML = '<i class="bolt icon"></i><span>Scan network</span>';
    }

    var banner = document.getElementById('scanBanner');
    var scanErr = (st && st.scan && st.scan.error) || '';
    if (!S.scanning && scanErr) {
        banner.classList.remove('hidden');
        banner.classList.add('failed');
        document.getElementById('scanBannerText').textContent = 'Last scan failed: ' + scanErr;
    } else if (S.scanning) {
        banner.classList.remove('failed');
        banner.classList.remove('hidden');
        var info = (st && st.scan) || {};
        var elapsed = info.started ? Math.round((Date.now() - info.started) / 1000) : 0;
        var queueInfo = (st && st.queue) ? ' · ' + st.queue + ' queued' : '';
        var target = (info.target === 'subnet' || !info.target) ? ((st && st.subnet) || 'subnet') : info.target;
        document.getElementById('scanBannerText').textContent =
            'Scanning ' + (info.scope === 'host' ? 'host ' : 'network ') + target +
            (info.type === 'discovery' ? ' (discovery)' : ' (port scan)') +
            ' · ' + (info.hosts || 0) + (info.hosts === 1 ? ' host stored' : ' hosts stored') + queueInfo + ' · ' + secondsToHms(elapsed) +
            (info.nmap && info.nmap.idle !== null && info.nmap.idle !== undefined && info.nmap.idle > 120
                ? ' · no progress for ' + secondsToHms(info.nmap.idle)
                : '');
    } else {
        banner.classList.add('hidden');
    }

    var lastScan = st && st.lastscan;
    var label = document.getElementById('lastScanLabel');
    label.dataset.action = 'scan-details';
    label.title = 'Click for scan details (parameters passed to nmap, hosts, timing)';
    if (lastScan && lastScan.runstats) {
        var scope = lastScan.scanscope === 'host' ? 'Last host scan' : 'Last scan';
        label.innerHTML = '<i class="clock outline icon"></i>' + scope + ' ' +
            esc(lastScan.runstats.startstr || '') + ' · ' +
            esc(lastScan.runstats.hosts_found !== undefined ? lastScan.runstats.hosts_found : (lastScan.hosts ? lastScan.hosts.up : '?')) +
            (String(lastScan.runstats.hosts_found === 1 ? 1 : 2) === '1' ? ' host' : ' hosts') + ' · ' +
            esc(secondsToHms(lastScan.runstats.elapsed)) +
            (lastScan.scanscope === 'host' ? '' : ' · ' + esc(lastScan.scantype === 'discovery' ? 'discovery' : 'ports'));
    } else {
        label.innerHTML = '<i class="clock outline icon"></i>No scan has been completed yet';
    }
}

function renderFooter() {
    var st = S.status || {};
    var mon = st.monitor || {};
    document.getElementById('footer').innerHTML =
        '<span>homenetmon v' + esc(st.version || '?') + '</span>' +
        (st.nmapversion ? '<span>nmap ' + esc(st.nmapversion) + '</span>' : '') +
        '<span>local ' + esc(st.localip || '?') + '</span>' +
        '<span>subnet ' + esc(st.subnet || '?') + '</span>' +
        (mon.lastrun ? '<span>monitor ' + esc(ago(mon.lastrun)) + ' · ' + esc(mon.lastseen || 0) + ' seen</span>' : '<span>monitor idle</span>') +
        (st.notifications && st.notifications.length ? '<span>notify: ' + esc(st.notifications.join(', ')) + '</span>' : '') +
        '<span>uptime ' + esc(secondsToHms(st.uptime)) + '</span>' +
        '<span style="margin-left:auto">refresh every ' + esc(st.monitorinterval || '0') + 's</span>';
}

function renderBulkBar() {
    var bar = document.getElementById('bulkBar');
    // drop selections that no longer exist
    S.selected.forEach(function (mac) { if (!S.hosts[mac]) S.selected.delete(mac); });
    if (S.selected.size === 0) { bar.classList.add('hidden'); return; }
    bar.classList.remove('hidden');
    var total = Object.keys(S.hosts).length;
    var count = document.getElementById('bulkCount');
    count.textContent = S.selected.size + ' of ' + total + ' selected';
    var all = document.getElementById('bulkSelectAll');
    if (all) all.style.display = (S.selected.size >= total) ? 'none' : '';
    syncSelectAll();
}

function renderTable() {
    if (S.editing) { S.pendingRender = true; return; }
    var wrap = document.querySelector('.tablewrap');
    var list = sortHosts(visibleHosts());

    if (Object.keys(S.hosts).length === 0) {
        wrap.innerHTML = '<div class="empty">' +
            '<i class="search icon big"></i>' +
            '<h3>No hosts discovered yet</h3>' +
            '<p>Run a network scan to discover devices on ' + esc((S.status && S.status.subnet) || 'your network') + '.</p>' +
            '<button class="btn primary" data-action="scan-dialog"><i class="bolt icon"></i>Scan network</button>' +
            '</div>';
        return;
    }
    if (list.length === 0) {
        wrap.innerHTML = '<div class="empty"><i class="filter icon big"></i><h3>Nothing matches this filter</h3>' +
            '<p>Try a different search term or reset the filters.</p>' +
            '<button class="btn" data-action="clear-filters">Clear filters</button></div>';
        return;
    }

    var cols = [
        { key: null, label: '', cls: 'nosort col-check' },
        { key: 'status', label: '', cls: 'nosort col-status' },
        { key: 'name', label: 'Host', cls: '' },
        { key: 'ip', label: 'IP address', cls: '' },
        { key: 'mac', label: 'MAC / vendor', cls: 'col-mac' },
        { key: 'ports', label: 'Open ports', cls: '' },
        { key: 'lastseen', label: 'Last seen', cls: 'col-seen' },
        { key: null, label: '', cls: 'nosort' }
    ];
    var html = '<table class="hosts"><thead><tr>';
    cols.forEach(function (col) {
        var sorted = col.key && S.sort.key === col.key;
        if (col.cls === 'nosort col-check') {
            // select-all: ticks every host currently listed (filter applied)
            html += '<th class="' + col.cls + '"><input type="checkbox" data-action="select-all" ' +
                'aria-label="Select all hosts" title="Select all hosts shown"></th>';
            return;
        }
        html += '<th class="' + col.cls + (sorted ? ' sorted' : '') + '"' +
            (col.key ? ' data-action="sort" data-key="' + col.key + '"' : '') + '>' +
            esc(col.label) +
            (col.key ? ' <i class="sorticon ' + (sorted ? (S.sort.dir === 1 ? 'sort up' : 'sort down') : 'sort') + ' icon"></i>' : '') +
            '</th>';
    });
    html += '</tr></thead><tbody>';
    list.forEach(function (host) { html += rowHtml(host); });
    html += '</tbody></table>';
    wrap.innerHTML = html;
    syncSelectAll(list);
}

/* Keep the header checkbox in step with the current selection. */
function syncSelectAll(list) {
    var box = document.querySelector('th.col-check input[data-action="select-all"]');
    if (!box) return;
    var hosts = list || visibleHosts();
    var picked = hosts.filter(function (h) { return S.selected.has(h.mac); }).length;
    box.checked = hosts.length > 0 && picked === hosts.length;
    box.indeterminate = picked > 0 && picked < hosts.length;
    box.disabled = hosts.length === 0;
    var total = Object.keys(S.hosts).length;
    box.title = picked === hosts.length && hosts.length > 0
        ? 'Deselect all'
        : 'Select all ' + hosts.length + ' host' + (hosts.length === 1 ? '' : 's') + ' shown' +
          (hosts.length < total ? ' (' + total + ' in total)' : '');
}

function rowHtml(host) {
    var offline = isOffline(host);
    var latency = parseFloat(host.latency);
    var latClass = (!isFinite(latency) || latency < 0) ? 'bad' : (latency < 20 ? 'good' : (latency < 80 ? 'mid' : 'bad'));
    var latText = (!isFinite(latency) || latency < 0) ? 'unreachable' : latency.toFixed(1) + ' ms';
    var names = detectedNames(host);
    var suggested = names.length > 0 ? names[0] : '';
    var name = (host.name || '').trim();
    var otherNames = name === '' ? names.slice(1) : names.filter(function (n) { return n !== name; });
    var dotClass = host.archived ? 'off' : (offline ? 'off' : (latency < 0 ? 'warn' : ''));
    var seenFresh = (Date.now() - (host.lastseen || 0)) < 120000;
    var selected = S.selected.has(host.mac);
    var isScanning = parseInt(host.scanning, 10) === 1;

    var out = '<tr class="' + (offline ? 'offline ' : '') + (isScanning ? 'scanning ' : '') + (selected ? 'selected' : '') + '" data-mac="' + attr(host.mac) + '">';
    out += '<td class="col-check"><input type="checkbox" data-action="select" ' + (selected ? 'checked' : '') + ' aria-label="Select host"></td>';
    out += '<td class="col-status"><span class="statusdot ' + dotClass + '" title="' +
        attr(host.archived ? 'Archived' : (offline ? 'Offline, last seen ' + ago(host.lastseen) : 'Online, ' + latText)) + '"></span></td>';

    out += '<td><div class="hostcell"><i class="' + attr(deviceIcon(host)) + ' icon devicon"></i><div style="min-width:0">' +
        '<div class="namerow"><input class="nameinput" data-mac="' + attr(host.mac) + '" data-original="' + attr(name) + '" value="' + attr(name) + '" placeholder="' + attr(suggested || 'unnamed device') + '" spellcheck="false" title="Click to rename, press Enter to save">' +
        (isScanning ? '<span class="scanning-tag" title="Port scan in progress"><i class="notched circle loading icon"></i>Scanning…</span>' : '') + '</div>';
    if (otherNames.length > 0) {
        out += '<div class="detected">' + otherNames.map(function (n) { return esc(n); }).join(' · ') + '</div>';
    }
    if (host.tags && host.tags.length > 0) {
        out += '<div class="tags">' + host.tags.map(function (t) {
            return '<span class="tagchip" data-action="filter-tag" data-tag="' + attr(t) + '">' + esc(t) + '</span>';
        }).join('') + '</div>';
    }
    out += '</div></div></td>';

    out += '<td><div class="ipcell"><span class="mono">' + esc(host.ipaddr) + '</span></div>' +
        (host.ipaddr6 ? '<div class="mono" style="color:#6f8299;font-size:11px">' + esc(host.ipaddr6) + '</div>' : '') +
        '<div class="lat ' + latClass + '">' + esc(latText) + (offline ? '' : ' · ' + esc(ago(host.lastseen))) + '</div></td>';

    out += '<td class="col-mac"><span class="mono">' + esc(host.mac) + '</span>' +
        (host.vendor ? '<div class="vendor">' + esc(host.vendor) + '</div>' : '') + '</td>';

    out += '<td>' + renderPorts(host) + '</td>';

    out += '<td class="col-seen"><span class="ago' + (seenFresh ? ' fresh' : '') + '" title="First seen ' + attr(datetime(host.firstseen)) + '">' +
        esc(ago(host.lastseen)) + '</span></td>';

    out += '<td><div class="rowactions">' +
        '<button title="Details" data-action="details"><i class="info circle icon"></i></button>' +
        '<button title="Wake on LAN" data-action="wake"><i class="plug icon"></i></button>' +
        '<button title="Scan this host" data-action="scan-host"><i class="sync alternate icon"></i></button>' +
        '<button title="Ping" data-action="ping"><i class="heartbeat icon"></i></button>' +
        '<button class="del" title="Delete host" data-action="delete"><i class="trash alternate icon"></i></button>' +
        '</div></td>';
    out += '</tr>';
    return out;
}

/* ------------------------------------------------------------------ drawer */
async function openDrawer(mac) {
    S.drawerMac = mac;
    S.drawerHistory = null;
    renderDrawer();
    try {
        var data = await api('/api/hosthistory?mac=' + encodeURIComponent(mac));
        if (data.err) throw new Error((data.err[1] || 'unable to load'));
        if (data.host && S.hosts[mac]) {
            Object.assign(S.hosts[mac], data.host);
            delete S.hosts[mac]._hay;
        }
        S.drawerHistory = data.history || [];
    } catch (error) {
        S.drawerHistory = [];
    }
    renderDrawer();
}

function closeDrawer() {
    S.drawerMac = null;
    S.drawerHistory = null;
    document.getElementById('drawer').classList.add('hidden');
}

function renderDrawer() {
    var drawer = document.getElementById('drawer');
    var host = S.hosts[S.drawerMac];
    if (!host) { closeDrawer(); return; }
    var offline = isOffline(host);
    var latency = parseFloat(host.latency);
    var ports = host.ports || { tcp: {}, udp: {} };
    var tcp = Object.keys(ports.tcp || {}).map(Number).sort(function (a, b) { return a - b; });
    var udp = Object.keys(ports.udp || {}).map(Number).sort(function (a, b) { return a - b; });

    var scanningNow = parseInt(host.scanning, 10) === 1;
    var html = '<div class="drawer-head">' +
        '<div><h3>' + esc(displayName(host)) + '</h3>' +
        '<div class="sub">' + esc(host.ipaddr) + ' · ' + esc(host.mac) + '</div></div>' +
        '<button class="drawer-close" data-action="drawer-close" title="Close">&times;</button></div>' +
        '<div class="drawer-body">';

    html += '<div class="drawer-section"><h4>Status</h4>' +
        (scanningNow ? '<div class="scanning-tag" style="margin-bottom:8px"><i class="notched circle loading icon"></i>Port scan in progress…</div>' : '') +
        '<div class="kv">' +
        '<span>State</span><b>' + (scanningNow ? 'scanning' : (host.archived ? 'archived' : (offline ? 'offline' : 'online'))) + '</b>' +
        '<span>Latency</span><b>' + (isFinite(latency) && latency >= 0 ? latency.toFixed(1) + ' ms' : 'unreachable') + '</b>' +
        '<span>Last seen</span><b>' + esc(datetime(host.lastseen)) + '</b>' +
        '<span>First seen</span><b>' + esc(datetime(host.firstseen)) + '</b>' +
        '<span>Last scan</span><b>' + esc(datetime(host.lastscanned)) + '</b>' +
        '<span>Vendor</span><b>' + esc(host.vendor || 'unknown') + '</b>' +
        (host.ipaddr6 ? '<span>IPv6</span><b class="mono">' + esc(host.ipaddr6) + '</b>' : '') +
        '<span>Names</span><b>' + esc(detectedNames(host).join(', ') || '—') + '</b>' +
        '</div></div>';

    html += '<div class="drawer-section"><h4>Ports (' + (tcp.length + udp.length) + ')</h4>';
    if (tcp.length + udp.length === 0) {
        html += '<div class="noports">no open ports recorded</div>';
    } else {
        html += '<div class="ports">';
        tcp.forEach(function (port) {
            var svc = ports.tcp[port] || {};
            html += '<span class="port ' + portClass(port) + '" title="' + attr(serviceTitle(port, 'tcp', svc)) + '">' + port + '</span>';
        });
        udp.forEach(function (port) {
            var svc = ports.udp[port] || {};
            html += '<span class="port udp" title="' + attr(serviceTitle(port, 'udp', svc)) + '">' + port + '<span style="font-size:9px;opacity:.6">/u</span></span>';
        });
        html += '</div>';
        var described = tcp.map(function (p) { var s = ports.tcp[p] || {}; return s.product ? p + ': ' + [s.product, s.version].filter(Boolean).join(' ') : null; }).filter(Boolean);
        if (described.length > 0) html += '<div class="portfoot">' + described.map(esc).join('<br>') + '</div>';
    }
    html += '</div>';

    html += '<div class="drawer-section"><h4>Tags</h4>' +
        '<input type="text" id="drawerTags" value="' + attr((host.tags || []).join(', ')) + '" placeholder="comma separated, e.g. iot, trusted">' +
        '<div class="drawer-actions"><button class="btn small" data-action="save-tags">Save tags</button></div></div>';

    html += '<div class="drawer-section"><h4>Notes</h4>' +
        '<textarea id="drawerNotes" placeholder="Anything worth remembering about this device…">' + esc(host.notes || '') + '</textarea>' +
        '<div class="drawer-actions"><button class="btn small" data-action="save-notes">Save notes</button></div></div>';

    html += '<div class="drawer-section"><h4>Changes</h4>';
    if (S.drawerHistory === null) {
        html += '<div class="noports">loading…</div>';
    } else if (!S.drawerHistory.length) {
        html += '<div class="noports">no changes recorded yet</div>';
    } else {
        html += '<div class="hist">';
        S.drawerHistory.slice(0, 12).forEach(function (entry) {
            var label = entry.ip + (entry.ip6 ? ' · ' + entry.ip6 : '');
            var portCount = ((entry.ports && entry.ports.tcp) || []).length + ((entry.ports && entry.ports.udp) || []).length;
            html += '<div><b>' + esc(datetime(entry.t)) + '</b> — ' + esc(label) + ', ' + portCount + ' ports</div>';
        });
        html += '</div>';
    }
    html += '</div>';

    html += '<div class="drawer-actions">' +
        '<button class="btn" data-action="wake"><i class="plug icon"></i>Wake on LAN</button>' +
        '<button class="btn" data-action="scan-host"><i class="sync alternate icon"></i>Scan ports</button>' +
        '<button class="btn" data-action="' + (host.archived ? 'unarchive' : 'archive') + '"><i class="archive icon"></i>' + (host.archived ? 'Restore' : 'Archive') + '</button>' +
        '<button class="btn danger" data-action="delete"><i class="trash alternate icon"></i>Delete</button>' +
        '</div>';

    html += '</div>';
    drawer.innerHTML = html;
    drawer.classList.remove('hidden');
}

/* ------------------------------------------------------------------ data loading */
async function loadHosts() {
    try {
        var data = await api('/api/hosts');
        S.hosts = data.hosts || {};
        S.now = data.now || Date.now();
        Object.keys(S.hosts).forEach(function (mac) { if (S.hosts[mac]) delete S.hosts[mac]._hay; });
        render();
    } catch (error) {
        if (!/Not authenticated/.test(error.message)) toast(['Cannot reach the application', error.message || ''], 'error');
    }
}

async function loadStatus() {
    try {
        S.status = await api('/api/status');
        S.scanning = !!S.status.scanning;
        renderTopbar();
        renderFooter();
    } catch (error) {
        if (!/Not authenticated/.test(error.message)) toast(['Application is not available', error.message || ''], 'error');
    }
}

async function loadSettings() {
    try { S.settings = await api('/api/getsettings'); }
    catch (error) { S.settings = null; }
    return S.settings;
}

/* ------------------------------------------------------------------ actions */
async function runScan(target, type, options) {
    try {
        var data = await post('/api/netscan', { ip: target, type: type, options: options });
        if (data.err) { toast(data.err, 'error'); return false; }
        S.scanning = true;
        renderTopbar();
        toast(data.msg, 'success');
        setTimeout(loadStatus, 800);
        return true;
    } catch (error) {
        toast(['Unable to start the scan', error.message || ''], 'error');
        return false;
    }
}

async function abortScan() {
    try {
        var data = await post('/api/abortscan', {});
        if (data.err) {
            if (/not running/i.test((data.err[1] || ''))) toast(['Scan already finished', '']);
            else toast(data.err, 'error');
        } else toast(data.msg, 'success');
        setTimeout(loadStatus, 400);
    } catch (error) {
        toast(['Unable to abort the scan', error.message || ''], 'error');
    }
}

async function saveName(input) {
    var mac = input.dataset.mac;
    var value = input.value.trim();
    if (value === input.dataset.original) return;
    input.classList.add('saving');
    try {
        var data = await post('/api/hostmeta', { mac: mac, name: value });
        input.classList.remove('saving');
        if (data.err) { toast(data.err, 'error'); input.value = input.dataset.original; return; }
        input.dataset.original = value;
        if (S.hosts[mac]) { S.hosts[mac].name = value; delete S.hosts[mac]._hay; }
        toast(['Name saved', value || 'cleared'], 'success');
        render();
    } catch (error) {
        input.classList.remove('saving');
        toast(['Unable to save the name', error.message || ''], 'error');
    }
}

async function saveHostField(mac, fields, successMessage) {
    try {
        var data = await post('/api/hostmeta', Object.assign({ mac: mac }, fields));
        if (data.err) { toast(data.err, 'error'); return false; }
        if (data.host && S.hosts[mac]) { Object.assign(S.hosts[mac], data.host); delete S.hosts[mac]._hay; }
        toast(successMessage || ['Saved', ''], 'success');
        render();
        return true;
    } catch (error) {
        toast(['Unable to save', error.message || ''], 'error');
        return false;
    }
}

async function deleteHost(mac, ipaddr) {
    confirmModal('Delete host', 'Delete ' + esc(ipaddr) + ' (' + esc(mac) + ')?<br><span style="color:#8695ab">The device will reappear on the next scan if it is still online.</span>',
        async function () {
            var data = await post('/api/deletehost', { mac: mac, ip: ipaddr });
            if (data.err) { toast(data.err, 'error'); return; }
            delete S.hosts[mac];
            S.selected.delete(mac);
            if (S.drawerMac === mac) closeDrawer();
            render();
            toast(['Host deleted', ipaddr], 'success');
        });
}

async function pingHost(mac) {
    var host = S.hosts[mac];
    if (!host) return;
    try {
        var data = await post('/api/ping', { ip: host.ipaddr });
        if (data.err) { toast(data.err, 'error'); return; }
        if (data.latency >= 0) toast(['Host is online', host.ipaddr + ' · ' + data.latency.toFixed(1) + ' ms'], 'success');
        else toast(['Host did not answer', host.ipaddr], 'error');
        loadHosts();
    } catch (error) { toast([error.message || 'Ping failed'], 'error'); }
}

async function wakeHost(mac) {
    var host = S.hosts[mac];
    if (!host) return;
    try {
        var data = await post('/api/wake', { mac: mac });
        if (data.err) { toast(data.err, 'error'); return; }
        toast(data.msg, 'success');
    } catch (error) { toast(['Wake-on-LAN failed', error.message || ''], 'error'); }
}

function copyText(text) {
    var helper = function () {
        var temp = document.createElement('textarea');
        temp.value = text;
        temp.style.position = 'fixed';
        temp.style.left = '-1000px';
        document.body.appendChild(temp);
        temp.select();
        try { document.execCommand('copy'); } catch (e) { /* ignore */ }
        document.body.removeChild(temp);
    };
    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).catch(helper);
    } else helper();
    toast(['Copied', text], 'success');
}

/* ------------------------------------------------------------------ bulk */
async function bulkAction(action) {
    var macs = Array.from(S.selected);
    if (macs.length === 0) return;
    try {
        if (action === 'clear') { S.selected.clear(); render(); return; }
        if (action === 'all') { // every host in the database, including filtered-out ones
            Object.keys(S.hosts).forEach(function (m) { S.selected.add(m); });
            render();
            return;
        }
        if (action === 'scan') {
            var data = await post('/api/bulkscan', { macs: macs });
            if (data.err) { toast(data.err, 'error'); return; }
            toast(data.msg, 'success');
            setTimeout(loadStatus, 600);
            return;
        }
        if (action === 'wake') {
            var sent = 0;
            for (var m of macs) {
                var res = await post('/api/wake', { mac: m });
                if (!res.err) sent++;
            }
            toast(['Wake packets sent', sent + ' of ' + macs.length + ' hosts'], sent ? 'success' : 'error');
            return;
        }
        if (action === 'tag') {
            var tags = window.prompt('Tags to add (comma separated):', '');
            if (tags === null) return;
            var out = await post('/api/bulktag', { macs: macs, tags: tags, mode: 'add' });
            if (out.err) { toast(out.err, 'error'); return; }
            toast(out.msg, 'success');
            await loadHosts();
            return;
        }
        if (action === 'archive') {
            var arch = await post('/api/bulkarchive', { macs: macs, archived: 1 });
            if (arch.err) { toast(arch.err, 'error'); return; }
            toast(arch.msg, 'success');
            S.selected.clear();
            await loadHosts();
            return;
        }
        if (action === 'delete') { deleteConfirm(macs); return; }
    } catch (error) {
        toast(['Action failed', error.message || ''], 'error');
    }
}

/* Delete one or many hosts. Deleting *everything* gets a louder warning and
 * offers to start a fresh discovery sweep afterwards. */
function deleteConfirm(macs) {
    var total = Object.keys(S.hosts).length;
    var everything = macs.length >= total;
    var rescanWanted = everything;
    var body = '<p style="line-height:1.55;margin:4px 0 12px">Delete <b>' + macs.length +
        (macs.length === 1 ? ' host' : ' hosts') + '</b> from the database?' +
        (everything
            ? '<br><span style="color:#f87171">This is every host: names, tags, notes, port history and all recorded ports are removed. Devices come back on the next scan.</span>'
            : '<br><span style="color:#8695ab">The device comes back on the next scan if it is still online.</span>') +
        '</p>' +
        (everything ? '<div class="checkrow"><input type="checkbox" id="delRescan" checked>' +
            '<label for="delRescan">Start a quick discovery scan afterwards</label></div>' +
            '<div class="hint">Removes the whole database and rebuilds it from what answers on the network now.</div>' : '') +
        '<p style="color:#8695ab;margin:10px 0 0">This cannot be undone.</p>';
    openModal('<div class="modal-head"><i class="exclamation triangle icon" style="color:' +
        (everything ? '#f87171' : '#f59e0b') + '"></i>' +
        (everything ? 'Delete all hosts' : 'Delete hosts') + '</div>' +
        '<div class="modal-body">' + body + '</div>' +
        '<div class="modal-actions"><button class="btn" data-action="modal-close">Cancel</button>' +
        '<button class="btn danger" data-action="modal-confirm"><i class="trash alternate icon"></i>Delete ' +
        esc(macs.length) + '</button></div>', 'small');
    var rescanBox = document.getElementById('delRescan');
    if (rescanBox) rescanBox.addEventListener('change', function () { rescanWanted = this.checked; });
    window.__hnmConfirm = async function () {
        var del = await post('/api/bulkdelete', { macs: macs });
        if (del.err) { toast(del.err, 'error'); return; }
        macs.forEach(function (m) { delete S.hosts[m]; });
        S.selected.clear();
        if (macs.indexOf(S.drawerMac) >= 0) closeDrawer();
        await loadHosts();
        toast(del.msg, 'success');
        if (rescanWanted) {
            var started = await runScan('subnet', 'discovery', { ports: 0 });
            if (started) toast(['Fresh scan started', 'Hosts will appear as they are found'], 'success');
        }
    };
}

/* ------------------------------------------------------------------ modals */
function openModal(html, extraClass) {
    var modal = document.getElementById('modal');
    modal.className = 'ui modal ' + (extraClass || '');
    modal.innerHTML = html;
    $(modal).modal({
        closable: true,
        detachable: false,
        autofocus: false,
        onHide: function () { modal.innerHTML = ''; }
    }).modal('show');
}

function closeModal() { $('#modal').modal('hide'); }

function confirmModal(title, body, onConfirm) {
    window.__hnmConfirm = onConfirm;
    openModal(
        '<div class="modal-head"><i class="exclamation triangle icon" style="color:#f59e0b"></i>' + esc(title) + '</div>' +
        '<div class="modal-body"><p style="line-height:1.55;margin:4px 0 12px">' + body + '</p></div>' +
        '<div class="modal-actions"><button class="btn" data-action="modal-close">Cancel</button>' +
        '<button class="btn danger" data-action="modal-confirm">Yes, do it</button></div>', 'small');
}

function scanDialog(mac) {
    var host = mac ? S.hosts[mac] : null;
    var isHost = !!host;
    // last parameters used for this subnet in this browser (localStorage)
    var saved = savedScanOpts() || {};
    var defSpeed = saved.speed || (S.settings && S.settings.speed) || 5;
    var defPorts = saved.ports || (S.settings && S.settings.ports) || 1000;
    var defUdp = (saved.udpports !== undefined && saved.udpports !== null) ? saved.udpports : ((S.settings && S.settings.udpports !== undefined) ? S.settings.udpports : 20);
    var defService = (saved.servicedetect !== undefined && saved.servicedetect !== null)
        ? String(saved.servicedetect) === '1'
        : String((S.settings && S.settings.servicedetect) || 0) === '1';

    var html = '<div class="modal-head"><i class="bolt icon" style="color:#3b82f6"></i>Scan ' + esc(isHost ? host.ipaddr : (S.status ? S.status.subnet : 'network')) + '</div>' +
        '<div class="modal-body">';
    if (!isHost) {
        html += '<div class="radio-cards">' +
            '<div class="radio-card" data-scanmode="discovery"><b><i class="search icon"></i> Quick discovery</b>' +
            '<span>Finds every device using ARP and mDNS. Takes a few seconds and is safe to run often.</span></div>' +
            '<div class="radio-card" data-scanmode="portscan"><b><i class="plug icon"></i> Full port scan</b>' +
            '<span>Scans ports on every host. Results appear as hosts are scanned.</span></div></div>';
    } else {
        html += '<div class="radio-cards"><div class="radio-card active" style="cursor:default"><b><i class="plug icon"></i> Port scan</b>' +
            '<span>Rescan open ports of ' + esc(displayName(host)) + '.</span></div></div>';
    }
    html += '<div class="grid2">' +
        '<div class="field"><label>Scan speed</label><select id="scanSpeed">' +
        '<option value="5">5 — fast, may miss slow ports</option>' +
        '<option value="4">4 — normal</option>' +
        '<option value="3">3 — slower, more accurate</option>' +
        '<option value="2">2 — thorough</option>' +
        '<option value="1">1 — paranoid</option></select></div>' +
        '<div class="field"><label>TCP ports</label><select id="scanPorts">' +
        '<option value="100">top 100</option>' +
        '<option value="1000">top 1000</option>' +
        '<option value="1500">top 1500</option>' +
        '<option value="2000">top 2000</option>' +
        '<option value="5000">top 5000</option>' +
        '<option value="10000">top 10000</option>' +
        '<option value="65535">all 65535 ports (very slow)</option></select></div>' +
        '</div>' +
        '<div class="grid2">' +
        '<div class="field"><label>UDP ports</label><select id="scanUdp">' +
        '<option value="0">none — fastest</option>' +
        '<option value="20">top 20 (recommended)</option>' +
        '<option value="50">top 50</option>' +
        '<option value="100">top 100 (slow)</option>' +
        '<option value="1000">top 1000 (very slow)</option></select>' +
        '<div class="hint">UDP scans are much slower than TCP.</div></div>' +
        '<div class="field"><label>Options</label><div class="checkrow"><input type="checkbox" id="scanService">' +
        '<label for="scanService">Detect service versions (-sV)</label></div>' +
        '<div class="hint">Slower, but shows product and version per port.</div></div>' +
        '</div>' +
        '<div class="hint" style="margin-top:10px"><i class="save icon"></i>These choices are remembered for ' +
        esc(currentSubnetKey()) + ' in this browser.</div>' +
        '<div class="modal-actions"><button class="btn" data-action="modal-close">Cancel</button>' +
        '<button class="btn primary" data-action="start-scan" data-mac="' + attr(mac || '') + '"><i class="bolt icon"></i>Start scan</button></div>';
    openModal(html);

    document.getElementById('scanSpeed').value = String(defSpeed);
    document.getElementById('scanPorts').value = String(defPorts);
    document.getElementById('scanUdp').value = String(defUdp);
    document.getElementById('scanService').checked = defService;

    var applyMode = function (next) {
        S.scanDialogMode = next;
        document.querySelectorAll('[data-scanmode]').forEach(function (el) {
            el.classList.toggle('active', el.dataset.scanmode === next);
        });
        ['scanPorts', 'scanSpeed', 'scanUdp', 'scanService'].forEach(function (id) {
            var input = document.getElementById(id);
            if (input && input.parentElement) input.parentElement.style.opacity = next === 'discovery' ? '.4' : '1';
        });
    };
    document.querySelectorAll('[data-scanmode]').forEach(function (el) {
        el.onclick = function () { applyMode(el.dataset.scanmode); };
    });
    applyMode(isHost ? 'portscan' : (saved.mode === 'portscan' ? 'portscan' : 'discovery'));
}

/* What nmap was actually asked to do — lets you check that the dialog
 * parameters (speed, port counts, -sV) reached the command line. */
function scanDetailsDialog() {
    var st = S.status || {};
    var ls = st.lastscan || {};
    var rs = ls.runstats || {};
    var live = (st.scan && st.scan.nmap) || {};
    var running = !!(st.scan && st.scan.running);
    var p = running ? live : (ls.params || {});
    var hosts = (running ? { up: live.hosts_up, total: live.hosts_total } : { up: (ls.hosts || {}).up, total: (ls.hosts || {}).total });
    var ports = (parseInt(p.ports, 10) || 0) + (parseInt(p.udpports, 10) || 0);
    var probes = running ? live.probes : (ports > 0 && parseInt(hosts.up, 10) > 0 ? ports * parseInt(hosts.up, 10) : null);
    var elapsed = running ? null : (rs.elapsed !== undefined ? rs.elapsed : live.elapsed);
    var exitcode = running ? null : (ls.nmapexit !== undefined ? ls.nmapexit : live.exitcode);
    var scope = running ? (st.scan.scope || '—') : (ls.scanscope || '—');
    var command = (running ? live.command : (ls.command || live.command)) || '';

    var html = '<div class="modal-head"><i class="terminal icon" style="color:#3b82f6"></i>Scan details' +
        (running ? ' <span class="scanning-tag"><i class="notched circle loading icon"></i>in progress</span>' : '') + '</div>' +
        '<div class="modal-body">' +
        '<div class="kv">' +
        '<span>Scope</span><b>' + esc(scope === 'host' ? 'single host' : (scope === 'subnet' ? 'whole subnet' : scope)) + '</b>' +
        '<span>Requested</span><b>' + esc((p.ports !== undefined && p.ports !== null ? p.ports + ' TCP' : '—') +
            ' + ' + (p.udpports || 0) + ' UDP · speed ' + (p.speed || '?') + (String(p.servicedetect) === '1' ? ' · -sV' : '')) + '</b>' +
        '<span>Hosts up</span><b>' + esc((hosts.up !== null && hosts.up !== undefined ? hosts.up : '?') +
            (hosts.total ? ' of ' + hosts.total + ' addressed' : '')) + '</b>' +
        '<span>Port probes</span><b>' + esc(probes ? probes.toLocaleString() + (hosts.up ? ' (' + ports + ' ports × ' + hosts.up + ' hosts)' : '') : '—') + '</b>' +
        '<span>Took</span><b>' + esc(elapsed !== null && elapsed !== undefined ? secondsToHms(elapsed) : (running ? 'running…' : '—')) + '</b>' +
        '<span>nmap exit</span><b>' + esc(exitcode === null || exitcode === undefined ? (running ? 'running…' : '—') : exitcode) + '</b>' +
        '<span>Limits</span><b>' + esc((live.timeout ? live.timeout + 's max' : 'no time limit') +
            ' · stop if silent ' + (live.idletimeout ? secondsToHms(live.idletimeout) : 'never')) + '</b>' +
        (running && live.quiet !== null && live.quiet !== undefined ? '<span>Last output</span><b>' + esc(secondsToHms(live.quiet)) + ' ago' +
            (live.idle !== null && live.idle !== undefined && live.quiet > live.idle + 5 ? ' (nmap still using cpu)' : '') + '</b>' : '') +
        '</div>' +
        (st.scan && st.scan.error ? '<div class="hint" style="color:#f87171;margin-top:12px"><i class="exclamation triangle icon"></i>' + esc(st.scan.error) + '</div>' : '') +
        '<label style="display:block;margin:14px 0 6px;color:#8ea3bd;font-size:12px">Command line passed to nmap' +
        (running ? ' (this run)' : ' (last completed scan)') + '</label>' +
        '<pre class="cmd">' + esc(command || 'no scan has run yet') + '</pre>' +
        '<div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div></div>';
    openModal(html, 'wide');
}

async function settingsDialog() {
    await loadSettings();
    var s = S.settings || {};
    var subnetOptions = (s.localsubnet || []).slice();
    var currentSubnet = (s.subnet || '') + '/' + (s.netmask || '24');
    if (subnetOptions.indexOf(currentSubnet) < 0 && s.subnet) subnetOptions.unshift(currentSubnet);
    var html = '<div class="modal-head"><i class="settings icon"></i>Settings</div><div class="modal-body">' +
        '<h4 class="sect">Network</h4>' +
        '<div class="grid2">' +
        '<div class="field"><label>Subnet to scan</label><select id="setSubnet">' +
        subnetOptions.map(function (sn) {
            return '<option value="' + attr(sn) + '">' + esc(sn) + '</option>';
        }).join('') + '</select><div class="hint">Detected local subnets are listed first.</div></div>' +
        '<div class="field"><label>Netmask (bits)</label><input type="number" id="setNetmask" min="8" max="32" value="' + attr(s.netmask || '24') + '"></div>' +
        '</div>' +
        '<div class="grid2">' +
        '<div class="field"><label>Default TCP ports</label><select id="setPorts">' +
        [100, 1000, 1500, 2000, 5000, 10000, 65535].map(function (p) {
            return '<option value="' + p + '">top ' + p + (p === 65535 ? ' (all)' : '') + '</option>';
        }).join('') + '</select></div>' +
        '<div class="field"><label>Default UDP ports</label><select id="setUdp">' +
        [0, 20, 50, 100, 1000].map(function (p) {
            return '<option value="' + p + '">' + (p === 0 ? 'none' : 'top ' + p) + '</option>';
        }).join('') + '</select></div>' +
        '</div>' +
        '<div class="grid2">' +
        '<div class="field"><label>Scan speed</label><select id="setSpeed">' +
        [5, 4, 3, 2, 1].map(function (p) { return '<option value="' + p + '">' + p + '</option>'; }).join('') +
        '</select></div>' +
        '<div class="field"><label>Monitor interval (seconds)</label><input type="number" id="setMonitor" min="0" max="3600" value="' + attr(s.monitorinterval || 30) + '"><div class="hint">0 disables the background sweep</div></div>' +
        '</div>' +
        '<h4 class="sect">Scan timeouts</h4>' +
        '<div class="grid2">' +
        '<div class="field"><label>Maximum scan time (seconds)</label><input type="number" id="setTimeout" min="0" max="604800" value="' +
        attr(s.nmaptimeout || 0) + '"><div class="hint">0 means no limit: long scans run until nmap finishes.</div></div>' +
        '<div class="field"><label>Stop nmap when silent for (seconds)</label><input type="number" id="setIdle" min="0" max="86400" value="' +
        attr(s.nmapidle === 0 ? 0 : (s.nmapidle || 900)) + '"><div class="hint">Only kills a scan that produces no output at all.</div></div>' +
        '</div>' +
        '<h4 class="sect">Hosts</h4>' +
        '<div class="grid2">' +
        '<div class="field"><label>Archive hosts after (days)</label><input type="number" id="setArchive" min="0" max="3650" value="' + attr(s.autoarchive || 0) + '"><div class="hint">0 keeps every host forever</div></div>' +
        '<div class="field"><label>Options</label>' +
        '<div class="checkrow"><input type="checkbox" id="setService"' + (String(s.servicedetect) === '1' ? ' checked' : '') + '><label for="setService">Detect service versions</label></div>' +
        '<div class="checkrow"><input type="checkbox" id="setIpv6"' + (String(s.ipv6enable) === '1' ? ' checked' : '') + '><label for="setIpv6">Show IPv6 addresses</label></div>' +
        '</div>' +
        '</div>' +
        '<h4 class="sect">Scheduled scan</h4>' +
        '<div class="grid2">' +
        '<div class="field"><label>Cron expression</label><input type="text" id="setCron" value="' + attr(s.cronexpr || '30 3 * * *') + '">' +
        '<div class="hint">minute hour day month weekday — e.g. <code>30 3 * * *</code></div></div>' +
        '<div class="field"><label>&nbsp;</label><div class="checkrow"><input type="checkbox" id="setCronEnable"' + (s.cronenable ? ' checked' : '') + '><label for="setCronEnable">Enable scheduled scan</label></div></div>' +
        '</div>' +
        '<h4 class="sect">Access &amp; notifications</h4>' +
        '<div class="kv" style="margin-bottom:6px">' +
        '<span>Password</span><b>' + (s.auth && s.auth.required ? 'enabled' : 'disabled') + '</b>' +
        '<span>Notify via</span><b>' + esc((s.notifications || []).join(', ') || 'not configured') + '</b>' +
        '</div>' +
        '<div class="hint">Set ADMIN_PASSWORD_HASH, NOTIFY_WEBHOOK_URL, NOTIFY_ZABBIX_SERVER or NOTIFY_SMTP_HOST in docker-compose .env and restart. Secrets stay out of this file.</div>' +
        '<div class="hint" style="margin-top:8px">Version ' + esc(s.version || '?') + ' · nmap ' + esc(s.nmapversion || 'unknown') + '</div>' +
        '</div>' +
        '<div class="modal-actions"><button class="btn" data-action="modal-close">Cancel</button>' +
        '<button class="btn primary" data-action="save-settings">Save settings</button></div>';
    openModal(html, 'small');
    document.getElementById('setPorts').value = String(s.ports || 1000);
    document.getElementById('setUdp').value = String(s.udpports === undefined ? 20 : s.udpports);
    document.getElementById('setSpeed').value = String(s.speed || 5);
    document.getElementById('setSubnet').value = currentSubnet;
    document.getElementById('setSubnet').onchange = function () {
        var parts = this.value.split('/');
        if (parts.length === 2) document.getElementById('setNetmask').value = parts[1];
    };
    S.firstRun = (s.firstrun == 1);
}

async function saveSettings() {
    var subnet = document.getElementById('setSubnet').value.split('/')[0];
    var body = {
        subnet: subnet,
        netmask: document.getElementById('setNetmask').value,
        ports: document.getElementById('setPorts').value,
        udpports: document.getElementById('setUdp').value,
        speed: document.getElementById('setSpeed').value,
        monitorinterval: document.getElementById('setMonitor').value,
        autoarchive: document.getElementById('setArchive').value,
        servicedetect: document.getElementById('setService').checked,
        ipv6enable: document.getElementById('setIpv6').checked,
        cronexpr: document.getElementById('setCron').value,
        cronenable: document.getElementById('setCronEnable').checked,
        nmaptimeout: document.getElementById('setTimeout').value,
        nmapidle: document.getElementById('setIdle').value
    };
    if (S.firstRun) body.firstrun = 'on';
    try {
        var data = await post('/api/savesettings', body);
        if (data.err) { toast(data.err, 'error'); return; }
        closeModal();
        toast(data.msg || ['Saved', 'Settings were saved'], 'success');
        await loadSettings();
        await loadStatus();
        setTimeout(loadHosts, 500);
    } catch (error) {
        toast(['Unable to save settings', error.message || ''], 'error');
    }
}

function importExportDialog() {
    var html = '<div class="modal-head"><i class="exchange icon"></i>Import / Export</div><div class="modal-body">' +
        '<p style="color:#8695ab;margin-top:0">Host data contains custom names, tags, notes, ports and history.</p>' +
        '<div class="field"><label>Export</label><div style="display:flex;gap:8px">' +
        '<button class="btn" data-action="export-json"><i class="file code outline icon"></i>JSON</button>' +
        '<button class="btn" data-action="export-csv"><i class="file excel outline icon"></i>CSV</button></div></div>' +
        '<div class="field"><label>Import</label>' +
        '<input type="file" id="importFile" accept=".json,.csv,application/json,text/csv" style="display:none">' +
        '<button class="btn" data-action="import-file"><i class="upload icon"></i>Choose JSON or CSV file…</button>' +
        '<div class="hint">JSON import merges hosts by MAC. CSV needs IP Address and MAC Address columns.</div></div>' +
        '</div><div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div>';
    openModal(html, 'small');
    document.getElementById('importFile').addEventListener('change', importFile);
}

function download(data, filename, type) {
    var blob = new Blob([data], { type: type });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { document.body.removeChild(a); URL.revokeObjectURL(url); }, 0);
}

function hostsCSV() {
    var cols = ['IP Address', 'MAC Address', 'Custom name', 'Detected names', 'Vendor', 'Tags', 'TCP ports', 'UDP ports', 'Latency', 'Last seen'];
    var rows = [cols.map(function (c) { return '"' + c + '"'; }).join(',')];
    var stamp = new Date().toISOString().slice(0, 10);
    Object.keys(S.hosts).forEach(function (mac) {
        var h = S.hosts[mac];
        if (!h) return;
        var tcp = Object.keys((h.ports && h.ports.tcp) || {}).join(' ');
        var udp = Object.keys((h.ports && h.ports.udp) || {}).join(' ');
        var row = [
            h.ipaddr, h.mac, h.name || '', detectedNames(h).join(' / '), h.vendor || '', (h.tags || []).join(' '), tcp, udp,
            (isFinite(parseFloat(h.latency)) && h.latency >= 0) ? parseFloat(h.latency).toFixed(1) : '',
            h.lastseen ? new Date(h.lastseen).toISOString() : ''
        ];
        rows.push(row.map(function (v) { return '"' + String(v === undefined ? '' : v).replace(/"/g, '""') + '"'; }).join(','));
    });
    var csv = rows.join('\r\n');
    download(csv, 'homenetmon_hosts_' + stamp + '.csv', 'text/csv');
    return csv;
}

async function importFile(event) {
    var file = event.target.files[0];
    if (!file) return;
    try {
        var text = await file.text();
        var data;
        if (/\.csv$/i.test(file.name) || text.trim().indexOf('{') !== 0) {
            data = await post('/api/importcsv', { csv: text });
        } else {
            data = await post('/api/importhostsjson', JSON.parse(text));
        }
        if (data.err) { toast(data.err, 'error'); return; }
        closeModal();
        toast(data.msg, 'success');
        await loadHosts();
    } catch (error) {
        toast(['Import failed', error.message || 'invalid file'], 'error');
    }
}

async function statsDialog() {
    var last = null, history = [];
    try { last = await api('/api/getlastscan'); } catch (e) { }
    try { history = await api('/api/getscanhistory?limit=30'); } catch (e) { }
    if (last && last.err) last = null;
    if (!Array.isArray(history)) history = [];
    var html = '<div class="modal-head"><i class="chart bar icon"></i>Scan statistics</div><div class="modal-body">';
    if (!last || !last.runstats) {
        html += '<p style="color:#8695ab">No scan has been completed yet.</p>';
    } else {
        var r = last.runstats;
        html += '<div class="statgrid">' +
            '<div><span>Started</span><b>' + esc(r.startstr || '—') + '</b></div>' +
            '<div><span>Finished</span><b>' + esc(r.timestr || '—') + '</b></div>' +
            '<div><span>Duration</span><b>' + esc(secondsToHms(r.elapsed)) + '</b></div>' +
            '<div><span>Scan type</span><b>' + esc(last.scantype || 'portscan') + ' / ' + esc(last.scanscope || 'subnet') + '</b></div>' +
            '<div><span>Hosts found</span><b>' + esc(r.hosts_found !== undefined ? r.hosts_found : (last.hosts || {}).up || 0) + '</b></div>' +
            '<div><span>Hosts up (nmap)</span><b>' + esc((last.hosts || {}).up || 0) + '/' + esc((last.hosts || {}).total || 0) + '</b></div>' +
            '</div>';
        if (history.length > 1) {
            var max = 0;
            history.forEach(function (h) { max = Math.max(max, (h.runstats && h.runstats.hosts_found) || 0); });
            max = max || 1;
            html += '<div style="margin-top:16px;color:#8695ab;font-size:12px">Hosts found per scan (last ' + history.length + ')</div><div class="histbars">';
            history.forEach(function (h) {
                var v = (h.runstats && h.runstats.hosts_found) || 0;
                html += '<div style="height:' + Math.max(4, Math.round(v / max * 100)) + '%" title="' + attr((h.runstats && h.runstats.startstr) || '') + ': ' + v + ' hosts"></div>';
            });
            html += '</div><div class="histlabel"><span>' + esc((history[0].runstats || {}).startstr || '') + '</span><span>' + esc((history[history.length - 1].runstats || {}).startstr || '') + '</span></div>';
        }
        if (r.args) {
            html += '<div class="field" style="margin-top:16px"><label>nmap command</label><div class="mono" style="color:#8695ab;font-size:11.5px;word-break:break-all">' + esc(r.args) + '</div></div>';
        }
    }
    html += '</div><div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div>';
    openModal(html);
}

function moreMenu() {
    var html = '<div class="modal-head"><i class="ellipsis vertical icon"></i>More</div><div class="modal-body">' +
        '<div style="display:flex;flex-direction:column;gap:8px">' +
        '<button class="btn" data-action="scan-stats" style="justify-content:flex-start"><i class="chart bar icon"></i>Scan statistics</button>' +
        '<button class="btn" data-action="import-export" style="justify-content:flex-start"><i class="exchange icon"></i>Import / export hosts</button>' +
        '<button class="btn" data-action="settings" style="justify-content:flex-start"><i class="settings icon"></i>Settings</button>' +
        '<button class="btn" data-action="about" style="justify-content:flex-start"><i class="info circle icon"></i>About</button>' +
        (S.auth.required ? '<button class="btn" data-action="logout" style="justify-content:flex-start"><i class="sign out alternate icon"></i>Sign out</button>' : '') +
        '</div></div><div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div>';
    openModal(html, 'small');
}

function aboutDialog() {
    var st = S.status || {};
    var mon = st.monitor || {};
    openModal('<div class="modal-head"><i class="info circle icon"></i>About homenetmon</div><div class="modal-body">' +
        '<p style="color:#8695ab;line-height:1.6;margin-top:0">Home network scanner and monitor. Discovers devices with nmap ARP sweeps, ' +
        'mDNS and the kernel neighbour table, tracks open ports, and watches availability in the background.</p>' +
        '<div class="statgrid">' +
        '<div><span>Version</span><b>' + esc(st.version || '?') + '</b></div>' +
        '<div><span>nmap</span><b>' + esc(st.nmapversion || 'unknown') + '</b></div>' +
        '<div><span>Subnet</span><b>' + esc(st.subnet || '?') + '</b></div>' +
        '<div><span>Local IP</span><b>' + esc((st.localip || '?') + (st.localipv6 && st.localipv6.length ? ' · ' + st.localipv6[0] : '')) + '</b></div>' +
        '<div><span>Hosts</span><b>' + esc((st.hosts || {}).total || 0) + '</b></div>' +
        '<div><span>Archived</span><b>' + esc((st.hosts || {}).archived || 0) + '</b></div>' +
        '<div><span>Monitor</span><b>' + esc(mon.lastrun ? 'active, ' + ago(mon.lastrun) : 'idle') + '</b></div>' +
        '<div><span>Notifications</span><b>' + esc((st.notifications || []).join(', ') || 'off') + '</b></div>' +
        '<div><span>Uptime</span><b>' + esc(secondsToHms(st.uptime)) + '</b></div>' +
        '</div></div><div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div>');
}

/* ------------------------------------------------------------------ events */
document.addEventListener('click', function (event) {
    var el = event.target.closest('[data-action]');
    if (!el) {
        // clicking a row (but not a control) opens the details drawer
        var tr = event.target.closest('tr[data-mac]');
        if (tr && !event.target.closest('input,button,a,textarea')) openDrawer(tr.dataset.mac);
        return;
    }
    var action = el.dataset.action;
    var row = el.closest('tr');
    var mac = el.dataset.mac || (row && row.dataset.mac);

    switch (action) {
        case 'sort': {
            var key = el.dataset.key;
            if (S.sort.key === key) S.sort.dir = -S.sort.dir;
            else S.sort = { key: key, dir: 1 };
            localStorage.setItem('hnm.sort', JSON.stringify(S.sort));
            renderTable();
            break;
        }
        case 'select': {
            if (el.checked) S.selected.add(mac); else S.selected.delete(mac);
            renderBulkBar();
            if (row) row.classList.toggle('selected', el.checked);
            break;
        }
        case 'select-all': {
            var boxes = document.querySelectorAll('td.col-check input');
            var check = el.checked;
            boxes.forEach(function (box) {
                box.checked = check;
                var m = box.closest('tr').dataset.mac;
                if (check) S.selected.add(m); else S.selected.delete(m);
                box.closest('tr').classList.toggle('selected', check);
            });
            renderBulkBar();
            break;
        }
        case 'filter-tag':
            S.search = el.dataset.tag;
            S.filter = 'all';
            document.getElementById('searchInput').value = S.search;
            document.getElementById('searchBox').classList.add('has-value');
            document.querySelectorAll('#filterChips .chip').forEach(function (c) { c.classList.toggle('active', c.dataset.filter === 'all'); });
            renderTable();
            break;
        case 'drawer-close': closeDrawer(); break;
        case 'details': openDrawer(mac); break;
        case 'wake': wakeHost(mac); break;
        case 'save-tags': {
            var tagsVal = document.getElementById('drawerTags').value;
            saveHostField(S.drawerMac, { tags: tagsVal }, ['Tags saved', tagsVal]);
            break;
        }
        case 'save-notes': {
            var notesVal = document.getElementById('drawerNotes').value;
            saveHostField(S.drawerMac, { notes: notesVal }, ['Notes saved', '']);
            break;
        }
        case 'archive': saveHostField(S.drawerMac, { archived: 1 }, ['Archived', '']); break;
        case 'unarchive': saveHostField(S.drawerMac, { archived: 0 }, ['Restored', '']); break;
        case 'clear-filters':
            S.search = '';
            S.filter = 'all';
            document.getElementById('searchInput').value = '';
            document.getElementById('searchBox').classList.remove('has-value');
            document.querySelectorAll('.chip').forEach(function (c) { c.classList.toggle('active', c.dataset.filter === 'all'); });
            renderTable();
            break;
        case 'copy': copyText(el.dataset.value); break;
        case 'ping': pingHost(mac); break;
        case 'delete': deleteHost(mac, (S.hosts[mac] || {}).ipaddr || ''); break;
        case 'scan-host': scanDialog(mac); break;
        case 'scan-dialog': scanDialog(null); break;
        case 'start-scan': {
            var host = mac ? S.hosts[mac] : null;
            var opts = {
                speed: document.getElementById('scanSpeed').value,
                ports: document.getElementById('scanPorts').value,
                udpports: document.getElementById('scanUdp').value,
                servicedetect: document.getElementById('scanService').checked ? 1 : 0
            };
            var mode = host ? 'portscan' : S.scanDialogMode;
            rememberScanOpts(mode, opts);
            closeModal();
            if (mode === 'discovery') { opts.ports = 0; opts.udpports = 0; runScan('subnet', 'discovery', opts); }
            else runScan(host ? host.ipaddr : 'subnet', 'portscan', opts);
            break;
        }
        case 'scan-details': scanDetailsDialog(); break;
        case 'settings': settingsDialog(); break;
        case 'save-settings': saveSettings(); break;
        case 'import-export': importExportDialog(); break;
        case 'export-json': download(JSON.stringify(S.hosts, null, 2), 'homenetmon_hosts_' + new Date().toISOString().slice(0, 10) + '.json', 'application/json'); break;
        case 'export-csv': hostsCSV(); break;
        case 'import-file': document.getElementById('importFile').click(); break;
        case 'scan-stats': statsDialog(); break;
        case 'about': aboutDialog(); break;
        case 'logout': post('/api/logout', {}).then(function () { location.reload(); }); break;
        case 'modal-close': closeModal(); break;
        case 'modal-confirm': {
            var fn = window.__hnmConfirm;
            window.__hnmConfirm = null;
            closeModal();
            if (fn) fn();
            break;
        }
    }
});

document.querySelectorAll('[data-bulk]').forEach(function (btn) {
    btn.addEventListener('click', function () { bulkAction(btn.dataset.bulk); });
});

document.addEventListener('change', function (event) {
    if (event.target.classList.contains('nameinput')) saveName(event.target);
    // checkbox selection is driven by change so programmatic and keyboard
    // interaction works the same as a mouse click
    if (event.target.matches && event.target.matches('input[data-action="select-all"]')) {
        var pick = event.target.checked;
        visibleHosts().forEach(function (h) {
            if (pick) S.selected.add(h.mac); else S.selected.delete(h.mac);
        });
        render();
        return;
    }
    if (event.target.matches && event.target.matches('input[data-action="select"]')) {
        var tr = event.target.closest('tr[data-mac]');
        var macAddr = tr ? tr.dataset.mac : '';
        if (event.target.checked) S.selected.add(macAddr); else S.selected.delete(macAddr);
        if (tr) tr.classList.toggle('selected', event.target.checked);
        renderBulkBar();
    }
});

document.addEventListener('keydown', function (event) {
    var input = event.target;
    if (event.key === 'Escape' && S.drawerMac) closeDrawer();
    if (!input.classList || !input.classList.contains('nameinput')) {
        if (event.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'SELECT' && document.activeElement.tagName !== 'TEXTAREA') {
            event.preventDefault();
            document.getElementById('searchInput').focus();
        }
        return;
    }
    if (event.key === 'Enter') { event.preventDefault(); input.blur(); }
    if (event.key === 'Escape') { input.value = input.dataset.original; input.blur(); }
});

document.addEventListener('focusin', function (event) {
    if (event.target.classList && event.target.classList.contains('nameinput')) S.editing = true;
});

document.addEventListener('focusout', function (event) {
    if (event.target.classList && event.target.classList.contains('nameinput')) {
        S.editing = false;
        if (S.pendingRender) {
            S.pendingRender = false;
            setTimeout(function () { if (!S.editing) render(); }, 150);
        }
    }
});

document.getElementById('scanBtn').addEventListener('click', function () {
    if (S.scanning) abortScan();
    else scanDialog(null);
});
document.getElementById('abortBtn').addEventListener('click', abortScan);
document.getElementById('refreshBtn').addEventListener('click', async function () {
    await loadStatus();
    await loadHosts();
    toast('Refreshed');
});
document.getElementById('moreBtn').addEventListener('click', moreMenu);

document.getElementById('searchInput').addEventListener('input', function () {
    S.search = this.value;
    document.getElementById('searchBox').classList.toggle('has-value', this.value !== '');
    renderTable();
});
document.getElementById('searchClear').addEventListener('click', function () {
    var input = document.getElementById('searchInput');
    input.value = '';
    S.search = '';
    document.getElementById('searchBox').classList.remove('has-value');
    renderTable();
    input.focus();
});

document.querySelectorAll('#filterChips .chip').forEach(function (chip) {
    if (chip.dataset.filter === S.filter) chip.classList.add('active');
    else chip.classList.remove('active');
    chip.addEventListener('click', function () {
        S.filter = chip.dataset.filter;
        localStorage.setItem('hnm.filter', S.filter);
        document.querySelectorAll('#filterChips .chip').forEach(function (c) { c.classList.toggle('active', c === chip); });
        renderTable();
    });
});

/* ------------------------------------------------------------------ polling */
async function poll() {
    if (!S.auth.authenticated) return;
    await loadStatus();
    var interval = ((S.status && S.status.monitorinterval) || 0) * 1000;
    var monLast = (S.status && S.status.monitor && S.status.monitor.lastrun) || 0;
    // only sweep from the browser when the server-side monitor is not doing it
    var monitorStale = Date.now() - monLast > Math.max(interval * 3, 90000);
    if (!S.scanning && interval > 0 && monitorStale && document.visibilityState === 'visible') {
        if (Date.now() - S.lastSweep >= interval) {
            S.lastSweep = Date.now();
            try {
                var res = await post('/api/pingall', {});
                if (!res.err) await loadHosts();
            } catch (e) { /* ignore transient errors */ }
        }
    }
    var sig = signature();
    if (sig !== S.dataSignature || S.scanning) {
        await loadHosts();
    } else if (S.status && S.status.monitor && S.status.monitor.lastrun > (S.lastMonitorSync || 0)) {
        // the background monitor refreshed reachability: pick up new state
        S.lastMonitorSync = S.status.monitor.lastrun;
        var hosts = await api('/api/hosts').catch(function () { return null; });
        if (hosts && hosts.hosts) {
            S.hosts = hosts.hosts;
            render();
        }
    }
}

/* ------------------------------------------------------------------ boot */
async function boot() {
    await loadSettings();
    await loadStatus();
    await loadHosts();
    S.booted = true;
    var loop = async function () {
        var wait = 5000;
        try {
            if (document.visibilityState === 'visible') {
                await poll();
                wait = S.scanning ? 1500 : 5000; // follow a running scan closely
            }
        } catch (error) { /* keep the loop alive */ }
        setTimeout(loop, wait);
    };
    setTimeout(loop, 3000);
    // keep relative timestamps honest
    setInterval(function () { if (!S.editing && !document.querySelector('.ui.modal.active')) renderTable(); }, 30000);
    if (S.settings && Number(S.settings.firstrun) === 1) {
        setTimeout(function () { if (!S.scanning) settingsDialog(); }, 400);
    }
}

document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'visible' && S.booted) poll();
});

document.getElementById('loginForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var btn = document.getElementById('loginBtn');
    btn.disabled = true;
    document.getElementById('loginError').textContent = '';
    try {
        var data = await post('/api/login', { password: document.getElementById('loginPassword').value });
        if (data.err) {
            document.getElementById('loginError').textContent = data.err[1] || 'Login failed';
            btn.disabled = false;
            return;
        }
        document.getElementById('login').classList.add('hidden');
        S.auth.authenticated = true;
        document.getElementById('loginPassword').value = '';
        btn.disabled = false;
        boot();
    } catch (error) {
        document.getElementById('loginError').textContent = 'Login failed';
        btn.disabled = false;
    }
});

(async function start() {
    try {
        var state = await api('/api/auth');
        S.auth = state;
        if (state.required && !state.authenticated) {
            document.getElementById('login').classList.remove('hidden');
            document.getElementById('loginPassword').focus();
            return;
        }
    } catch (error) {
        /* the API may be down; boot() will report it */
    }
    boot();
})();
