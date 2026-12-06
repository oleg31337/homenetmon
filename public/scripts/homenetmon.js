/*
 * homenetmon web UI
 * Vanilla JS renderer, jQuery is only used for the Semantic UI modal component.
 */
'use strict';

var S = {
    hosts: {},          // mac -> host
    now: 0,             // server time of the last hosts fetch
    status: null,       // /api/status payload
    settings: null,     // /api/getsettings payload
    filter: localStorage.getItem('hnm.filter') || 'all',
    search: '',
    sort: JSON.parse(localStorage.getItem('hnm.sort') || '{"key":"ip","dir":1}'),
    scanning: false,
    scanSignature: '',
    dataSignature: '',
    editing: false,
    pendingRender: false,
    booted: false,
    lastStatusPoll: 0,
    lastSweep: 0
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

function clockTime(ms) {
    if (!ms) return '';
    var d = new Date(ms);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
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

async function api(url, options) {
    var resp = await fetch(url, options);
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
        var svc = proto === 'tcp' ? (tcp[port] || {}) : (udp[port] || {});
        var title = port + '/' + proto + (svc.name ? ' ' + svc.name : '') + (svc.desc ? ' — ' + svc.desc : '');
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

/* ------------------------------------------------------------------ filter / sort */
function hostHaystack(host) {
    if (!host._hay) {
        var parts = [host.ipaddr, host.mac, host.name, host.vendor, host.netbiosname, host.mdnsname, host.mdnshostname]
            .concat(host.dnsnames || []);
        var ports = host.ports || {};
        ['tcp', 'udp'].forEach(function (proto) {
            Object.keys(ports[proto] || {}).forEach(function (port) {
                parts.push(port);
                if (ports[proto][port] && ports[proto][port].name) parts.push(ports[proto][port].name);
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
        var offline = isOffline(host);
        if (S.filter === 'online' && offline) return false;
        if (S.filter === 'offline' && !offline) return false;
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
    renderFooter();
    S.dataSignature = signature();
}

function signature() {
    return JSON.stringify(Object.keys(S.hosts).sort().map(function (mac) {
        var h = S.hosts[mac];
        return [h.mac, h.ipaddr, h.name, h.lastseen, h.latency, h.scanning, hostPortCount(h), isOffline(h)];
    }));
}

function renderTopbar() {
    var st = S.status;
    var subnetLabel = document.getElementById('subnetLabel');
    if (st) subnetLabel.textContent = st.subnet || '—';
    var hosts = Object.keys(S.hosts).length;
    var online = 0;
    Object.keys(S.hosts).forEach(function (mac) { if (!isOffline(S.hosts[mac])) online++; });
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
    scanBtn.disabled = false;

    var banner = document.getElementById('scanBanner');
    if (S.scanning) {
        banner.classList.remove('hidden');
        var info = (st && st.scan) || {};
        var elapsed = info.started ? Math.round((Date.now() - info.started) / 1000) : 0;
        document.getElementById('scanBannerText').textContent =
            'Scanning ' + (info.scope === 'host' ? 'host ' : 'network ') + (info.target || '') +
            (info.type === 'discovery' ? ' (discovery)' : ' (port scan)') +
            ' · ' + (info.hosts || 0) + ' hosts found · ' + secondsToHms(elapsed);
    } else {
        banner.classList.add('hidden');
    }

    var lastScan = st && st.lastscan;
    var label = document.getElementById('lastScanLabel');
    if (lastScan && lastScan.runstats) {
        label.innerHTML = '<i class="clock outline icon"></i>Last scan ' +
            esc(lastScan.runstats.startstr || '') + ' · ' +
            esc(lastScan.runstats.hosts_found !== undefined ? lastScan.runstats.hosts_found : (lastScan.hosts ? lastScan.hosts.up : '?')) + ' hosts · ' +
            esc(secondsToHms(lastScan.runstats.elapsed));
    } else {
        label.innerHTML = '<i class="clock outline icon"></i>No scan has been completed yet';
    }
}

function renderFooter() {
    var st = S.status || {};
    document.getElementById('footer').innerHTML =
        '<span>homenetmon v' + esc(st.version || '?') + '</span>' +
        (st.nmapversion ? '<span>nmap ' + esc(st.nmapversion) + '</span>' : '') +
        '<span>local ' + esc(st.localip || '?') + '</span>' +
        '<span>scanned subnet ' + esc(st.subnet || '?') + '</span>' +
        '<span>uptime ' + esc(secondsToHms(st.uptime)) + '</span>' +
        '<span style="margin-left:auto">refresh every ' + esc(st.monitorinterval || '0') + 's</span>';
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
    var dotClass = offline ? 'off' : (latency < 0 ? 'warn' : '');
    var seenFresh = (Date.now() - (host.lastseen || 0)) < 120000;

    var out = '<tr class="' + (offline ? 'offline' : '') + '" data-mac="' + attr(host.mac) + '">';
    out += '<td class="col-status"><span class="statusdot ' + dotClass + '" title="' +
        attr(offline ? 'Offline, last seen ' + ago(host.lastseen) : 'Online, ' + latText) + '"></span></td>';

    out += '<td><div class="hostcell"><i class="' + attr(deviceIcon(host)) + ' icon devicon"></i><div style="min-width:0">' +
        '<div class="namerow"><input class="nameinput" data-mac="' + attr(host.mac) + '" data-original="' + attr(name) + '" value="' + attr(name) + '" placeholder="' + attr(suggested || 'unnamed device') + '" spellcheck="false" title="Click to rename, press Enter to save"></div>';
    if (otherNames.length > 0) {
        out += '<div class="detected">' + otherNames.map(function (n) { return esc(n); }).join(' · ') + '</div>';
    }
    out += '</div></div></td>';

    out += '<td><div class="ipcell"><span class="mono">' + esc(host.ipaddr) + '</span></div>' +
        '<div class="lat ' + latClass + '">' + esc(latText) + (offline ? '' : ' · ' + esc(ago(host.lastseen))) + '</div></td>';

    out += '<td class="col-mac"><span class="mono">' + esc(host.mac) + '</span>' +
        (host.vendor ? '<div class="vendor">' + esc(host.vendor) + '</div>' : '') + '</td>';

    out += '<td>' + renderPorts(host) + '</td>';

    out += '<td class="col-seen"><span class="ago' + (seenFresh ? ' fresh' : '') + '" title="First seen ' + attr(ago(host.firstseen)) + '">' +
        esc(ago(host.lastseen)) + '</span></td>';

    out += '<td><div class="rowactions">' +
        '<button title="Copy IP" data-action="copy" data-value="' + attr(host.ipaddr) + '"><i class="copy outline icon"></i></button>' +
        '<button title="Scan this host" data-action="scan-host"><i class="sync alternate icon"></i></button>' +
        '<button title="Ping" data-action="ping"><i class="heartbeat icon"></i></button>' +
        '<button class="del" title="Delete host" data-action="delete"><i class="trash alternate icon"></i></button>' +
        '</div></td>';
    out += '</tr>';
    return out;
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
        toast(['Cannot reach the application', error.message || ''], 'error');
    }
}

async function loadStatus() {
    try {
        S.status = await api('/api/status');
        S.scanning = !!S.status.scanning;
        if (S.scanSignature !== signature() + JSON.stringify(S.status.scan) + S.scanning) {
            S.scanSignature = signature() + JSON.stringify(S.status.scan) + S.scanning;
        }
        renderTopbar();
        renderFooter();
    } catch (error) {
        toast(['Application is not available', error.message || ''], 'error');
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
            // the scan may have finished between the click and the request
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
        var data = await post('/api/setname', { mac: mac, newname: value });
        input.classList.remove('saving');
        if (data.err) { toast(data.err, 'error'); input.value = input.dataset.original; return; }
        input.dataset.original = value;
        if (S.hosts[mac]) S.hosts[mac].name = value;
        toast(['Name saved', value || 'cleared'], 'success');
        render();
    } catch (error) {
        input.classList.remove('saving');
        toast(['Unable to save the name', error.message || ''], 'error');
    }
}

async function deleteHost(mac, ipaddr) {
    confirmModal('Delete host', 'Delete ' + esc(ipaddr) + ' (' + esc(mac) + ')?<br><span style="color:#8695ab">The device will reappear on the next scan if it is still online.</span>',
        async function () {
            var data = await post('/api/deletehost', { mac: mac, ip: ipaddr });
            if (data.err) { toast(data.err, 'error'); return; }
            delete S.hosts[mac];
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
    var defSpeed = (S.settings && S.settings.speed) || 5;
    var defPorts = (S.settings && S.settings.ports) || 1000;
    var defUdp = (S.settings && S.settings.udpports) || 20;
    var html = '<div class="modal-head"><i class="bolt icon" style="color:#3b82f6"></i>Scan ' + esc(isHost ? host.ipaddr : (S.status ? S.status.subnet : 'network')) + '</div>' +
        '<div class="modal-body">';
    if (!isHost) {
        html += '<div class="radio-cards">' +
            '<div class="radio-card active" data-scanmode="discovery"><b><i class="search icon"></i> Quick discovery</b>' +
            '<span>Finds every device using ARP and mDNS. Takes a few seconds and is safe to run often.</span></div>' +
            '<div class="radio-card" data-scanmode="portscan"><b><i class="plug icon"></i> Full port scan</b>' +
            '<span>Scans ports on every host. Much slower — minutes on a /24 network.</span></div></div>';
    } else {
        html += '<div class="radio-cards"><div class="radio-card active" style="cursor:default"><b><i class="plug icon"></i> Port scan</b>' +
            '<span>Rescan open ports of ' + esc(host.name || host.ipaddr) + '.</span></div></div>';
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
        '<div class="field"><label>UDP ports</label><select id="scanUdp">' +
        '<option value="0">none — fastest</option>' +
        '<option value="20">top 20 (recommended)</option>' +
        '<option value="50">top 50</option>' +
        '<option value="100">top 100 (slow)</option>' +
        '<option value="1000">top 1000 (very slow)</option></select>' +
        '<div class="hint">UDP scans are much slower than TCP. Most devices need only a few.</div></div>' +
        '</div>' +
        '<div class="modal-actions"><button class="btn" data-action="modal-close">Cancel</button>' +
        '<button class="btn primary" data-action="start-scan" data-mac="' + attr(mac || '') + '"><i class="bolt icon"></i>Start scan</button></div>';
    openModal(html);

    var mode = isHost ? 'portscan' : 'discovery';
    document.getElementById('scanSpeed').value = defSpeed;
    document.getElementById('scanPorts').value = String(defPorts);
    document.getElementById('scanUdp').value = String(defUdp);
    document.querySelectorAll('[data-scanmode]').forEach(function (el) {
        el.onclick = function () {
            mode = el.dataset.scanmode;
            document.querySelectorAll('[data-scanmode]').forEach(function (x) { x.classList.remove('active'); });
            el.classList.add('active');
            var portsel = document.getElementById('scanPorts').parentElement;
            portsel.style.opacity = mode === 'discovery' ? '.4' : '1';
            document.getElementById('scanSpeed').parentElement.style.opacity = mode === 'discovery' ? '.4' : '1';
            document.getElementById('scanUdp').parentElement.style.opacity = mode === 'discovery' ? '.4' : '1';
        };
    });
    S.scanDialogMode = mode;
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
        '<div class="field"><label>UI refresh interval (seconds)</label><input type="number" id="setMonitor" min="0" max="3600" value="' + attr(s.monitorinterval || 30) + '"><div class="hint">0 disables automatic refresh</div></div>' +
        '</div>' +
        '<h4 class="sect">Scheduled scan</h4>' +
        '<div class="grid2">' +
        '<div class="field"><label>Cron expression</label><input type="text" id="setCron" value="' + attr(s.cronexpr || '30 3 * * *') + '">' +
        '<div class="hint">minute hour day month weekday — e.g. <code>30 3 * * *</code></div></div>' +
        '<div class="field"><label>&nbsp;</label><div class="checkrow"><input type="checkbox" id="setCronEnable"' + (s.cronenable ? ' checked' : '') + '><label for="setCronEnable">Enable scheduled scan</label></div></div>' +
        '</div>' +
        '<div class="hint" style="margin-top:4px">Version ' + esc(s.version || '?') + ' · nmap ' + esc(s.nmapversion || 'unknown') + '</div>' +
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
        cronexpr: document.getElementById('setCron').value,
        cronenable: document.getElementById('setCronEnable').checked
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
        '<p style="color:#8695ab;margin-top:0">Host data contains custom names, ports and history.</p>' +
        '<div class="field"><label>Export</label><div style="display:flex;gap:8px">' +
        '<button class="btn" data-action="export-json"><i class="file code outline icon"></i>JSON</button>' +
        '<button class="btn" data-action="export-csv"><i class="file excel outline icon"></i>CSV</button></div></div>' +
        '<div class="field"><label>Import</label>' +
        '<input type="file" id="importFile" accept=".json,application/json" style="display:none">' +
        '<button class="btn" data-action="import-json"><i class="upload icon"></i>Choose JSON file…</button>' +
        '<div class="hint">Import replaces the host database with the file contents.</div></div>' +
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
    var cols = ['IP Address', 'MAC Address', 'Custom name', 'Detected names', 'Vendor', 'TCP ports', 'UDP ports', 'Latency', 'Last seen'];
    var rows = [cols.map(function (c) { return '"' + c + '"'; }).join(',')];
    var stamp = new Date().toISOString().slice(0, 10);
    Object.keys(S.hosts).forEach(function (mac) {
        var h = S.hosts[mac];
        if (!h) return;
        var tcp = Object.keys((h.ports && h.ports.tcp) || {}).join(' ');
        var udp = Object.keys((h.ports && h.ports.udp) || {}).join(' ');
        var row = [
            h.ipaddr, h.mac, h.name || '', detectedNames(h).join(' / '), h.vendor || '', tcp, udp,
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
        var json = JSON.parse(text);
        var data = await post('/api/importhostsjson', json);
        if (data.err) { toast(data.err, 'error'); return; }
        closeModal();
        toast(data.msg, 'success');
        await loadHosts();
    } catch (error) {
        toast(['Import failed', error.message || 'invalid JSON file'], 'error');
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
        '</div></div><div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div>';
    openModal(html, 'small');
}

function aboutDialog() {
    var st = S.status || {};
    openModal('<div class="modal-head"><i class="info circle icon"></i>About homenetmon</div><div class="modal-body">' +
        '<p style="color:#8695ab;line-height:1.6;margin-top:0">Home network scanner and monitor. Discovers devices with nmap ARP sweeps, ' +
        'mDNS and the kernel neighbour table, then keeps track of their open ports and availability.</p>' +
        '<div class="statgrid">' +
        '<div><span>Version</span><b>' + esc(st.version || '?') + '</b></div>' +
        '<div><span>nmap</span><b>' + esc(st.nmapversion || 'unknown') + '</b></div>' +
        '<div><span>Subnet</span><b>' + esc(st.subnet || '?') + '</b></div>' +
        '<div><span>Local IP</span><b>' + esc(st.localip || '?') + '</b></div>' +
        '<div><span>Hosts</span><b>' + esc((st.hosts || {}).total || 0) + '</b></div>' +
        '<div><span>Uptime</span><b>' + esc(secondsToHms(st.uptime)) + '</b></div>' +
        '</div></div><div class="modal-actions"><button class="btn" data-action="modal-close">Close</button></div>');
}

/* ------------------------------------------------------------------ events */
document.addEventListener('click', function (event) {
    var el = event.target.closest('[data-action]');
    if (!el) return;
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
                udpports: document.getElementById('scanUdp').value
            };
            var mode = host ? 'portscan' : S.scanDialogMode;
            closeModal();
            if (mode === 'discovery') { opts.ports = 0; opts.udpports = 0; runScan('subnet', 'discovery', opts); }
            else runScan(host ? host.ipaddr : 'subnet', 'portscan', opts);
            break;
        }
        case 'settings': settingsDialog(); break;
        case 'save-settings': saveSettings(); break;
        case 'import-export': importExportDialog(); break;
        case 'export-json': download(JSON.stringify(S.hosts, null, 2), 'homenetmon_hosts_' + new Date().toISOString().slice(0, 10) + '.json', 'application/json'); break;
        case 'export-csv': hostsCSV(); break;
        case 'import-json': document.getElementById('importFile').click(); break;
        case 'scan-stats': statsDialog(); break;
        case 'about': aboutDialog(); break;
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

document.addEventListener('change', function (event) {
    if (event.target.classList.contains('nameinput')) {
        saveName(event.target);
    }
});

document.addEventListener('keydown', function (event) {
    var input = event.target;
    if (!input.classList || !input.classList.contains('nameinput')) {
        if (event.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'SELECT') {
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
    await loadStatus();
    var interval = ((S.status && S.status.monitorinterval) || 0) * 1000;
    if (!S.scanning && interval > 0 && document.visibilityState === 'visible') {
        if (Date.now() - S.lastSweep >= interval) {
            S.lastSweep = Date.now();
            try {
                var res = await post('/api/pingall', {});
                if (!res.err) await loadHosts();
            } catch (e) { /* ignore transient errors */ }
        }
        // status counters can change without a full sweep (hosts ageing out)
        var sig = signature();
        if (sig !== S.dataSignature) await loadHosts();
    }
    if (S.scanning) {
        var sig2 = signature();
        if (sig2 !== S.dataSignature) await loadHosts();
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

boot();
