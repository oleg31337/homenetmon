# homenetmon
## Home network scanner and monitor dashboard
Full stack Node.js/JavaScript application that scans your local network using nmap and shows your devices in a compact and simple way.

## Features
 * Fast device discovery using nmap ARP sweeps, mDNS and the kernel neighbour table — devices that do not answer ICMP are still found
 * Full port scans with TCP and UDP support, optional service/version detection (`-sV`)
 * Background monitor: one cheap ARP sweep per interval keeps availability and latency current and notices devices going down or coming back
 * Automatic scheduled port scans (cron)
 * Custom names, tags and free-form notes per host
 * Detected mDNS / NetBIOS / DNS names as suggestions, vendor lookup from the nmap OUI table
 * Online/offline state, latency, first seen and last seen for every device
 * Change history per host (IP address and port set over time)
 * Wake-on-LAN for any known device
 * Bulk actions: scan, tag, archive, wake or delete several hosts at once, with a header select-all checkbox
 * Optional notifications on new device / host down / host up / new open ports (webhook, Zabbix trapper, e-mail)
 * Optional single-password login, configured from `.env`
 * Automatic archiving of stale hosts
 * Instant filtering across names, IPs, vendors, ports and tags
 * Import/export of host data as JSON, import and export as CSV
 * Responsive dark web UI, no build step
 * Docker support (scroll to the end)

## Installation
Currently only Linux operating systems are supported.
1. Install Node.js version 18 or newer. https://nodejs.org/en/download/package-manager/
2. Install nmap from your Linux package repository (e.g., `apt -y install nmap`)
3. Install nping from your Linux package repository if it is not already provided by the nmap package (e.g., `apt -y install nping`)
   **Note:** It is better to download latest version of nmap and nping from the official web site: https://nmap.org/
4. Install Redis database. Any recent version will do, make sure its config file makes it listen on port 30451 on the localhost interface.
   **Note:** Redis is mandatory, hosts data and scan history are stored there.
5. Git clone the app from here https://github.com/oleg31337/homenetmon to a folder on local drive, for example /opt/homenetmon
   For example: `git clone https://github.com/oleg31337/homenetmon homenetmon`
6. Go into the application folder and run `npm install` to install required node modules
7. Run as root the `set_permissions.sh` script to grant permissions for nmap and node.js to allow binding to network sockets

### Install as a systemd service
1. Run script `sudo install_service.sh` and follow prompts. You can run the service as your user account, or the script can create a service account.
2. Make sure that the service account owns the application folder, otherwise it won't start.

### Uninstall systemd service
1. Run script `sudo install_service.sh -u` to uninstall the service. This will stop the app and remove the systemd service.

## Configuration
Application configuration file app-options.json is created automatically on the first start of the application in the current folder (or in `$DATA_PATH`).
Most options can also be supplied through environment variables (that is how the docker setup does it); the environment wins over the file.
**Note:** You do not need to stop the application before editing the configuration file unless you are changing Redis URL. The app detects the change and reloads configuration within 30 seconds or so. If you change Redis URL, restart the app.

Available options are:
 * HTTPport: Port that the application will listen on. You will connect to this port with your web browser. 30450 is used by default.
 * SUBNET: Your subnet with network mask, e.g. 192.168.1.0/24. The application tries to guess your subnet on the first start.
 * NMAP_SPEED: nmap timing template, 1 (slow) to 5 (fast). Faster may skip some slow ports.
 * NMAP_PORTS: Number of top TCP ports to scan (from the nmap popular ports list https://nmap.org/book/nmap-services.html).
   The port list is generated from nmap's own services table and passed to nmap with `-p`, so it works with every nmap build.
   By default the top 1000 TCP ports are used. 65535 means every port, which is very slow.
 * NMAP_UDP_PORTS: Number of top UDP ports to scan, 20 by default. UDP scanning is much slower than TCP; set it to 0 to disable UDP entirely.
 * NMAP_TIMEOUT: Hard wall clock limit for a single nmap run, in seconds. 0 (the default) means no limit: a long scan runs until nmap finishes.
 * NMAP_IDLE_TIMEOUT: Stop a scan only when nmap made no progress for this many seconds (default 900). Progress means output **or** CPU time: a big scan can be silent for minutes while it works through ports, and that is not a hang. Only an nmap that neither prints nor burns CPU is killed.
 * NMAP_CMD_SCAN: nmap command line used for full port scans. Do not change unless you know what you are doing.
 * NMAP_CMD_SWEEP: nmap command line used for fast discovery (host up detection). Do not change unless you know what you are doing.
 * NPING_CMD: nping command line used for ARP ping. Do not change unless you know what you are doing.
 * NMAP_CRON: CRON expression for scheduled full network scans. https://en.wikipedia.org/wiki/Cron
   By default it runs at 3:30 AM every day — "30 03 * * *"
   **Note:** The JavaScript cron implementation counts months from 0 to 11. Keep that in mind.
 * NMAP_CRON_ENABLE: true/false, whether to schedule regular full network scans
 * MONITOR_INTERVAL: Seconds between background reachability sweeps (default 30). 0 disables the background monitor, the web UI then refreshes on demand.
 * SERVICE_DETECT: 1 to run `-sV` service/version detection on open ports (slower).
 * IPV6_ENABLE: 1 to show device IPv6 addresses taken from the kernel neighbour table.
 * AUTO_ARCHIVE_DAYS: Archive hosts not seen for N days (0 = never).
 * SCAN_ON_START: 1 to run a discovery scan when the application starts.
 * REDIS_URL: URL of the Redis database. Required.
 * KEEP_STATS_HISTORY: Keep n days of scan statistics history
 * FIRST_RUN: First run indicator, shows the settings dialog in the browser on the first start. For internal use, leave at 0.

**Note:** Subnet address, nmap parameters, scan schedule and the monitor interval can be set from the application web page.
**Note:** For the CRON expression, months are counted from 0 to 11 (quirk of the cron package for node.js).

### Login (optional)
Set one of these (environment or `.env`) to protect the dashboard with a single password:
```bash
# recommended: a scrypt hash — quote it, it contains $ characters
node scripts/hash-password.mjs 'my password'
ADMIN_PASSWORD_HASH='scrypt$16384$8$1$...'
# or the simplest thing that works:
ADMIN_PASSWORD=my-password
# optional; generated and stored in app-options.json when missing
SESSION_SECRET=random-string
```
Without either variable the dashboard stays open to anyone who can reach the port, exactly as before.

### Notifications (optional)
 * NOTIFY_WEBHOOK_URL — receives `{"title","message","text","event","host","timestamp"}` as JSON. Works as-is with ntfy topics, Home Assistant webhooks and similar bridges.
 * NOTIFY_ZABBIX_SERVER (`host:10051`), NOTIFY_ZABBIX_HOST, NOTIFY_ZABBIX_KEY — Zabbix trapper protocol, value `1` for up/new, `0` for down.
 * NOTIFY_SMTP_HOST / _PORT / _SECURE / _USER / _PASS, NOTIFY_EMAIL_FROM, NOTIFY_EMAIL_TO — plain e-mail.
 * NOTIFY_ON_NEW_DEVICE / NOTIFY_ON_HOST_DOWN / NOTIFY_ON_HOST_UP / NOTIFY_ON_NEW_PORT — 0 mutes a specific event.

## Running the application
1. Run `npm start`
2. Wait until the application starts the HTTP service, then open your browser and navigate to: http://your-host:30450/
   where 30450 is the port set in the app-options.json configuration file

### Running in debugging mode:
1. Run `npm run debug`
2. Run the tests with `npm test`

## Application data
The application stores hosts and scan statistics in the Redis database. Make sure to use regular redis dumps so you do not lose data on restart.

## Application logs
By default all logs are printed to stdout. When the app runs as a systemd service, the log is recorded by the systemd journal.

## Docker support
 * Docker image is supplied with this tag: oleg31337/homenetmon
 * `docker compose up -d --build` builds and starts the app plus a redis container.
 * The app container runs as the unprivileged `node` user. nmap and nping carry file capabilities and the container only needs `NET_RAW`, `NET_ADMIN` and `NET_BIND_SERVICE` (the old `cap_add: ALL` is gone).
 * Two volumes are used: `homenetmon-app` for `app-options.json` and `homenetmon-data` for the redis dump. Upgrading from 2.1 copies the old options file automatically on first start.
 * Docker networking limits raw packet delivery, so the container uses the host network. That can create TCP port conflicts and has security implications. It will not work in Docker Desktop for Windows or WSL.
 * The application binds to port 30450 of the Docker host.
 * Copy `.env.example` to `.env` to set the password and notification channels.
```yaml
---
services:
  homenetmon:
    container_name: homenetmon
    image: oleg31337/homenetmon:latest
    restart: unless-stopped
    cap_add: ["NET_RAW", "NET_ADMIN", "NET_BIND_SERVICE"]
    volumes:
      - homenetmon-app:/data
    network_mode: host
    environment:
      - DATA_PATH=/data
      - ADMIN_PASSWORD_HASH=${ADMIN_PASSWORD_HASH:-}
  redis:
    image: redis:latest
    container_name: homenetmon-redis
    restart: unless-stopped
    volumes:
      - homenetmon-data:/data
    command: redis-server --save 60 1 --port 30451 --dbfilename redis.rdb --dir /data
    ports:
      - "127.0.0.1:30451:30451"
volumes:
  homenetmon-data:
  homenetmon-app:
```

## Scanning notes
 * Select-all (header checkbox or the "Select all" button in the selection bar) plus Delete empties the database; the confirmation offers to start a fresh discovery scan immediately, so a clean rebuild is one click, and it asks before deleting anything.
 * A fast discovery sweep never removes hosts and never clears recorded ports: it only writes the fields it actually saw.
 * Long scans are never cut short: there is no wall clock limit by default, and nmap is stopped only when it stops making progress entirely — no output **and** no CPU time for 15 minutes. Both limits are adjustable under Settings → Scan timeouts, and while a scan runs the app logs every 5 minutes how long it has been going and how much CPU it used.
 * The scan dialog remembers the last speed / port counts / `-sV` choice per subnet in the browser (localStorage), so a repeated full scan does not have to be re-entered.
 * Click the "Last scan" text in the toolbar to see what nmap was actually told to do: the exact command line, the requested port counts, hosts up, the number of port probes, the runtime and nmap's exit code. A failed scan is reported in a red bar with nmap's own error message.
 * Discovery (`-sn -PR`) plus `/proc/net/arp` needs only ARP, so it also finds devices that filter ICMP. Sleeping devices make a sweep take anywhere between ~4 and ~20 seconds.
 * Full port scans write results as hosts come in, so the table fills while the scan runs and an aborted scan keeps what it already found.
 * Devices that block ARP replies and mDNS cannot be discovered at all — that is a property of the network, not of this app.
 * Hosts are never deleted automatically. A device that is switched off stays in the list, marked offline, until you delete or archive it.

## This application is not intended for business or professional use. Its main purpose is to monitor your home network, so no implicit or explicit guarantees are provided for functionality or security. It was not designed with security or stability in mind. Please read LICENSE file for more information regarding responsibilities.
