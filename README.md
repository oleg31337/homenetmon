# homenetmon
## Home network scanner and monitor dashboard
Full stack Node.js/JavaScript application that scans your local network using nmap and shows your devices in a compact and simple way.

## Features
 * Fast device discovery using nmap ARP sweeps, mDNS and the kernel neighbour table — devices that do not answer ICMP are still found
 * Full port scans with TCP and UDP support (the UDP port count is configurable, so scans stay fast)
 * Automatic scheduled scans
 * Custom names for your hosts, detected mDNS/NetBIOS/DNS names as suggestions
 * Online/offline tracking with last seen time for every device
 * Instant filtering across names, IPs, vendors and open ports
 * On-demand re-scanning of individual hosts or the entire subnet, with abort
 * On-demand pinging of hosts with ICMP and ARP protocols
 * Scan history with per-scan statistics
 * Import/export of host data as JSON, export as CSV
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
**Note:** You do not need to stop the application before editing the configuration file unless you are changing Redis URL. The app detects the change and reloads configuration within 30 seconds or so. If you change Redis URL, restart the app.

Available options are:
 * HTTPport: Port that the application will listen on. You will connect to this port with your web browser. 30450 is used by default.
 * APP_SESSION_SECRET: Random string, kept for compatibility with older versions.
 * SUBNET: Your subnet with network mask, e.g. 192.168.1.0/24. The application tries to guess your subnet on the first start.
 * NMAP_SPEED: nmap timing template, 1 (slow) to 5 (fast). Faster may skip some slow ports.
 * NMAP_PORTS: Number of top TCP ports to scan (from the nmap popular ports list https://nmap.org/book/nmap-services.html).
   The port list is generated from nmap's own services table and passed to nmap with `-p`, so it works with every nmap build.
   By default the top 1000 TCP ports are used. 65535 means every port, which is very slow.
 * NMAP_UDP_PORTS: Number of top UDP ports to scan, 20 by default. UDP scanning is much slower than TCP; set it to 0 to disable UDP entirely.
 * NMAP_TIMEOUT: Kill a single nmap run after this many seconds (default 3600).
 * NMAP_CMD_SCAN: nmap command line used for full port scans. Do not change unless you know what you are doing.
 * NMAP_CMD_SWEEP: nmap command line used for fast discovery (host up detection). Do not change unless you know what you are doing.
 * NPING_CMD: nping command line used for ARP ping. Do not change unless you know what you are doing.
 * NMAP_CRON: CRON expression for scheduled full network scans. https://en.wikipedia.org/wiki/Cron
   By default it runs at 3:30 AM every day — "30 03 * * *"
   **Note:** The JavaScript cron implementation counts months from 0 to 11. Keep that in mind.
 * NMAP_CRON_ENABLE: true/false, whether to schedule regular full network scans
 * MONITOR_INTERVAL: How often the web UI refreshes host availability, in seconds (default 30, 0 disables it). Each refresh is one quick ARP sweep on the server, not one ping per host.
 * REDIS_URL: URL of the Redis database. Required.
 * KEEP_STATS_HISTORY: Keep n days of scan statistics history
 * FIRST_RUN: First run indicator, shows the settings dialog in the browser on the first start. For internal use, leave at 0.

**Note:** Subnet address, nmap parameters, scan schedule and the UI refresh interval can be set from the application web page.
**Note:** For the CRON expression, months are counted from 0 to 11 (quirk of the cron package for node.js).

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
 * The app supports persistent storage, mount the /data folder from inside the container to keep application options and hosts data.
 * The docker compose file included in this repository can be used to build and run the application with `docker compose up -d`.
 * Docker compose runs a redis container that mounts the same /data volume.
 * Docker networking limits raw packet delivery, so the container uses the host network. That can create TCP port conflicts and has security implications. It will not work in Docker Desktop for Windows or WSL.
 * The application binds to port 30450 of the Docker host.
 * You can also use this docker-compose.yml:
```yaml
---
services:
  homenetmon:
    container_name: homenetmon
    image: oleg31337/homenetmon:latest
    restart: unless-stopped
    cap_add: ["ALL"]
    volumes:
      - homenetmon-data:/data
    network_mode: host
    environment:
      - DEBUG=true
      - DATA_PATH=/data
  redis:
    image: redis:latest
    container_name: homenetmon-redis
    restart: unless-stopped
    network_mode: host
    volumes:
      - homenetmon-data:/data
    command: redis-server --save 60 1 --port 30451 --dbfilename redis.rdb --dir /data
volumes:
  homenetmon-data:
```

## Scanning notes
 * Discovery scans (`-sn -PR`) take a few seconds on a /24 network and only need ARP, so they work even when ICMP is filtered.
 * Full port scans are much slower: nmap scans every selected port on every host. Start with the top 100 TCP ports and 20 UDP ports; raise them only for hosts that need it.
 * Devices that block ARP replies and mDNS cannot be discovered at all — that is a property of the network, not of this app.
 * Hosts are never deleted automatically. A device that is switched off stays in the list, marked offline, until you delete it.

## This application is not intended for business or professional use. Its main purpose is to monitor your home network, so no implicit or explicit guarantees are provided for functionality or security. It was not designed with security or stability in mind. Please read LICENSE file for more information regarding responsibilities.
