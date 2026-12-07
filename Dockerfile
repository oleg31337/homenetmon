FROM node:24-alpine
LABEL version="2.2.3"
WORKDIR /app

# nmap plus the network tools the app shells out to. libcap/su-exec let the app
# run as the unprivileged "node" user while nmap still gets raw sockets.
RUN apk add --no-cache \
        avahi-tools \
        iproute2 \
        net-tools \
        iputils \
        curl \
        nmap \
        nmap-ncat \
        nmap-nping \
        nmap-scripts \
        nmap-nselibs \
        libcap \
        su-exec \
        bash && \
    nmap --script-updatedb && \
    setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap && \
    setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nping

# install dependencies first so source edits do not invalidate the layer
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY . /app
RUN chmod +x /app/docker-entrypoint.sh && mkdir -p /data && chown -R node:node /app /data

ENV DATA_PATH=/data
ENV NODE_ENV=production

# the entry point fixes /data ownership and then drops to the "node" user
ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["node", "app.mjs"]
HEALTHCHECK --interval=1m --timeout=3s --retries=3 CMD curl -f http://localhost:30450/api/healthcheck || exit 1
