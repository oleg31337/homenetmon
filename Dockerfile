FROM node:24-alpine
LABEL version="2.1"
USER root
WORKDIR /app

# Install nmap and the network tools the app shells out to
RUN apk update && \
    apk add --no-cache \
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
        bash && \
    nmap --script-updatedb

# install dependencies first so source edits do not invalidate the layer
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY . /app

ENV DATA_PATH=/data
ENV NODE_ENV=production

ENTRYPOINT ["node"]
CMD ["app.mjs"]
HEALTHCHECK --interval=1m --timeout=3s --retries=3 CMD curl -f http://localhost:30450/api/healthcheck || exit 1
