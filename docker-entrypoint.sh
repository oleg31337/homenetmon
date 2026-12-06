#!/bin/sh
# Runs as root only long enough to prepare the app data volume for the
# unprivileged "node" user, then drops privileges. The Redis container keeps its
# own volume, so the two processes never fight over file ownership.
set -e

DATA="${DATA_PATH:-/data}"
LEGACY="${LEGACY_DATA_PATH:-/legacy}"

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA"
    chown -R node:node "$DATA" 2>/dev/null || true
    # migrate app-options.json from the old shared volume (2.1 and earlier)
    if [ -d "$LEGACY" ] && [ ! -f "$DATA/app-options.json" ] && [ -f "$LEGACY/app-options.json" ]; then
        cp -f "$LEGACY/app-options.json" "$DATA/app-options.json" || true
        chown node:node "$DATA/app-options.json" 2>/dev/null || true
        echo "migrated app-options.json from the legacy shared volume"
    fi
    exec su-exec node "$@"
fi

exec "$@"
