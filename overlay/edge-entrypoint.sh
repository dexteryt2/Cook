#!/bin/sh
# Starts nginx (single public HTTP port) and the route/host sync loop, then hands
# over to the stock 3x-ui entrypoint untouched.
EDGE_PORT="${EDGE_PORT:-8880}"
export EDGE_PORT

# Railway cannot create volumes from repo files. Warn loudly if /etc/x-ui is not a mount,
# because the panel DB (users, inbounds, CDN state) would be wiped on every redeploy.
if ! grep -q " /etc/x-ui " /proc/mounts 2>/dev/null; then
    echo "[edge] WARNING: /etc/x-ui is not a persistent volume. Add a Railway Volume with mount path /etc/x-ui or all data is lost on redeploy." >&2
fi

# Dashboard shows this container (CPU quota, RAM limit, uptime) instead of the
# host: give 3x-ui a container-scoped proc root through its own HOST_PROC switch.
if [ "${EDGE_SCOPED_STATS:-true}" = "true" ]; then
    if python3 /app/edge/edge-procfs.py --once; then
        export HOST_PROC=/tmp/edge-proc
        (
            while true; do
                python3 -u /app/edge/edge-procfs.py
                echo "[edge] edge-procfs exited, restarting in 2s" >&2
                sleep 2
            done
        ) &
    else
        echo "[edge] container-scoped dashboard stats not available; the dashboard will show host numbers" >&2
    fi
fi

if [ "${EDGE_ENABLE:-true}" = "true" ]; then
    mkdir -p /app/edge /tmp/edge-nginx/body /tmp/edge-nginx/proxy /tmp/edge-nginx/fastcgi /tmp/edge-nginx/uwsgi /tmp/edge-nginx/scgi

    # Render BEFORE nginx starts so it boots with a valid config.
    python3 /app/edge/edge-sync.py --once || echo "[edge] initial render failed; using built-in defaults" >&2

    echo "[edge] starting nginx on ${EDGE_PORT} (supervised)"
    (
        while true; do
            nginx -c /app/edge/nginx.conf -g 'daemon off;'
            echo "[edge] nginx exited, restarting in 2s" >&2
            sleep 2
        done
    ) &

    python3 -u /app/edge/edge-sync.py &
fi

exec /app/DockerEntrypoint.sh "$@"
