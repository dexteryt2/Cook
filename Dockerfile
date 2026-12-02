# 3x-ui behind an HTTP-only platform (cloady, Railway, ...).
#
# The panel itself is the OFFICIAL, UNMODIFIED 3x-ui image. This file only adds
# nginx + a small sync script on top, so every rebuild picks up the latest
# 3x-ui release. Pin a version (same idea as `install.sh v3.7.0`) with:
#   --build-arg XUI_VERSION=v3.7.0
ARG XUI_VERSION=latest
FROM ghcr.io/mhsanaei/3x-ui:${XUI_VERSION}

RUN apk add --no-cache nginx python3 \
 && mkdir -p /app/edge /tmp/edge-nginx

COPY overlay/edge-sync.py /app/edge/edge-sync.py
COPY overlay/edge-procfs.py /app/edge/edge-procfs.py
COPY overlay/edge-entrypoint.sh /app/edge/edge-entrypoint.sh
RUN chmod +x /app/edge/edge-entrypoint.sh /app/edge/edge-sync.py /app/edge/edge-procfs.py

ENV EDGE_PORT="8880"
# IP-limit enforcement (fail2ban) is not used here; do not start it.
ENV XUI_ENABLE_FAIL2BAN="false"
# Optional. Empty = learned automatically from the first request to the panel.
ENV PUBLIC_DOMAIN=""
# CDN (Arvan) inbound: created once at first boot. Links are printed in the app logs.
ENV EDGE_AUTO_INBOUND="true"
ENV EDGE_CDN_DOMAIN="nl-as1.dexteryt.ir"
# Keep "off" until the domain is added in Railway and shows the green check.
# Then set EDGE_DOMAIN_READY=on in Railway Variables and restart: the CDN inbound + links are created.
ENV EDGE_DOMAIN_READY="off"

EXPOSE 8880
# Railway forbids the VOLUME keyword: add a Railway Volume mounted at /etc/x-ui instead.
ENTRYPOINT [ "/app/edge/edge-entrypoint.sh" ]
CMD [ "./x-ui" ]
