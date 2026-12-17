# NexusPanel — Docker image (panel + Xray-core in one container)
#
#   docker build -t nexus .
#   docker compose up -d        (see docker-compose.yml)
#
# The panel and Xray run side by side; a small shell loop restarts Xray
# whenever the panel rewrites data/xray.json, because there is no systemd
# in the container (NEXUS_XRAY_SERVICE=none).
FROM alpine:3.21

ARG TARGETARCH
# Pin an Xray version if you want: --build-arg XRAY_VERSION=v25.1.1
ARG XRAY_VERSION=latest

RUN apk add --no-cache python3 ca-certificates curl unzip openssl tzdata \
    && addgroup -S nexus \
    && adduser -S -D -H -h /opt/nexus -s /sbin/nologin -G nexus nexus

# Xray-core (sha256 verified against the release .dgst when available)
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=64 ;; \
      arm64) arch=arm64-v8a ;; \
      arm)   arch=arm32-v7a ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$XRAY_VERSION" = "latest" ]; then \
      url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${arch}.zip"; \
    else \
      url="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-${arch}.zip"; \
    fi; \
    curl -fL --retry 3 -o /tmp/xray.zip "$url"; \
    if curl -fsSL -o /tmp/xray.zip.dgst "${url}.dgst"; then \
      expected="$(grep -i 'SHA2-256' /tmp/xray.zip.dgst | grep -oE '[0-9a-fA-F]{64}' | head -n 1)"; \
      actual="$(sha256sum /tmp/xray.zip | awk '{print $1}')"; \
      if [ -n "$expected" ] && [ "$actual" != "$expected" ]; then \
        echo "Xray sha256 mismatch: $actual != $expected" >&2; exit 1; \
      fi; \
      echo "Xray sha256 verified"; \
    else \
      echo "WARNING: no .dgst checksum available; continuing unverified" >&2; \
    fi; \
    unzip -o -q /tmp/xray.zip -d /tmp/xray; \
    install -m 755 /tmp/xray/xray /usr/local/bin/xray; \
    mkdir -p /usr/local/share/xray; \
    for f in geoip.dat geosite.dat; do \
      if [ -f "/tmp/xray/$f" ]; then install -m 644 "/tmp/xray/$f" "/usr/local/share/xray/$f"; fi; \
    done; \
    rm -rf /tmp/xray /tmp/xray.zip /tmp/xray.zip.dgst; \
    /usr/local/bin/xray version

WORKDIR /opt/nexus
COPY panel.py demo.html ./
COPY vendor/ ./vendor/
RUN mkdir -p /data && chown -R nexus:nexus /opt/nexus /data

ENV NEXUS_HOST=0.0.0.0 \
    NEXUS_PORT=2087 \
    NEXUS_DATA_DIR=/data \
    NEXUS_XRAY_BIN=/usr/local/bin/xray \
    NEXUS_XRAY_CONFIG=/data/xray.json \
    NEXUS_XRAY_SERVICE=none \
    NEXUS_FAIL2BAN_LOG=/data/fail2ban.log \
    XRAY_LOCATION_ASSET=/usr/local/share/xray \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
# Optional, set in compose: NEXUS_ADMIN_USER, NEXUS_ADMIN_PASSWORD,
# NEXUS_BASE_PATH=/secret, NEXUS_PUBLIC_HOST, NEXUS_API_TOKEN,
# NEXUS_SSL_CERT / NEXUS_SSL_KEY (mount the files read-only).

USER nexus
VOLUME ["/data"]
EXPOSE 2087

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os,urllib.request; \
url='http://127.0.0.1:%s%s/' % (os.environ.get('NEXUS_PORT','2087'), os.environ.get('NEXUS_BASE_PATH','')); \
urllib.request.urlopen(url, timeout=3)" || exit 1

# Generate the Xray config, run Xray (restarting it when the config file
# changes), and serve the panel in the foreground.
CMD ["sh", "-c", "\
mkdir -p \"$NEXUS_DATA_DIR\"; \
touch \"$NEXUS_FAIL2BAN_LOG\" 2>/dev/null || true; \
python3 panel.py gen-config || true; \
( last=''; \
  while true; do \
    xray run -config \"$NEXUS_XRAY_CONFIG\" & pid=$!; \
    last=\"$(md5sum \"$NEXUS_XRAY_CONFIG\" 2>/dev/null)\"; \
    while kill -0 \"$pid\" 2>/dev/null; do \
      now=\"$(md5sum \"$NEXUS_XRAY_CONFIG\" 2>/dev/null)\"; \
      if [ \"$now\" != \"$last\" ]; then break; fi; \
      sleep 2; \
    done; \
    kill \"$pid\" 2>/dev/null || true; \
    wait \"$pid\" 2>/dev/null || true; \
    sleep 1; \
  done ) & \
exec python3 panel.py serve"]
