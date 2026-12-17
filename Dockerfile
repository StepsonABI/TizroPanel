# MadarPanel — Docker image (panel + Xray-core in one container)
#
#   docker build -t madar .
#   docker compose up -d        (see docker-compose.yml)
#
# The panel and Xray run side by side; a small shell loop restarts Xray
# whenever the panel rewrites data/xray.json, because there is no systemd
# in the container (MADAR_XRAY_SERVICE=none).
FROM alpine:3.21

ARG TARGETARCH
# Pin an Xray version if you want: --build-arg XRAY_VERSION=v25.1.1
ARG XRAY_VERSION=latest

RUN apk add --no-cache python3 ca-certificates curl unzip openssl tzdata \
    && addgroup -S madar \
    && adduser -S -D -H -h /opt/madar -s /sbin/nologin -G madar madar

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

WORKDIR /opt/madar
COPY panel.py demo.html ./
COPY vendor/ ./vendor/
RUN mkdir -p /data && chown -R madar:madar /opt/madar /data

ENV MADAR_HOST=0.0.0.0 \
    MADAR_PORT=2087 \
    MADAR_DATA_DIR=/data \
    MADAR_XRAY_BIN=/usr/local/bin/xray \
    MADAR_XRAY_CONFIG=/data/xray.json \
    MADAR_XRAY_SERVICE=none \
    MADAR_FAIL2BAN_LOG=/data/fail2ban.log \
    XRAY_LOCATION_ASSET=/usr/local/share/xray \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
# Optional, set in compose: MADAR_ADMIN_USER, MADAR_ADMIN_PASSWORD,
# MADAR_BASE_PATH=/secret, MADAR_PUBLIC_HOST, MADAR_API_TOKEN,
# MADAR_SSL_CERT / MADAR_SSL_KEY (mount the files read-only).

USER madar
VOLUME ["/data"]
EXPOSE 2087

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os,urllib.request; \
url='http://127.0.0.1:%s%s/' % (os.environ.get('MADAR_PORT','2087'), os.environ.get('MADAR_BASE_PATH','')); \
urllib.request.urlopen(url, timeout=3)" || exit 1

# Generate the Xray config, run Xray (restarting it when the config file
# changes), and serve the panel in the foreground.
CMD ["sh", "-c", "\
mkdir -p \"$MADAR_DATA_DIR\"; \
touch \"$MADAR_FAIL2BAN_LOG\" 2>/dev/null || true; \
python3 panel.py gen-config || true; \
( last=''; \
  while true; do \
    xray run -config \"$MADAR_XRAY_CONFIG\" & pid=$!; \
    last=\"$(md5sum \"$MADAR_XRAY_CONFIG\" 2>/dev/null)\"; \
    while kill -0 \"$pid\" 2>/dev/null; do \
      now=\"$(md5sum \"$MADAR_XRAY_CONFIG\" 2>/dev/null)\"; \
      if [ \"$now\" != \"$last\" ]; then break; fi; \
      sleep 2; \
    done; \
    kill \"$pid\" 2>/dev/null || true; \
    wait \"$pid\" 2>/dev/null || true; \
    sleep 1; \
  done ) & \
exec python3 panel.py serve"]
