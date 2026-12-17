#!/usr/bin/env bash
# TizroPanel — installer / manager
# Xray management panel (this project's own code) — install, update and management.
# Operating systems (the package manager is detected automatically):
#   Ubuntu/Debian (apt) · Fedora (dnf) · CentOS/RHEL/AlmaLinux/Rocky
#   (dnf/yum) · Arch (pacman) · Alpine (apk + OpenRC; first: apk add bash)
# systemd is required on the rest; without systemd/OpenRC, use Docker
# (Dockerfile and docker-compose.yml next to this file).
#
#   sudo bash install.sh            → interactive menu
#   sudo bash install.sh install    → direct install
#   tizropanel                          → management menu (after install)
#
# Non-interactive settings via environment variables:
#   TIZROPANEL_PORT, TIZROPANEL_ADMIN_USER, TIZROPANEL_ADMIN_PASSWORD,
#   TIZROPANEL_RANDOM_CREDENTIALS=1 (random username and password),
#   TIZROPANEL_BASE_PATH=/secret or =random or TIZROPANEL_RANDOM_BASE_PATH=1,
#   TIZROPANEL_PUBLIC_HOST, TIZROPANEL_REPO, TIZROPANEL_DEV_BRANCH=dev,
#   TIZROPANEL_ASSUME_YES=1,
#   TIZROPANEL_XRAY_VERSION=vX.Y.Z (empty = latest), TIZROPANEL_XRAY_SHA256,
#   TIZROPANEL_SSL_DOMAIN + TIZROPANEL_SSL_EMAIL (certbot) or
#   TIZROPANEL_SSL_SELF_SIGNED=1 or TIZROPANEL_SSL_CERT + TIZROPANEL_SSL_KEY,
#   TIZROPANEL_CLOUDFLARE_API_TOKEN (Cloudflare DNS certificate),
#   TIZROPANEL_FAIL2BAN=1, TIZROPANEL_INSTALL_TUIC=1, TIZROPANEL_INSTALL_AMNEZIAWG=1
#   (or TIZROPANEL_SIDECARS=tuic,amneziawg)
# The install result is saved in /opt/tizropanel/install-result.env (chmod 600).
set -euo pipefail

INSTALL_DIR="/opt/tizropanel"
DATA_DIR="$INSTALL_DIR/data"
ENV_FILE="$INSTALL_DIR/.env"
RESULT_FILE="$INSTALL_DIR/install-result.env"
SSL_DIR="$INSTALL_DIR/ssl"
FAIL2BAN_LOG="$DATA_DIR/fail2ban.log"
XRAY_BIN="/usr/local/bin/xray"
XRAY_SHARE_DIR="/usr/local/share/xray"
XRAY_CONFIG="$DATA_DIR/xray.json"
SERVICE_USER="tizropanel"
BACKUP_DIR="/root/tizropanel-backups"
TUIC_BIN="/usr/local/bin/tuic-server"
TUIC_DIR="/etc/tuic"
AWG_GO_BIN="/usr/local/bin/amneziawg-go"
# Platform detection (detect_platform fills these in)
OS_ID=""
OS_VERSION=""
OS_ID_LIKE=""
PKG_MANAGER=""
SVC_MANAGER=""
DEFAULT_PORT="2087"
REPO_URL="${TIZROPANEL_REPO:-https://github.com/StepsonABI/TizroPanel.git}"
SANDBOX_MODE="${TIZROPANEL_SANDBOX:-auto}"
SANDBOX_OK=""
SANDBOX_WARNED=0
SRC_DIR=""
BACKUP_FILE=""
TMP_DIRS=()

# Real path of the script (when run from a file, not from a pipe)
SCRIPT_PATH=""
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  SCRIPT_PATH="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
fi

cleanup() {
  local d
  for d in "${TMP_DIRS[@]:-}"; do
    if [ -n "$d" ]; then rm -rf "$d"; fi
  done
}
trap cleanup EXIT

say() { printf '%s\n' "$*"; }
err() { printf '❌ %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "Run as root or with sudo."
  fi
}

# Read input from the terminal (even when the script was run from a pipe).
# EOF with empty input = error, so validation loops do not spin on closed stdin.
read_input() {
  local _var="$1" _prompt="$2" _val=""
  printf '%s' "$_prompt" >&2
  if [ -t 0 ]; then
    if ! read -r _val && [ -z "$_val" ]; then return 1; fi
  elif (exec 3</dev/tty) 2>/dev/null; then
    if ! read -r _val < /dev/tty && [ -z "$_val" ]; then return 1; fi
  else
    if ! read -r _val && [ -z "$_val" ]; then return 1; fi
  fi
  printf -v "$_var" '%s' "$_val"
}

read_secret() {
  local _var="$1" _prompt="$2" _val=""
  printf '%s' "$_prompt" >&2
  if [ -t 0 ]; then
    if ! read -r -s _val && [ -z "$_val" ]; then printf '\n' >&2; return 1; fi
  elif (exec 3</dev/tty) 2>/dev/null; then
    if ! read -r -s _val < /dev/tty && [ -z "$_val" ]; then printf '\n' >&2; return 1; fi
  else
    if ! read -r -s _val && [ -z "$_val" ]; then printf '\n' >&2; return 1; fi
  fi
  printf '\n' >&2
  printf -v "$_var" '%s' "$_val"
}

confirm() {
  local prompt="$1" ans=""
  if [ "${TIZROPANEL_ASSUME_YES:-}" = "1" ]; then return 0; fi
  read_input ans "$prompt [y/N] " || return 1
  case "$ans" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# Strict confirmation for deleting data: TIZROPANEL_ASSUME_YES has no effect on it.
confirm_strict() {
  local prompt="$1" ans=""
  read_input ans "$prompt [y/N] " || return 1
  case "$ans" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# ---------- .env ----------
env_get() {
  local key="$1" file="${2:-$ENV_FILE}" line val=""
  if [ ! -f "$file" ]; then printf ''; return 0; fi
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in "$key="*) val="${line#*=}" ;; esac
  done < "$file"
  case "$val" in '"'*) val="${val#\"}"; val="${val%\"}" ;; esac
  printf '%s' "$val"
}

quote_env_value() {
  local v="$1"
  if [ -z "$v" ]; then printf ''; return 0; fi
  case "$v" in
    *[!A-Za-z0-9_@%+=:,./-]*)
      v=${v//\\/\\\\}
      v=${v//\"/\\\"}
      v=${v//\$/\\$}
      v=${v//\`/\\\`}
      printf '"%s"' "$v"
      ;;
    *) printf '%s' "$v" ;;
  esac
}

# Current setting values (from the existing .env or the install prompts)
CFG_HOST="0.0.0.0"
CFG_PORT="$DEFAULT_PORT"
CFG_ADMIN_USER="admin"
CFG_ADMIN_PASSWORD=""
CFG_SECRET=""
CFG_PUBLIC_HOST=""
CFG_API_TOKEN=""
CFG_BASE_PATH=""
CFG_SSL_CERT=""
CFG_SSL_KEY=""
CFG_XRAY_VERSION=""

load_cfg() {
  local v
  v="$(env_get TIZROPANEL_HOST)";            if [ -n "$v" ]; then CFG_HOST="$v"; fi
  v="$(env_get TIZROPANEL_PORT)";            if [ -n "$v" ]; then CFG_PORT="$v"; fi
  v="$(env_get TIZROPANEL_ADMIN_USER)";      if [ -n "$v" ]; then CFG_ADMIN_USER="$v"; fi
  v="$(env_get TIZROPANEL_ADMIN_PASSWORD)";  if [ -n "$v" ]; then CFG_ADMIN_PASSWORD="$v"; fi
  v="$(env_get TIZROPANEL_SECRET)";          if [ -n "$v" ]; then CFG_SECRET="$v"; fi
  v="$(env_get TIZROPANEL_PUBLIC_HOST)";     if [ -n "$v" ]; then CFG_PUBLIC_HOST="$v"; fi
  v="$(env_get TIZROPANEL_API_TOKEN)";       if [ -n "$v" ]; then CFG_API_TOKEN="$v"; fi
  # The base path and SSL may intentionally be empty; the .env value wins.
  if [ -f "$ENV_FILE" ]; then
    CFG_BASE_PATH="$(env_get TIZROPANEL_BASE_PATH)"
    CFG_SSL_CERT="$(env_get TIZROPANEL_SSL_CERT)"
    CFG_SSL_KEY="$(env_get TIZROPANEL_SSL_KEY)"
    CFG_XRAY_VERSION="$(env_get TIZROPANEL_XRAY_VERSION)"
  fi
}

write_env() {
  mkdir -p "$INSTALL_DIR"
  detect_platform
  # The panel can only restart xray with systemctl on systemd;
  # on OpenRC an empty value means "automatic restart off" (manually: tizropanel restart).
  local xray_service="xray"
  if [ "$SVC_MANAGER" != "systemd" ]; then xray_service=""; fi
  local tmp
  tmp="$(mktemp "$INSTALL_DIR/.env.tmp.XXXXXX")"
  {
    printf '# TizroPanel settings — generated by install.sh. Keep private (chmod 600).\n'
    printf 'TIZROPANEL_HOST=%s\n'            "$(quote_env_value "$CFG_HOST")"
    printf 'TIZROPANEL_PORT=%s\n'            "$(quote_env_value "$CFG_PORT")"
    printf 'TIZROPANEL_DATA_DIR=%s\n'        "$(quote_env_value "$DATA_DIR")"
    printf 'TIZROPANEL_XRAY_BIN=%s\n'        "$(quote_env_value "$XRAY_BIN")"
    printf 'TIZROPANEL_XRAY_CONFIG=%s\n'     "$(quote_env_value "$XRAY_CONFIG")"
    printf 'TIZROPANEL_ADMIN_USER=%s\n'      "$(quote_env_value "$CFG_ADMIN_USER")"
    printf 'TIZROPANEL_ADMIN_PASSWORD=%s\n'  "$(quote_env_value "$CFG_ADMIN_PASSWORD")"
    printf 'TIZROPANEL_SECRET=%s\n'          "$(quote_env_value "$CFG_SECRET")"
    printf 'TIZROPANEL_PUBLIC_HOST=%s\n'     "$(quote_env_value "$CFG_PUBLIC_HOST")"
    printf 'TIZROPANEL_API_TOKEN=%s\n'       "$(quote_env_value "$CFG_API_TOKEN")"
    printf 'TIZROPANEL_BASE_PATH=%s\n'       "$(quote_env_value "$CFG_BASE_PATH")"
    printf 'TIZROPANEL_SSL_CERT=%s\n'        "$(quote_env_value "$CFG_SSL_CERT")"
    printf 'TIZROPANEL_SSL_KEY=%s\n'         "$(quote_env_value "$CFG_SSL_KEY")"
    printf 'TIZROPANEL_FAIL2BAN_LOG=%s\n'    "$(quote_env_value "$FAIL2BAN_LOG")"
    printf 'TIZROPANEL_XRAY_VERSION=%s\n'    "$(quote_env_value "$CFG_XRAY_VERSION")"
    printf 'TIZROPANEL_XRAY_SERVICE=%s\n'    "$(quote_env_value "$xray_service")"
    printf 'TIZROPANEL_STATS_INTERVAL=%s\n'  "60"
  } > "$tmp"
  chmod 600 "$tmp"
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "$SERVICE_USER:$SERVICE_USER" "$tmp"
  fi
  mv "$tmp" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  sync_panel_network_settings
}

is_installed() {
  [ -f "$ENV_FILE" ] && [ -f "$INSTALL_DIR/panel.py" ]
}

require_installed() {
  if ! is_installed; then
    die "TizroPanel is not installed. Install it first: sudo bash install.sh install"
  fi
}

# ---------- Platform: distro, package manager, init ----------
# Detection only (no errors); validation and stopping happen in check_os.
detect_platform() {
  if [ -r /etc/os-release ]; then
    OS_ID="$(. /etc/os-release; printf '%s' "${ID:-}")"
    OS_VERSION="$(. /etc/os-release; printf '%s' "${VERSION_ID:-}")"
    OS_ID_LIKE="$(. /etc/os-release; printf '%s' "${ID_LIKE:-}")"
  fi
  PKG_MANAGER=""
  if command -v apt-get >/dev/null 2>&1; then PKG_MANAGER="apt"
  elif command -v dnf >/dev/null 2>&1; then PKG_MANAGER="dnf"
  elif command -v yum >/dev/null 2>&1; then PKG_MANAGER="yum"
  elif command -v pacman >/dev/null 2>&1; then PKG_MANAGER="pacman"
  elif command -v apk >/dev/null 2>&1; then PKG_MANAGER="apk"
  fi
  SVC_MANAGER=""
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    SVC_MANAGER="systemd"
  elif command -v rc-service >/dev/null 2>&1; then
    SVC_MANAGER="openrc"
  elif command -v systemctl >/dev/null 2>&1; then
    SVC_MANAGER="systemd"
  fi
}

check_os() {
  detect_platform
  case "$OS_ID" in
    ubuntu)
      case "$OS_VERSION" in
        20.04|22.04|24.04) ;;
        *) say "⚠️ Ubuntu version $OS_VERSION is untested (tested: 20.04/22.04/24.04); continuing." ;;
      esac
      ;;
    debian|fedora|centos|rhel|almalinux|rocky|arch|archlinux|alpine) ;;
    *)
      case " $OS_ID_LIKE " in
        *" debian "*|*" ubuntu "*|*" rhel "*|*" fedora "*|*" arch "*) ;;
        *)
          say "⚠️ Operating system '${OS_ID:-unknown}' is not among the supported ones (Ubuntu/Debian/Fedora/CentOS/RHEL/AlmaLinux/Rocky/Arch/Alpine)."
          if ! confirm "Continue anyway?"; then die "Cancelled."; fi
          ;;
      esac
      ;;
  esac
  if [ -z "$PKG_MANAGER" ]; then
    die "No package manager (apt/dnf/yum/pacman/apk) was found."
  fi
  if [ "$OS_ID" = "alpine" ]; then
    say "ℹ️ Alpine: services run with OpenRC (no systemd); automatic Xray restart after a config change in the panel does not work, so run 'tizropanel restart' manually."
  fi
  if [ -z "$SVC_MANAGER" ]; then
    die "Neither systemd nor OpenRC was found; use Docker on this system (docker compose up -d)."
  fi
  if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
    say "⚠️ SELinux is enabled; if the service does not come up, check the audit log (the panel port may need an semanage label)."
  fi
}

# Package name per distro (generic name -> real name)
pkg_name() {
  local generic="$1"
  case "$PKG_MANAGER:$generic" in
    dnf:iproute2|yum:iproute2) printf 'iproute' ;;
    pacman:python3) printf 'python' ;;
    apt:certbot-dns-cloudflare|dnf:certbot-dns-cloudflare|yum:certbot-dns-cloudflare)
      printf 'python3-certbot-dns-cloudflare' ;;
    apk:certbot-dns-cloudflare) printf 'py3-certbot-dns-cloudflare' ;;
    *) printf '%s' "$generic" ;;
  esac
}

pkg_installed() {
  local pkg="$1"
  case "$PKG_MANAGER" in
    apt) dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" ;;
    dnf|yum) rpm -q "$pkg" >/dev/null 2>&1 ;;
    pacman) pacman -Q "$pkg" >/dev/null 2>&1 ;;
    apk) apk info -e "$pkg" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

# Install packages by their real distro name; EPEL on the RHEL family for certbot/fail2ban
pkg_install() {
  [ "$#" -gt 0 ] || return 0
  detect_platform
  local p
  case "$OS_ID" in
    centos|rhel|almalinux|rocky)
      for p in "$@"; do
        case "$p" in
          certbot|certbot-dns-cloudflare|fail2ban)
            if ! pkg_installed epel-release; then
              say "📦 Enabling EPEL (needed for $p) ..."
              case "$PKG_MANAGER" in
                dnf) dnf install -y epel-release || say "⚠️ Installing epel-release failed; continuing." ;;
                yum) yum install -y epel-release || say "⚠️ Installing epel-release failed; continuing." ;;
              esac
            fi
            ;;
        esac
      done
      ;;
  esac
  say "📦 Installing packages ($PKG_MANAGER): $*"
  case "$PKG_MANAGER" in
    apt)
      # Ubuntu/Debian, tuned for small servers:
      # - noninteractive + needrestart in list-only mode, so an install
      #   never hangs on a prompt or restarts ssh/xray behind your back
      # - keep existing config files (force-confold) instead of asking
      # - wait for the dpkg lock, retry downloads, bounded timeouts
      # - skip `apt-get update` when the lists are <6h old, and if the
      #   update fails but lists exist, install from cache anyway
      #   (common when a mirror is unreachable from the server)
      # - --no-install-recommends for the lean base set only; certbot /
      #   fail2ban / postgresql keep their recommends, some are needed
      export DEBIAN_FRONTEND=noninteractive
      export NEEDRESTART_MODE="${NEEDRESTART_MODE:-l}"
      export UCF_FORCE_CONFOLD=1
      local apt_opts=(-o DPkg::Lock::Timeout=300
                      -o Acquire::Retries=3
                      -o Acquire::http::Timeout=30
                      -o Acquire::https::Timeout=30
                      -o Dpkg::Options::=--force-confdef
                      -o Dpkg::Options::=--force-confold)
      if [ -z "$(find /var/lib/apt/lists -maxdepth 1 -name '*_Packages*' \
                    -mmin -360 -print -quit 2>/dev/null)" ]; then
        if ! apt-get "${apt_opts[@]}" update; then
          if [ -z "$(find /var/lib/apt/lists -maxdepth 1 \
                        -name '*_Packages*' -print -quit 2>/dev/null)" ]; then
            die "apt-get update failed and there is no package list either; check the network/Ubuntu repository."
          fi
          say "⚠️ apt-get update failed; continuing with the existing list."
        fi
      fi
      local lean=1
      for p in "$@"; do
        case "$p" in
          python3|curl|unzip|ca-certificates|openssl|iproute2|tzdata|git|ufw) ;;
          *) lean=0 ;;
        esac
      done
      if [ "$lean" = "1" ]; then
        apt-get "${apt_opts[@]}" install -y --no-install-recommends "$@"
      else
        apt-get "${apt_opts[@]}" install -y "$@"
      fi
      ;;
    dnf) dnf install -y "$@" ;;
    yum) yum install -y "$@" ;;
    pacman) pacman -Sy --noconfirm --needed "$@" ;;
    apk) apk add --no-cache "$@" ;;
    *) die "Unknown package manager." ;;
  esac
}

# ---------- Services: systemd or OpenRC ----------
svc_action() {
  local action="$1"; shift
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    systemctl "$action" "$@"
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    local unit rc=0
    for unit in "$@"; do
      rc-service "$unit" "$action" || rc=$?
    done
    return "$rc"
  else
    err "No service manager (systemd/OpenRC) was found."
    return 1
  fi
}

svc_enable() {
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    systemctl enable "$@" >/dev/null 2>&1 || true
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    local unit
    for unit in "$@"; do rc-update add "$unit" default >/dev/null 2>&1 || true; done
  fi
}

svc_disable() {
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    systemctl disable "$@" >/dev/null 2>&1 || true
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    local unit
    for unit in "$@"; do rc-update del "$unit" default >/dev/null 2>&1 || true; done
  fi
}

svc_is_active() {
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    systemctl is-active --quiet "$1" 2>/dev/null
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    rc-service "$1" status >/dev/null 2>&1
  else
    return 1
  fi
}

svc_daemon_reload() {
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then systemctl daemon-reload; fi
}

svc_status() {
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    systemctl status "$@" --no-pager || true
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    local unit
    for unit in "$@"; do rc-service "$unit" status || true; done
  else
    say "ℹ️ No service manager was found."
  fi
}

svc_logs() {
  # $1 = follow or empty; the rest = service names
  local follow="${1:-}"; shift
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    if [ "$follow" = "follow" ]; then
      journalctl "$@" -f
    else
      journalctl "$@" -n 100 --no-pager || true
    fi
  else
    local files=() arg
    for arg in "$@"; do
      case "$arg" in
        tizropanel) files+=(/var/log/tizropanel.log) ;;
        xray) files+=(/var/log/xray.log) ;;
      esac
    done
    if [ "${#files[@]}" -eq 0 ]; then
      files=(/var/log/tizropanel.log /var/log/xray.log)
    fi
    local f
    for f in "${files[@]}"; do
      if [ -f "$f" ]; then say "--- $f"; tail -n 50 "$f"; fi
    done
    if [ "$follow" = "follow" ]; then
      tail -f "${files[@]}" 2>/dev/null || true
    fi
  fi
}

svc_is_enabled() {
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    systemctl is-enabled --quiet "$1" 2>/dev/null
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    rc-update show default 2>/dev/null | grep -Eq "^[[:space:]]*$1([[:space:]]|$)"
  else
    return 1
  fi
}

svc_state_label() {
  if svc_is_active "$1"; then
    printf 'Running'
  else
    printf 'Stopped'
  fi
}

autostart_label() {
  if svc_is_enabled tizropanel && svc_is_enabled xray; then
    printf 'Enabled'
  elif svc_is_enabled tizropanel || svc_is_enabled xray; then
    printf 'Partial'
  else
    printf 'Disabled'
  fi
}

# English labels for the server management menu.
svc_state_label_en() {
  if svc_is_active "$1"; then
    printf 'Running'
  else
    printf 'Stopped'
  fi
}

autostart_label_en() {
  if svc_is_enabled tizropanel && svc_is_enabled xray; then
    printf 'Enabled'
  elif svc_is_enabled tizropanel || svc_is_enabled xray; then
    printf 'Partial'
  else
    printf 'Disabled'
  fi
}

# ---------- Syncing the panel's saved settings ----------
# On startup the panel applies the database overrides (port/path/SSL) over .env;
# so a change from the server menu must keep both places in sync.
panel_db_file() {
  printf '%s/panel.db' "$DATA_DIR"
}

fix_panel_db_perms() {
  local db f
  db="$(panel_db_file)"
  for f in "$db" "$db-wal" "$db-shm"; do
    if [ -e "$f" ]; then
      if id "$SERVICE_USER" >/dev/null 2>&1; then
        chown "$SERVICE_USER:$SERVICE_USER" "$f" 2>/dev/null || true
      fi
      chmod 640 "$f" 2>/dev/null || true
    fi
  done
}

db_set_settings() {
  local db
  db="$(panel_db_file)"
  if [ ! -f "$db" ] || [ "$#" -eq 0 ]; then return 0; fi
  python3 - "$db" "$@" <<'PY'
import sqlite3
import sys

db = sys.argv[1]
pairs = []
for item in sys.argv[2:]:
    key, sep, value = item.partition("=")
    if sep and key:
        pairs.append((key, value))
conn = sqlite3.connect(db, timeout=10)
try:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings'"
    ).fetchone()
    if exists:
        conn.executemany(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            pairs,
        )
        conn.commit()
finally:
    conn.close()
PY
  fix_panel_db_perms
}

db_delete_settings() {
  local db
  db="$(panel_db_file)"
  if [ ! -f "$db" ] || [ "$#" -eq 0 ]; then return 0; fi
  python3 - "$db" "$@" <<'PY'
import sqlite3
import sys

conn = sqlite3.connect(sys.argv[1], timeout=10)
try:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings'"
    ).fetchone()
    if exists:
        conn.executemany(
            "DELETE FROM settings WHERE key=?",
            [(key,) for key in sys.argv[2:]],
        )
        conn.commit()
finally:
    conn.close()
PY
  fix_panel_db_perms
}

sync_panel_network_settings() {
  local uri_path="/" ssl_enabled="0" cert_domain=""
  if [ -n "$CFG_BASE_PATH" ]; then uri_path="$CFG_BASE_PATH/"; fi
  if [ -n "$CFG_SSL_CERT" ] && [ -n "$CFG_SSL_KEY" ]; then
    ssl_enabled="1"
    case "$CFG_PUBLIC_HOST" in
      ""|*[!A-Za-z0-9.-]*) ;;
      *[!0-9.]*) cert_domain="$CFG_PUBLIC_HOST" ;;
    esac
  fi
  db_set_settings \
    "panel_listen_ip=$CFG_HOST" \
    "panel_listen_port=$CFG_PORT" \
    "panel_uri_path=$uri_path" \
    "panel_ssl_enabled=$ssl_enabled" \
    "panel_cert_path=$CFG_SSL_CERT" \
    "panel_key_path=$CFG_SSL_KEY" \
    "panel_cert_domain=$cert_domain"
}

db_reset_panel_settings() {
  local db
  db="$(panel_db_file)"
  if [ ! -f "$db" ]; then return 0; fi
  python3 - "$db" <<'PY'
import sqlite3
import sys

# Admin identity and 2FA survive a settings reset; inbounds, clients and
# every other table are untouched.
keep = (
    "admin_user",
    "admin_password_hash",
    "totp_secret",
    "totp_pending_secret",
    "totp_enabled",
)
conn = sqlite3.connect(sys.argv[1], timeout=10)
try:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings'"
    ).fetchone()
    if exists:
        marks = ",".join("?" for _ in keep)
        conn.execute(
            "DELETE FROM settings WHERE key NOT IN (%s)" % marks, keep)
        conn.commit()
finally:
    conn.close()
PY
  fix_panel_db_perms
}

# ---------- Random, base path, checksum ----------
rand_hex() {
  # $1 = number of bytes
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
    printf '\n'
  fi
}

random_admin_user() {
  printf 'admin_%s' "$(rand_hex 3)"
}

random_base_path() {
  printf '/%s' "$(rand_hex 8)"
}

# Normalize the panel base path: "/secret" or empty; invalid = return 1
normalize_base_path() {
  local p="$1"
  # Only leading/trailing spaces are stripped; a space inside the path is invalid.
  p="${p#"${p%%[![:space:]]*}"}"
  p="${p%"${p##*[![:space:]]}"}"
  while [ "${p#/}" != "$p" ]; do p="${p#/}"; done
  while [ "${p%/}" != "$p" ]; do p="${p%/}"; done
  if [ -z "$p" ]; then printf ''; return 0; fi
  case "$p" in
    *[!A-Za-z0-9_-]*) return 1 ;;
  esac
  printf '/%s' "$p"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}


# Public mirrors for downloading GitHub releases; only public files are fetched from them and
# sha256 is still verified. Configurable via TIZROPANEL_GITHUB_MIRRORS (comma-separated);
# the value none means the official address only.
github_mirror_prefixes() {
  local raw="${TIZROPANEL_GITHUB_MIRRORS:-https://gh-proxy.org/,https://gh-proxy.com/,https://ghfast.top/,https://ghproxy.net/,https://mirror.ghproxy.com/}"
  if [ "$raw" = "none" ]; then return 0; fi
  local IFS=',' item
  for item in $raw; do
    [ -n "$item" ] || continue
    case "$item" in */) printf '%s\n' "$item" ;; *) printf '%s/\n' "$item" ;; esac
  done
}

# Download a public GitHub file: official first, then mirrors; IPv4, resume of an
# incomplete download (-C -) and retries. $1=destination $2=official address
download_github_file() {
  local dest="$1" url="$2" prefix candidate rc
  local candidates=("$url")
  while IFS= read -r prefix; do
    [ -n "$prefix" ] && candidates+=("${prefix}${url}")
  done < <(github_mirror_prefixes)
  local i=0
  for candidate in "${candidates[@]}"; do
    i=$((i + 1))
    if [ "$i" -gt 1 ]; then
      say "↪️ Downloading from fallback source $((i - 1)) of $((${#candidates[@]} - 1)) ..."
    fi
    rc=0
    curl -4 -fL --retry 5 --retry-all-errors --retry-delay 3 \
      --connect-timeout 20 --speed-limit 1024 --speed-time 60 \
      -C - -o "$dest" "$candidate" || rc=$?
    if [ "$rc" -eq 0 ] && [ -s "$dest" ]; then return 0; fi
    # Some mirrors do not accept Range/resume (curl 33); try the same
    # source once from the beginning.
    if [ "$rc" -eq 33 ]; then
      rm -f "$dest"
      if curl -4 -fL --retry 5 --retry-all-errors --retry-delay 3 \
          --connect-timeout 20 --speed-limit 1024 --speed-time 60 \
          -o "$dest" "$candidate" && [ -s "$dest" ]; then
        return 0
      fi
    fi
  done
  return 1
}

# Verify the sha256 of the downloaded file.
# $1=file $2=checksum file address (e.g. .dgst or .sha256; may not exist)
# $3=expected value from env (optional; if present it is mandatory)
# checksum present but mismatched = stop; missing = warn and continue.
verify_sha256() {
  local file="$1" checksum_url="${2:-}" expected="${3:-}" actual=""
  actual="$(sha256_of "$file")"
  if [ -n "$expected" ]; then
    if [ "$actual" != "$expected" ]; then
      die "sha256 of the downloaded file does not match the expected value (expected: $expected, actual: $actual); installation stopped."
    fi
    say "🔐 sha256 verified."
    return 0
  fi
  if [ -z "$checksum_url" ]; then
    say "⚠️ checksum is not available for verification; continuing without it."
    return 0
  fi
  local tmp sum=""
  tmp="$(mktemp)"
  TMP_DIRS+=("$tmp")
  if ! download_github_file "$tmp" "$checksum_url" >/dev/null 2>&1; then
    say "⚠️ The checksum file could not be downloaded ($checksum_url); continuing without verification."
    return 0
  fi
  # Xray GitHub .dgst format: 'SHA2-256= <hex>'; .sha256 format: '<hex>  name'
  sum="$(grep -i 'SHA2-256' "$tmp" | grep -oE '[0-9a-fA-F]{64}' | head -n 1 || true)"
  if [ -z "$sum" ]; then
    sum="$(grep -oE '[0-9a-fA-F]{64}' "$tmp" | head -n 1 || true)"
  fi
  if [ -z "$sum" ]; then
    say "⚠️ No sha256 value was found in the checksum file; continuing without verification."
    return 0
  fi
  sum="$(printf '%s' "$sum" | tr 'A-F' 'a-f')"
  if [ "$actual" != "$sum" ]; then
    die "sha256 of the downloaded file does not match (checksum: $sum, actual: $actual); the file is corrupt or tampered with and installation stopped."
  fi
  say "🔐 sha256 verified."
}

# Asset address from the latest GitHub release (or a given tag) matching the pattern.
# $1=owner/repo $2=grep -E pattern $3=tag (optional)
github_asset_url() {
  local repo="$1" pattern="$2" tag="${3:-}" api=""
  if [ -n "$tag" ]; then
    api="https://api.github.com/repos/$repo/releases/tags/$tag"
  else
    api="https://api.github.com/repos/$repo/releases/latest"
  fi
  curl -fsSL --max-time 30 -H 'Accept: application/vnd.github+json' "$api" 2>/dev/null \
    | grep -o '"browser_download_url": *"[^"]*"' \
    | cut -d'"' -f4 \
    | grep -E "$pattern" \
    | grep -vE '\.(sha256|dgst|sig|asc)$' \
    | head -n 1 || true
}

# ---------- Install result file ----------
#  Login details are saved in one place after installation so they are not lost.
# It contains the password, so chmod 600 and only root.
write_install_result() {
  mkdir -p "$INSTALL_DIR"
  local tmp xray_ver="" tuic_info=""
  tmp="$(mktemp "$INSTALL_DIR/.install-result.tmp.XXXXXX")"
  if [ -x "$XRAY_BIN" ]; then
    xray_ver="$("$XRAY_BIN" version 2>/dev/null | head -n 1 || true)"
  fi
  if [ -f "$TUIC_DIR/tizropanel-tuic.env" ]; then
    tuic_info="$(cat "$TUIC_DIR/tizropanel-tuic.env")"
  fi
  {
    printf '# TizroPanel install result — generated by install.sh. Keep private (chmod 600).\n'
    printf 'TIZROPANEL_PANEL_URL=%s\n'       "$(quote_env_value "$(panel_url)")"
    printf 'TIZROPANEL_ADMIN_USER=%s\n'      "$(quote_env_value "$CFG_ADMIN_USER")"
    printf 'TIZROPANEL_ADMIN_PASSWORD=%s\n'  "$(quote_env_value "$CFG_ADMIN_PASSWORD")"
    printf 'TIZROPANEL_PORT=%s\n'            "$(quote_env_value "$CFG_PORT")"
    printf 'TIZROPANEL_BASE_PATH=%s\n'       "$(quote_env_value "$CFG_BASE_PATH")"
    printf 'TIZROPANEL_PUBLIC_HOST=%s\n'     "$(quote_env_value "$CFG_PUBLIC_HOST")"
    printf 'TIZROPANEL_API_TOKEN=%s\n'       "$(quote_env_value "$CFG_API_TOKEN")"
    printf 'TIZROPANEL_SSL_CERT=%s\n'        "$(quote_env_value "$CFG_SSL_CERT")"
    printf 'TIZROPANEL_SSL_KEY=%s\n'         "$(quote_env_value "$CFG_SSL_KEY")"
    printf 'TIZROPANEL_FAIL2BAN_LOG=%s\n'    "$(quote_env_value "$FAIL2BAN_LOG")"
    printf 'TIZROPANEL_XRAY_VERSION_INSTALLED=%s\n' "$(quote_env_value "$xray_ver")"
    if [ -n "$tuic_info" ]; then printf '%s\n' "$tuic_info"; fi
    printf 'TIZROPANEL_UPDATED_AT=%s\n'      "$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || date)"
  } > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$RESULT_FILE"
  chmod 600 "$RESULT_FILE"
}

XRAY_ARCH=""
detect_arch() {
  local m
  m="$(uname -m)"
  case "$m" in
    x86_64|amd64)   XRAY_ARCH="64" ;;
    aarch64|arm64)  XRAY_ARCH="arm64-v8a" ;;
    armv7l|armv7*)  XRAY_ARCH="arm32-v7a" ;;
    *) die "Architecture '$m' is not supported (amd64/arm64/armv7)." ;;
  esac
}

# Whether a prerequisite is really present: for most of them the command/file itself
# counts, not dpkg registration; on minimal Ubuntu where python3/curl already exist, apt
# is never invoked at all and installation is minutes faster.
package_present() {
  local generic="$1" real="$2"
  case "$generic" in
    python3) command -v python3 >/dev/null 2>&1 ;;
    curl) command -v curl >/dev/null 2>&1 ;;
    unzip) command -v unzip >/dev/null 2>&1 ;;
    openssl) command -v openssl >/dev/null 2>&1 ;;
    iproute2) command -v ss >/dev/null 2>&1 ;;
    git) command -v git >/dev/null 2>&1 ;;
    certbot) command -v certbot >/dev/null 2>&1 ;;
    fail2ban) command -v fail2ban-client >/dev/null 2>&1 ;;
    ufw) command -v ufw >/dev/null 2>&1 ;;
    ca-certificates) [ -f /etc/ssl/certs/ca-certificates.crt ] ;;
    tzdata) [ -f /usr/share/zoneinfo/UTC ] ;;
    *) pkg_installed "$real" ;;
  esac
}

# Install prerequisites; if all are present the package manager is never invoked.
# Arguments = extra packages by generic name (git / certbot / fail2ban / ...)
# tzdata is needed for the panel timezone (absent on minimal Ubuntu images).
ensure_packages() {
  detect_platform
  if [ -z "$PKG_MANAGER" ]; then
    die "No package manager (apt/dnf/yum/pacman/apk) was found."
  fi
  local generic=(python3 curl unzip ca-certificates openssl iproute2 tzdata)
  local extra
  for extra in "$@"; do generic+=("$extra"); done
  local missing=() g real
  for g in "${generic[@]}"; do
    real="$(pkg_name "$g")"
    if ! package_present "$g" "$real"; then missing+=("$real"); fi
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    pkg_install "${missing[@]}"
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
      die "Python 3.8 or higher is required."
    fi
  fi
}

detect_public_ip() {
  local ip=""
  ip="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
  if [ -z "$ip" ]; then
    ip="$(curl -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)"
  fi
  if [ -z "$ip" ]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  printf '%s' "$ip"
}

port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnH "sport = :$port" 2>/dev/null | grep -q .
    return $?
  fi
  return 1
}

valid_port() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# ---------- Panel file source ----------
# If the files sit next to the script they are used; if the script was
# run from a pipe (curl | bash) the repository is cloned.
source_repo_url() {
  local dir url=""
  if [ -n "${TIZROPANEL_REPO:-}" ]; then
    printf '%s' "$TIZROPANEL_REPO"
    return 0
  fi
  for dir in "$SCRIPT_DIR" "$INSTALL_DIR"; do
    if [ -n "$dir" ] && [ -d "$dir/.git" ] \
       && command -v git >/dev/null 2>&1; then
      url="$(git -C "$dir" remote get-url origin 2>/dev/null || true)"
      if [ -n "$url" ]; then
        printf '%s' "$url"
        return 0
      fi
    fi
  done
  printf '%s' "$REPO_URL"
}

valid_git_ref() {
  case "$1" in
    ""|-*|/*|*..*|*//*|*[\ \~^:?*\[\\]*) return 1 ;;
    *[!A-Za-z0-9._/-]*) return 1 ;;
    *) return 0 ;;
  esac
}

clone_repo_ref() {
  # $1 = branch/tag (empty = repository default)
  # $2 = hard (error = stop) | soft (error = return 1)
  local ref="${1:-}" mode="${2:-hard}" tmp repo
  repo="$(source_repo_url)"
  case "$repo" in
    ""|-*) die "Invalid repository address; set TIZROPANEL_REPO correctly." ;;
  esac
  if [ -n "$ref" ] && ! valid_git_ref "$ref"; then
    die "Invalid branch/tag name: $ref"
  fi
  ensure_packages git
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  if [ -n "$ref" ]; then
    say "⬇️ Fetching TizroPanel from $repo (branch/tag: $ref) ..."
  else
    say "⬇️ Fetching TizroPanel from $repo ..."
  fi
  local clone_args=(clone --depth 1)
  if [ -n "$ref" ]; then clone_args+=(--branch "$ref"); fi
  clone_args+=("$repo" "$tmp/src")
  if GIT_TERMINAL_PROMPT=0 timeout 180 git "${clone_args[@]}" >/dev/null 2>&1 \
     && [ -f "$tmp/src/panel.py" ] && [ -f "$tmp/src/install.sh" ]; then
    SRC_DIR="$tmp/src"
    return 0
  fi
  if [ "$mode" = "soft" ]; then return 1; fi
  if [ -n "$ref" ]; then
    die "Fetching branch/tag '$ref' from $repo failed; check that it exists and the TIZROPANEL_REPO address."
  fi
  die "clone of the repository failed: $repo — provide the correct address with TIZROPANEL_REPO or clone the repository manually and install from inside it."
}

clone_repo() {
  # $1 = hard (error = stop) | soft (error = return 1)
  clone_repo_ref "" "${1:-hard}"
}

resolve_source() {
  if [ -n "${TIZROPANEL_REPO:-}" ]; then
    clone_repo hard
    return 0
  fi
  if [ -n "$SCRIPT_DIR" ] && [ "$SCRIPT_DIR" != "$INSTALL_DIR" ] && [ -f "$SCRIPT_DIR/panel.py" ]; then
    SRC_DIR="$SCRIPT_DIR"
    return 0
  fi
  # Running from inside /opt/tizropanel (the tizropanel command) or from a pipe: try the clone
  # first so an update really brings a new version; if that fails and an installed version
  # exists, continue with it (e.g. only Xray is updated and the service restarted).
  if clone_repo soft; then return 0; fi
  if [ -f "$INSTALL_DIR/panel.py" ]; then
    say "⚠️ No new version was fetched from the repository; continuing with the current files in $INSTALL_DIR."
    SRC_DIR="$INSTALL_DIR"
    return 0
  fi
  die "Panel files were not found and cloning also failed ($REPO_URL). Provide the repository address with TIZROPANEL_REPO or clone the repository manually."
}

# Precompile Python bytecode (opt-1, matching PYTHONOPTIMIZE=1 in the unit)
# so every panel restart does not recompile ~600KB of code. /opt/tizropanel is
# read-only in the systemd sandbox, so the cache must be built here as root.
precompile_panel() {
  command -v python3 >/dev/null 2>&1 || return 0
  rm -rf "$INSTALL_DIR/__pycache__" "$INSTALL_DIR/vendor/__pycache__" \
         "$INSTALL_DIR/vendor/segno/__pycache__" 2>/dev/null || true
  PYTHONDONTWRITEBYTECODE= python3 -O -m compileall -q -f \
    "$INSTALL_DIR/panel.py" "$INSTALL_DIR/vendor" >/dev/null 2>&1 || true
  find "$INSTALL_DIR" -name '__pycache__' -type d -exec chmod 755 {} + \
    2>/dev/null || true
  find "$INSTALL_DIR" -name '*.pyc' -type f -exec chmod 644 {} + \
    2>/dev/null || true
}

copy_package() {
  if [ ! -f "$SRC_DIR/panel.py" ]; then
    die "panel.py was not found in the source: $SRC_DIR"
  fi
  mkdir -p "$INSTALL_DIR" "$DATA_DIR"
  if [ "$SRC_DIR" = "$INSTALL_DIR" ]; then precompile_panel; return 0; fi
  # .env and data/ are untouched so updates preserve settings and data.
  local f
  for f in panel.py demo.html README.md .env.example tizropanel.service xray.service LICENSE Dockerfile docker-compose.yml .dockerignore; do
    if [ -f "$SRC_DIR/$f" ]; then
      install -m 644 "$SRC_DIR/$f" "$INSTALL_DIR/$f"
    fi
  done
  # The QR library (segno) is installed with the panel inside vendor/.
  if [ -d "$SRC_DIR/vendor" ]; then
    mkdir -p "$INSTALL_DIR/vendor"
    cp -a "$SRC_DIR/vendor/." "$INSTALL_DIR/vendor/"
    find "$INSTALL_DIR/vendor" -type d -exec chmod 755 {} +
    find "$INSTALL_DIR/vendor" -type f -exec chmod 644 {} +
  fi
  if [ -f "$SRC_DIR/install.sh" ]; then
    install -m 755 "$SRC_DIR/install.sh" "$INSTALL_DIR/install.sh"
  fi
  precompile_panel
}

# ---------- Xray-core ----------
# $1 = version (e.g. v25.1.1 or 25.1.1 or latest); empty = TIZROPANEL_XRAY_VERSION
# or the saved setting or the latest version.
download_xray() {
  detect_arch
  local version="${1:-}"
  if [ -z "$version" ]; then version="${TIZROPANEL_XRAY_VERSION:-$CFG_XRAY_VERSION}"; fi
  local url=""
  case "$version" in
    ""|latest)
      version="latest"
      url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip"
      ;;
    *)
      case "$version" in v*) ;; *) version="v$version" ;; esac
      case "$version" in
        *[!A-Za-z0-9._-]*) die "Invalid Xray version: $version" ;;
      esac
      url="https://github.com/XTLS/Xray-core/releases/download/${version}/Xray-linux-${XRAY_ARCH}.zip"
      ;;
  esac
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  say "⬇️ Downloading Xray-core version $version ($XRAY_ARCH) ..."
  download_github_file "$tmp/xray.zip" "$url" \
    || die "❌ Downloading Xray-core from the official address and all fallback mirrors failed. Check the server internet or GitHub filtering and run the installation again; the incomplete download resumes automatically. Official address: $url"
  # Xray releases have a .dgst file next to the zip; if present, sha256 is checked.
  verify_sha256 "$tmp/xray.zip" "${url}.dgst" "${TIZROPANEL_XRAY_SHA256:-}"
  unzip -o -q "$tmp/xray.zip" -d "$tmp/unzipped" \
    || die "Extracting the Xray-core file failed."
  if [ ! -f "$tmp/unzipped/xray" ]; then
    die "The xray file is not inside the downloaded package."
  fi
  chmod +x "$tmp/unzipped/xray"
  if ! "$tmp/unzipped/xray" version >/dev/null 2>&1; then
    die "The downloaded Xray binary does not run on this server."
  fi
  if [ -f "$XRAY_BIN" ]; then
    cp -a "$XRAY_BIN" "$XRAY_BIN.bak"
  fi
  install -m 755 "$tmp/unzipped/xray" "$XRAY_BIN"
  mkdir -p "$XRAY_SHARE_DIR"
  local g
  for g in geoip.dat geosite.dat; do
    if [ -f "$tmp/unzipped/$g" ]; then
      install -m 644 "$tmp/unzipped/$g" "$XRAY_SHARE_DIR/$g"
    fi
  done
  say "✅ $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
}

# ---------- User and directories ----------
create_user_and_dirs() {
  # Group first: a leftover user without its group (or vice versa, from an
  # old-name install) makes systemd fail with 217/USER.
  if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
      groupadd --system "$SERVICE_USER" 2>/dev/null || true
    elif command -v addgroup >/dev/null 2>&1; then
      addgroup -S "$SERVICE_USER" 2>/dev/null || true
    fi
  fi
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    local shell="/usr/sbin/nologin"
    if [ ! -x "$shell" ]; then shell="/sbin/nologin"; fi
    if [ ! -x "$shell" ]; then shell="/bin/false"; fi
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --gid "$SERVICE_USER" --home-dir "$INSTALL_DIR" --shell "$shell" "$SERVICE_USER"
    elif command -v adduser >/dev/null 2>&1; then
      # Alpine/BusyBox: useradd there is no useradd.
      if ! grep -q "^$SERVICE_USER:" /etc/group 2>/dev/null; then
        addgroup -S "$SERVICE_USER"
      fi
      adduser -S -D -H -h "$INSTALL_DIR" -s "$shell" -G "$SERVICE_USER" "$SERVICE_USER"
    else
      die "Neither useradd nor adduser was found; create the $SERVICE_USER user manually."
    fi
    say "👤 System user $SERVICE_USER created."
  fi
  # Existing user from a previous install: make sure its primary group is
  # the service group, otherwise Group= in the units fails (217/USER).
  if [ "$(id -gn "$SERVICE_USER" 2>/dev/null)" != "$SERVICE_USER" ] \
     && getent group "$SERVICE_USER" >/dev/null 2>&1 \
     && command -v usermod >/dev/null 2>&1; then
    usermod -g "$SERVICE_USER" "$SERVICE_USER" 2>/dev/null || true
  fi
  id "$SERVICE_USER" >/dev/null 2>&1 \
    || die "Service user $SERVICE_USER does not exist and could not be created."
  getent group "$SERVICE_USER" >/dev/null 2>&1 \
    || die "Service group $SERVICE_USER does not exist and could not be created."
  mkdir -p "$INSTALL_DIR" "$DATA_DIR"
  chmod 755 "$INSTALL_DIR"
  chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
  chmod 750 "$DATA_DIR"
  # The fail2ban log should exist from the start so the panel can write to it and the jail does not error.
  if [ ! -f "$FAIL2BAN_LOG" ]; then
    : > "$FAIL2BAN_LOG"
  fi
  chown "$SERVICE_USER:$SERVICE_USER" "$FAIL2BAN_LOG" 2>/dev/null || true
  chmod 640 "$FAIL2BAN_LOG" 2>/dev/null || true
}

fix_data_perms() {
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
  chmod 750 "$DATA_DIR"
  if [ -f "$XRAY_CONFIG" ]; then chmod 640 "$XRAY_CONFIG"; fi
}

# ---------- systemd ----------
sandbox_supported() {
  # The mount-namespace sandbox (PrivateTmp/ProtectSystem/...) crash-loops the service
  # with error 226/NAMESPACE on container servers (LXC/OpenVZ).
  # It is tested once with a temporary unit; if it fails, units are written without the mount
  # mount sandbox (restricted user, NoNewPrivileges and UMask remain).
  case "$SANDBOX_MODE" in
    on) return 0 ;;
    off) return 1 ;;
  esac
  if [ -n "$SANDBOX_OK" ]; then
    [ "$SANDBOX_OK" = "1" ]
    return $?
  fi
  SANDBOX_OK=0
  if ! command -v systemd-run >/dev/null 2>&1; then return 1; fi
  mkdir -p "$DATA_DIR" 2>/dev/null || true
  if systemd-run --quiet --wait --collect \
       --unit="tizropanel-sandbox-probe-$$" \
       -p PrivateTmp=true -p PrivateDevices=true \
       -p ProtectSystem=strict -p ProtectHome=true \
       -p "ReadWritePaths=$DATA_DIR" \
       /bin/true >/dev/null 2>&1; then
    SANDBOX_OK=1
    return 0
  fi
  return 1
}

# OpenRC script for Alpine (no systemd).
write_openrc_unit() {
  local name="$1" desc="$2" command="$3" args="$4" workdir="$5" env_file="${6:-}"
  cat > "/etc/init.d/$name" <<EOF
#!/sbin/openrc-run
# $desc — generated by TizroPanel install.sh
name="$name"
description="$desc"
command="$command"
command_args="$args"
command_user="$SERVICE_USER:$SERVICE_USER"
directory="$workdir"
supervisor="supervise-daemon"
respawn_delay=3
output_log="/var/log/$name.log"
error_log="/var/log/$name.log"
depend() {
    need net
    after firewall
}
EOF
  if [ -n "$env_file" ]; then
    cat >> "/etc/init.d/$name" <<EOF
start_pre() {
    if [ -f "$env_file" ]; then
        set -a
        . "$env_file"
        set +a
    fi
}
EOF
  fi
  chmod 755 "/etc/init.d/$name"
}

# Fresh unit contents are embedded here (not read from the cloned package):
# a stale xray.service from an old-name install/repo copy pointed at a
# deleted user and crash-looped with 217/USER. Always rewrite both units.
write_xray_unit() {
  cat > "$1" <<'UNIT_EOF'
[Unit]
Description=Xray-core (managed by TizroPanel)
After=network.target nss-lookup.target
Wants=network.target
# Do not hammer journald/CPU in a crash loop on a small server.
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
User=tizropanel
Group=tizropanel
WorkingDirectory=/opt/tizropanel/data
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -config /opt/tizropanel/data/xray.json
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
UMask=0027
LimitNOFILE=1048576
# User traffic first: Xray gets scheduling priority over the panel.
Nice=-5
LogRateLimitIntervalSec=30s
LogRateLimitBurst=500
# Allow binding inbound ports below 1024 without running as root.
# NoNewPrivileges is intentionally NOT set here: it clears ambient
# capabilities, which would break CAP_NET_BIND_SERVICE.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
# Mount-namespace sandbox. install.sh probes the server first and strips
# these lines on containerised hosts (LXC/OpenVZ) where they fail with
# 226/NAMESPACE; the restricted user and capability limits always stay.
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/tizropanel/data
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectHostname=true
ProtectClock=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
UNIT_EOF
}

write_panel_unit() {
  cat > "$1" <<'UNIT_EOF'
[Unit]
Description=TizroPanel - Xray management panel
After=network.target xray.service
Wants=xray.service
# Do not hammer journald/CPU in a crash loop on a small server.
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
User=tizropanel
Group=tizropanel
WorkingDirectory=/opt/tizropanel
EnvironmentFile=/opt/tizropanel/.env
Environment=PYTHONUNBUFFERED=1
# install.sh pre-compiles panel.py + vendor/ to opt-1 bytecode, so the
# panel does not recompile ~600 KB of Python on every restart. If the
# cache is missing/stale Python simply runs uncompiled (read-only /opt).
Environment=PYTHONOPTIMIZE=1
ExecStart=/usr/bin/python3 /opt/tizropanel/panel.py serve
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
UMask=0027
LimitNOFILE=65535
TasksMax=512
# Xray carries user traffic; the panel yields CPU to it under load.
Nice=5
# Keep a misbehaving panel from filling the journal.
LogRateLimitIntervalSec=30s
LogRateLimitBurst=200
NoNewPrivileges=true
# Mount-namespace sandbox. install.sh probes the server first and strips
# these lines on containerised hosts (LXC/OpenVZ) where they fail with
# 226/NAMESPACE; the restricted user and NoNewPrivileges always stay.
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/tizropanel/data
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectHostname=true
ProtectClock=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNIT_EOF
}

# Remove leftovers of old-name installs that can shadow the fresh units:
# old panel units, and drop-in overrides for xray/tizropanel (a drop-in
# with User=<old user> wins over the unit file itself).
remove_legacy_units() {
  local old
  for old in nexuspanel madarpanel xpanel; do
    systemctl stop "$old" >/dev/null 2>&1 || true
    systemctl disable "$old" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$old.service" \
          "/etc/systemd/system/multi-user.target.wants/$old.service"
    rm -rf "/etc/systemd/system/$old.service.d"
  done
  rm -rf /etc/systemd/system/xray.service.d \
         /etc/systemd/system/tizropanel.service.d
}

install_units() {
  detect_platform
  # Service user/group must exist before systemd loads units naming them.
  create_user_and_dirs
  if [ "$SVC_MANAGER" = "openrc" ]; then
    # Note: on OpenRC there is no CAP_NET_BIND_SERVICE, so inbounds
    # below port 1024 do not come up with the restricted user.
    write_openrc_unit xray "Xray-core (managed by TizroPanel)" \
      "$XRAY_BIN" "run -config $XRAY_CONFIG" "$DATA_DIR"
    write_openrc_unit tizropanel "TizroPanel - Xray management panel" \
      "/usr/bin/python3" "$INSTALL_DIR/panel.py serve" "$INSTALL_DIR" "$ENV_FILE"
    return 0
  fi
  remove_legacy_units
  local unit tmp
  for unit in xray tizropanel; do
    tmp="$(mktemp)"
    TMP_DIRS+=("$tmp")
    if [ "$unit" = "xray" ]; then write_xray_unit "$tmp"; else write_panel_unit "$tmp"; fi
    if ! sandbox_supported; then
      if [ "$SANDBOX_WARNED" != "1" ]; then
        SANDBOX_WARNED=1
        say "⚠️ The systemd sandbox does not work on this server (container server?); services run without the mount sandbox so the panel comes up."
      fi
      grep -v -E '^(PrivateTmp|PrivateDevices|ProtectSystem|ProtectHome|ReadWritePaths|ProtectKernelTunables|ProtectKernelModules|ProtectControlGroups|ProtectHostname|ProtectClock|ProtectKernelLogs|RestrictRealtime)=' \
        "$tmp" > "$tmp.nosandbox" || true
      printf '# mount sandbox disabled: not supported on this server (226/NAMESPACE)\n' >> "$tmp.nosandbox"
      mv "$tmp.nosandbox" "$tmp"
    fi
    install -m 644 "$tmp" "/etc/systemd/system/$unit.service"
    # Keep the package copy in sync too, replacing any stale old-name unit.
    install -m 644 "$tmp" "$INSTALL_DIR/$unit.service" 2>/dev/null || true
  done
  svc_daemon_reload
  systemctl reset-failed xray tizropanel >/dev/null 2>&1 || true
}

# The panel runs as the tizropanel user but must be able to restart the xray service after
# a config change; this permission is granted via polkit.
install_polkit_rule() {
  detect_platform
  if [ "$SVC_MANAGER" != "systemd" ]; then return 0; fi
  mkdir -p /etc/polkit-1/rules.d
  cat > /etc/polkit-1/rules.d/49-tizropanel.rules <<'EOF'
// Allow the tizropanel service user to manage only the xray unit.
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        subject.user == "tizropanel") {
        var unit = action.lookup("unit");
        if (unit == "xray.service") {
            return polkit.Result.YES;
        }
    }
});
EOF
  chmod 644 /etc/polkit-1/rules.d/49-tizropanel.rules
  # polkit (old, Ubuntu 20.04/22.04) reads .pkla files and has no unit
  # restriction; on those versions this file is needed for restart to work.
  if [ -d /etc/polkit-1/localauthority ] || [ ! -d /usr/share/polkit-1/rules.d ]; then
    mkdir -p /etc/polkit-1/localauthority/50-local.d
    cat > /etc/polkit-1/localauthority/50-local.d/49-tizropanel.pkla <<'EOF'
[Allow tizropanel to manage the xray service]
Identity=unix-user:tizropanel
Action=org.freedesktop.systemd1.manage-units
ResultActive=yes
ResultInactive=yes
EOF
    chmod 644 /etc/polkit-1/localauthority/50-local.d/49-tizropanel.pkla
  fi
}

install_tizropanel_command() {
  cat > /usr/local/bin/tizropanel <<'EOF'
#!/usr/bin/env bash
# TizroPanel management menu / commands (installed by TizroPanel install.sh)
if [ "$(id -u)" -ne 0 ]; then
  exec sudo bash /opt/tizropanel/install.sh "$@"
fi
exec bash /opt/tizropanel/install.sh "$@"
EOF
  chmod 755 /usr/local/bin/tizropanel
}

# Run the panel CLI with the variables of .env
run_panel_cli() {
  (
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
    exec "$(command -v python3 || printf '/usr/bin/python3')" "$INSTALL_DIR/panel.py" "$@"
  )
}

# Open a port in the server's active firewall: ufw (Ubuntu/Debian) or
# firewalld (Fedora/RHEL). Arch/Alpine have no default firewall.
firewall_allow() {
  local port="$1" proto="${2:-tcp}"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$port/$proto" >/dev/null 2>&1 || true
    say "🧱 Port $port/$proto opened in ufw."
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$port/$proto" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    say "🧱 Port $port/$proto opened in firewalld."
  fi
}

firewall_delete() {
  local port="$1" proto="${2:-tcp}"
  if [ -z "$port" ]; then return 0; fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw delete allow "$port/$proto" >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --remove-port="$port/$proto" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

ufw_allow_port() { firewall_allow "$1" tcp; }
ufw_delete_port() { firewall_delete "$1" tcp; }

verify_services() {
  sleep 2
  local ok=1 unit
  detect_platform
  for unit in xray tizropanel; do
    if ! svc_is_active "$unit"; then
      ok=0
      err "Service $unit did not come up. Latest logs:"
      if [ "$SVC_MANAGER" = "systemd" ]; then
        journalctl -u "$unit" -n 30 --no-pager 2>/dev/null || true
      elif [ -f "/var/log/$unit.log" ]; then
        tail -n 30 "/var/log/$unit.log" || true
      fi
    fi
  done
  [ "$ok" = "1" ]
}

panel_url() {
  local host="$CFG_PUBLIC_HOST" scheme="http"
  if [ -z "$host" ]; then host="$(detect_public_ip)"; fi
  if [ -z "$host" ]; then host="<IP-server>"; fi
  if [ -n "$CFG_SSL_CERT" ]; then scheme="https"; fi
  printf '%s://%s:%s%s' "$scheme" "$host" "$CFG_PORT" "$CFG_BASE_PATH"
}

# ---------- Install prompts ----------
PASSWORD_GENERATED=0
PASSWORD_CHANGED=0
ADMIN_CHANGED=0

prompt_install_config() {
  local existing=0
  if is_installed; then
    existing=1
    load_cfg
    say "ℹ️ Existing installation found; current settings are the defaults and data is preserved."
  fi

  # Port
  if [ -n "${TIZROPANEL_PORT:-}" ]; then
    CFG_PORT="$TIZROPANEL_PORT"
    if ! valid_port "$CFG_PORT"; then die "TIZROPANEL_PORT is invalid: $CFG_PORT"; fi
  else
    local p=""
    while true; do
      read_input p "Panel port [$CFG_PORT]: " || die "Input closed; installation cancelled."
      if [ -z "$p" ]; then p="$CFG_PORT"; fi
      if ! valid_port "$p"; then
        say "⚠️ The port must be a number between 1 and 65535."
        continue
      fi
      if [ "$p" -lt 1024 ]; then
        say "⚠️ The panel runs as a restricted user and cannot bind a port below 1024; choose a higher port."
        continue
      fi
      if port_in_use "$p" && ! { [ "$existing" = "1" ] && [ "$p" = "$CFG_PORT" ]; }; then
        say "⚠️ Port $p is in use; choose another port."
        continue
      fi
      CFG_PORT="$p"
      break
    done
  fi

  # Random username and password with TIZROPANEL_RANDOM_CREDENTIALS=1
  local random_creds=0
  if [ "${TIZROPANEL_RANDOM_CREDENTIALS:-}" = "1" ] || [ "${TIZROPANEL_RANDOM_ADMIN:-}" = "1" ]; then
    random_creds=1
  fi

  # Admin username
  if [ -n "${TIZROPANEL_ADMIN_USER:-}" ]; then
    CFG_ADMIN_USER="$TIZROPANEL_ADMIN_USER"
    ADMIN_CHANGED=1
  elif [ "$random_creds" = "1" ]; then
    CFG_ADMIN_USER="$(random_admin_user)"
    ADMIN_CHANGED=1
  else
    local u=""
    while true; do
      read_input u "Admin username [$CFG_ADMIN_USER] (random = random): " || die "Input closed; installation cancelled."
      if [ -z "$u" ]; then u="$CFG_ADMIN_USER"; fi
      if [ "$u" = "random" ]; then u="$(random_admin_user)"; fi
      case "$u" in
        *[!A-Za-z0-9_.-]*) say "⚠️ The username may only contain letters/digits and _ . -."; continue ;;
      esac
      if [ "$u" != "$CFG_ADMIN_USER" ]; then ADMIN_CHANGED=1; fi
      CFG_ADMIN_USER="$u"
      break
    done
  fi

  # Admin password
  PASSWORD_GENERATED=0
  PASSWORD_CHANGED=0
  if [ "$random_creds" = "1" ] && [ -z "${TIZROPANEL_ADMIN_PASSWORD:-}" ]; then
    CFG_ADMIN_PASSWORD="$(rand_hex 12)"
    PASSWORD_GENERATED=1
    PASSWORD_CHANGED=1
  elif [ -n "${TIZROPANEL_ADMIN_PASSWORD:-}" ]; then
    CFG_ADMIN_PASSWORD="$TIZROPANEL_ADMIN_PASSWORD"
    PASSWORD_CHANGED=1
  else
    local pw="" pw2=""
    while true; do
      if [ "$existing" = "1" ]; then
        read_secret pw "Admin password (empty = keep current password): " || die "Input closed; installation cancelled."
      else
        read_secret pw "Admin password (empty = generate a random password): " || die "Input closed; installation cancelled."
      fi
      if [ -z "$pw" ]; then
        if [ "$existing" = "1" ]; then
          break
        fi
        CFG_ADMIN_PASSWORD="$(openssl rand -hex 12)"
        PASSWORD_GENERATED=1
        PASSWORD_CHANGED=1
        break
      fi
      read_secret pw2 "Repeat admin password: " || die "Input closed; installation cancelled."
      if [ "$pw" != "$pw2" ]; then
        say "⚠️ The two passwords do not match; try again."
        continue
      fi
      CFG_ADMIN_PASSWORD="$pw"
      PASSWORD_CHANGED=1
      break
    done
  fi

  # Public host (for the subscription link)
  if [ -n "${TIZROPANEL_PUBLIC_HOST:-}" ]; then
    CFG_PUBLIC_HOST="$TIZROPANEL_PUBLIC_HOST"
  else
    local detected h=""
    detected="$(detect_public_ip)"
    if [ -z "$CFG_PUBLIC_HOST" ]; then CFG_PUBLIC_HOST="$detected"; fi
    read_input h "Public domain or IP for the subscription link [$CFG_PUBLIC_HOST]: " || die "Input closed; installation cancelled."
    if [ -n "$h" ]; then CFG_PUBLIC_HOST="$h"; fi
  fi

  # Panel base path (the panel opens under /<random path>)
  if [ -n "${TIZROPANEL_BASE_PATH:-}" ]; then
    if [ "$TIZROPANEL_BASE_PATH" = "random" ]; then
      CFG_BASE_PATH="$(random_base_path)"
    else
      CFG_BASE_PATH="$(normalize_base_path "$TIZROPANEL_BASE_PATH")" \
        || die "TIZROPANEL_BASE_PATH is invalid (only letters/digits and _ -): $TIZROPANEL_BASE_PATH"
    fi
  elif [ "${TIZROPANEL_RANDOM_BASE_PATH:-}" = "1" ]; then
    CFG_BASE_PATH="$(random_base_path)"
  elif [ "$existing" = "0" ] && [ -t 0 ]; then
    # Only asked in interactive installs so scripted/pipe installs do not break.
    local bp=""
    while true; do
      read_input bp "Panel base path (empty = no path, random = random, or a custom path): " \
        || die "Input closed; installation cancelled."
      if [ "$bp" = "random" ]; then
        CFG_BASE_PATH="$(random_base_path)"
        break
      fi
      if CFG_BASE_PATH="$(normalize_base_path "$bp")"; then break; fi
      say "⚠️ The path may only contain letters/digits and _ - (no / inside)."
    done
  fi

  # SSL and Xray version from env (certbot runs after the services come up)
  if [ -n "${TIZROPANEL_SSL_CERT:-}" ]; then CFG_SSL_CERT="$TIZROPANEL_SSL_CERT"; fi
  if [ -n "${TIZROPANEL_SSL_KEY:-}" ]; then CFG_SSL_KEY="$TIZROPANEL_SSL_KEY"; fi
  if [ -n "${TIZROPANEL_XRAY_VERSION:-}" ]; then CFG_XRAY_VERSION="$TIZROPANEL_XRAY_VERSION"; fi

  # Keys: keep existing ones, create missing ones
  if [ -z "$CFG_SECRET" ]; then CFG_SECRET="$(rand_hex 32)"; fi
  if [ -z "$CFG_API_TOKEN" ]; then CFG_API_TOKEN="$(rand_hex 24)"; fi
}

# ---------- Operations ----------
do_install() {
  need_root
  check_os
  detect_arch
  ensure_packages
  resolve_source
  prompt_install_config
  download_xray
  create_user_and_dirs
  copy_package
  write_env
  if [ "$PASSWORD_CHANGED" = "1" ] || [ "$ADMIN_CHANGED" = "1" ] || ! is_installed; then
    run_panel_cli init-admin "$CFG_ADMIN_USER" "$CFG_ADMIN_PASSWORD"
  fi
  run_panel_cli gen-config
  fix_data_perms
  install_units
  install_polkit_rule
  install_tizropanel_command
  svc_enable xray tizropanel
  svc_action restart xray
  svc_action restart tizropanel
  ufw_allow_port "$CFG_PORT"
  if ! verify_services; then
    die "Installation finished but the services did not come up; check the log above (tizropanel logs)."
  fi
  # Extra options from env; their failure does not break the main installation.
  if [ -n "${TIZROPANEL_SSL_DOMAIN:-}" ] && [ -z "$CFG_SSL_CERT" ]; then
    ssl_certbot "$TIZROPANEL_SSL_DOMAIN" "${TIZROPANEL_SSL_EMAIL:-}" \
      || say "⚠️ Obtaining the SSL certificate failed; try again later with 'tizropanel ssl'."
  elif [ "${TIZROPANEL_SSL_SELF_SIGNED:-}" = "1" ] && [ -z "$CFG_SSL_CERT" ]; then
    ssl_self_signed "$CFG_PUBLIC_HOST" \
      || say "⚠️ Creating the self-signed certificate failed."
  fi
  if [ "${TIZROPANEL_FAIL2BAN:-}" = "1" ]; then
    install_fail2ban || say "⚠️ Installing fail2ban failed; try later with 'tizropanel fail2ban'."
  fi
  case ",${TIZROPANEL_SIDECARS:-}," in
    *,tuic,*) install_tuic || say "⚠️ Installing tuic-server failed." ;;
  esac
  if [ "${TIZROPANEL_INSTALL_TUIC:-}" = "1" ]; then
    install_tuic || say "⚠️ Installing tuic-server failed."
  fi
  case ",${TIZROPANEL_SIDECARS:-}," in
    *,amneziawg,*|*,awg,*) install_amneziawg || say "⚠️ AmneziaWG installation did not complete (see explanation above)." ;;
  esac
  if [ "${TIZROPANEL_INSTALL_AMNEZIAWG:-}" = "1" ]; then
    install_amneziawg || say "⚠️ AmneziaWG installation did not complete (see explanation above)."
  fi
  write_install_result
  say ""
  say "🎉 TizroPanel installation finished!"
  say "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  say "🌐 Panel address:  $(panel_url)"
  say "👤 Username: $CFG_ADMIN_USER"
  if [ "$PASSWORD_GENERATED" = "1" ] || [ "$PASSWORD_CHANGED" = "1" ]; then
    say "🔑 Password:   $CFG_ADMIN_PASSWORD"
  else
    say "🔑 Password:   the previous password was kept."
  fi
  if [ -n "$CFG_BASE_PATH" ]; then
    say "🛣 Base path:  $CFG_BASE_PATH (the panel does not open without this path)"
  fi
  say "🧩 Token API:   $CFG_API_TOKEN"
  say "📄 Install result:  $RESULT_FILE (login details; chmod 600)"
  say "🛠 Management:     the tizropanel command (menu) or tizropanel help"
  say "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  say "Next step: log in to the panel, create an inbound, add a client and copy the subscription link."
  say "Note: also open the ports of the inbounds you create in the server firewall."
}

do_backup() {
  need_root
  if [ ! -d "$INSTALL_DIR" ]; then
    die "Directory $INSTALL_DIR does not exist; there is nothing to back up."
  fi
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  local ts items=()
  ts="$(date +%Y%m%d-%H%M%S)"
  BACKUP_FILE="$BACKUP_DIR/tizropanel-$ts.tar.gz"
  if [ -d "$DATA_DIR" ]; then items+=(data); fi
  if [ -f "$ENV_FILE" ]; then items+=(.env); fi
  if [ -f "$RESULT_FILE" ]; then items+=(install-result.env); fi
  if [ "${#items[@]}" -eq 0 ]; then
    die "No data or .env was found to back up."
  fi
  tar -czf "$BACKUP_FILE" -C "$INSTALL_DIR" "${items[@]}"
  chmod 600 "$BACKUP_FILE"
  say "💾 Backup created: $BACKUP_FILE"
}

UPDATE_BACKUP_FILE=""

prepare_update() {
  need_root
  require_installed
  check_os
  ensure_packages
  do_backup
  UPDATE_BACKUP_FILE="$BACKUP_FILE"
}

finish_update() {
  local label="${1:-stable}" backup_path="$UPDATE_BACKUP_FILE"
  copy_package
  load_cfg
  download_xray
  create_user_and_dirs
  # .env is rewritten with the new keys (base path/SSL/fail2ban);
  # existing values are preserved.
  write_env
  fix_data_perms
  install_units
  install_polkit_rule
  install_tizropanel_command
  if [ -f /etc/fail2ban/jail.d/tizropanel.conf ]; then
    write_fail2ban_config && svc_action restart fail2ban || true
  fi
  svc_action restart xray || true
  svc_action restart tizropanel || true
  if verify_services; then
    write_install_result
    say "✅ Update ($label) finished. Pre-update backup: $backup_path"
  else
    err "The services did not come up after the update."
    if [ -f "$XRAY_BIN.bak" ]; then
      say "↩️ Restoring the previous binary of Xray ..."
      install -m 755 "$XRAY_BIN.bak" "$XRAY_BIN"
      svc_action restart xray || true
    fi
    say "To restore data and settings: tar -xzf $backup_path -C $INSTALL_DIR"
    say "Then: tizropanel restart"
    exit 1
  fi
}

do_update() {
  prepare_update
  resolve_source
  finish_update "stable"
}

do_update_dev() {
  local branch="${1:-${TIZROPANEL_DEV_BRANCH:-dev}}"
  if ! valid_git_ref "$branch"; then
    die "Invalid development branch name: $branch"
  fi
  say "🧪 The development channel may be unstable; a backup is taken before installation."
  if ! confirm "Update from branch '$branch'?"; then
    say "Cancelled."
    return 0
  fi
  prepare_update
  clone_repo_ref "$branch" hard
  finish_update "development channel: $branch"
}

do_update_menu() {
  need_root
  check_os
  ensure_packages
  resolve_source
  if [ ! -f "$SRC_DIR/install.sh" ]; then
    die "install.sh was not found in the source: $SRC_DIR"
  fi
  bash -n "$SRC_DIR/install.sh" \
    || die "The new menu version has a syntax error and was not replaced."
  local target=""
  if is_installed; then
    target="$INSTALL_DIR/install.sh"
  elif [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    target="$SCRIPT_PATH"
  else
    die "Install TizroPanel first so the management menu is registered on the server."
  fi
  if [ "$SRC_DIR/install.sh" != "$target" ]; then
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    if [ -f "$target" ]; then
      cp -a "$target" "$BACKUP_DIR/install.sh.$(date +%Y%m%d-%H%M%S).bak"
      chmod 600 "$BACKUP_DIR"/install.sh.*.bak 2>/dev/null || true
    fi
    install -m 755 "$SRC_DIR/install.sh" "$target"
  else
    say "ℹ️ No fresh source was fetched from the repository; the current menu is re-registered."
  fi
  if is_installed; then
    install_tizropanel_command
  fi
  say "✅ Management menu updated: $target"
  say "   Next run: tizropanel"
}

do_legacy() {
  local ref="${1:-}" choice=""
  need_root
  require_installed
  if [ -z "$ref" ]; then
    say "🕰 Older Tizro version"
    say " 1) Install an older panel branch/tag from the repository"
    say " 2) Choose an older core version Xray"
    say " 0) Back"
    read_input choice "Choose: " || return 0
    case "$choice" in
      1)
        read_input ref "Older tag or branch name (e.g. v1.0.0): " \
          || die "Input closed; cancelled."
        ;;
      2) do_xray_version ""; return $? ;;
      0) return 0 ;;
      *) say "⚠️ Invalid choice."; return 0 ;;
    esac
  fi
  if ! valid_git_ref "$ref"; then
    die "Invalid tag/branch name: $ref"
  fi
  say "⚠️ Rolling back to an older version may be incompatible with the current database."
  say "   A full backup is taken before installation so you have a way back."
  if ! confirm_strict "Install version '$ref'?"; then
    say "Cancelled."
    return 0
  fi
  prepare_update
  clone_repo_ref "$ref" hard
  finish_update "older version: $ref"
}

do_uninstall() {
  need_root
  require_installed
  load_cfg
  local port="$CFG_PORT"
  if ! confirm "TizroPanel uninstall? (services and the tizropanel command will be removed)"; then
    say "Cancelled."
    return 0
  fi
  svc_action stop tizropanel xray >/dev/null 2>&1 || true
  svc_disable tizropanel xray
  svc_action stop tuic-server >/dev/null 2>&1 || true
  svc_disable tuic-server
  rm -f /etc/systemd/system/tizropanel.service /etc/systemd/system/xray.service
  rm -f /etc/systemd/system/tuic-server.service
  rm -f /etc/init.d/tizropanel /etc/init.d/xray /etc/init.d/tuic-server
  rm -f /usr/local/bin/tizropanel
  rm -f /etc/polkit-1/rules.d/49-tizropanel.rules
  rm -f /etc/polkit-1/localauthority/50-local.d/49-tizropanel.pkla
  rm -f /etc/letsencrypt/renewal-hooks/deploy/tizropanel.sh
  if [ -f /etc/fail2ban/jail.d/tizropanel.conf ]; then
    remove_fail2ban_config
    svc_action restart fail2ban >/dev/null 2>&1 || true
    say "ℹ️ jail for TizroPanel was removed from fail2ban (fail2ban itself was not removed)."
  fi
  svc_daemon_reload || true
  say "ℹ️ Sidecar binaries (tuic-server/amneziawg) and SSL certificates were not removed." 
  ufw_delete_port "$port"
  if confirm_strict "Also completely delete data and settings ($INSTALL_DIR)?"; then
    rm -rf "$INSTALL_DIR"
    say "🗑 Data deleted."
  else
    say "📁 Data and settings were kept in $INSTALL_DIR (to reinstall, just install again)."
  fi
  if confirm_strict "Also delete the Xray binary ($XRAY_BIN and $XRAY_SHARE_DIR)?"; then
    rm -f "$XRAY_BIN" "$XRAY_BIN.bak"
    rm -rf "$XRAY_SHARE_DIR"
    say "🗑 Xray deleted."
  else
    say "ℹ️ The Xray binary and the $SERVICE_USER system user remain."
  fi
  say "✅ TizroPanel uninstall finished."
}

do_change() {
  need_root
  require_installed
  load_cfg
  local old_port="$CFG_PORT" old_user="$CFG_ADMIN_USER"
  local p="" u="" pw="" pw2=""

  while true; do
    read_input p "New panel port (empty = keep $CFG_PORT): " || die "Input closed; cancelled."
    if [ -z "$p" ]; then break; fi
    if ! valid_port "$p"; then say "⚠️ Invalid port."; continue; fi
    if [ "$p" -lt 1024 ]; then
      say "⚠️ The panel cannot bind a port below 1024; choose a higher port."
      continue
    fi
    if [ "$p" != "$CFG_PORT" ] && port_in_use "$p"; then
      say "⚠️ Port $p is in use."
      continue
    fi
    CFG_PORT="$p"
    break
  done

  while true; do
    read_input u "Admin username (empty = keep $CFG_ADMIN_USER): " || die "Input closed; cancelled."
    if [ -z "$u" ]; then break; fi
    case "$u" in
      *[!A-Za-z0-9_.-]*) say "⚠️ Invalid username."; continue ;;
    esac
    CFG_ADMIN_USER="$u"
    break
  done

  while true; do
    read_secret pw "New admin password (empty = keep current password): " || die "Input closed; cancelled."
    if [ -z "$pw" ]; then break; fi
    read_secret pw2 "Repeat new password: " || die "Input closed; cancelled."
    if [ "$pw" != "$pw2" ]; then say "⚠️ The two passwords do not match."; continue; fi
    CFG_ADMIN_PASSWORD="$pw"
    PASSWORD_CHANGED=1
    break
  done

  if [ -n "${TIZROPANEL_BASE_PATH:-}" ]; then
    if [ "$TIZROPANEL_BASE_PATH" = "random" ]; then
      CFG_BASE_PATH="$(random_base_path)"
    else
      CFG_BASE_PATH="$(normalize_base_path "$TIZROPANEL_BASE_PATH")" \
        || die "TIZROPANEL_BASE_PATH is invalid: $TIZROPANEL_BASE_PATH"
    fi
  elif [ -t 0 ]; then
    local bp=""
    while true; do
      read_input bp "Panel base path (empty = keep '${CFG_BASE_PATH:-no path}', random = random, - = remove path): " \
        || die "Input closed; cancelled."
      if [ -z "$bp" ]; then break; fi
      if [ "$bp" = "-" ]; then CFG_BASE_PATH=""; break; fi
      if [ "$bp" = "random" ]; then CFG_BASE_PATH="$(random_base_path)"; break; fi
      if CFG_BASE_PATH="$(normalize_base_path "$bp")"; then break; fi
      say "⚠️ The path may only contain letters/digits and _ -."
    done
  fi

  write_env
  if [ "$PASSWORD_CHANGED" = "1" ] || [ "$CFG_ADMIN_USER" != "$old_user" ]; then
    run_panel_cli init-admin "$CFG_ADMIN_USER" "$CFG_ADMIN_PASSWORD"
    fix_data_perms
  fi
  if [ "$CFG_PORT" != "$old_port" ]; then
    ufw_allow_port "$CFG_PORT"
    ufw_delete_port "$old_port"
  fi
  svc_action restart tizropanel
  if ! verify_services; then
    die "Changes were saved but the service did not come up; see tizropanel logs."
  fi
  write_install_result
  say "✅ Changes applied."
  say "🌐 Panel address:  $(panel_url)"
  say "👤 Username: $CFG_ADMIN_USER"
}


# Directly change the admin username and password from the server menu.
# Leaving a field empty keeps its current value; port and base path are untouched.
do_change_credentials() {
  need_root
  require_installed
  load_cfg
  local old_user="$CFG_ADMIN_USER" u="" pw="" pw2=""
  say "👤 Current username: $CFG_ADMIN_USER"
  while true; do
    read_input u "New username (empty = keep current name): " \
      || die "Input closed; cancelled."
    if [ -z "$u" ]; then break; fi
    case "$u" in
      *[!A-Za-z0-9_.-]*) say "⚠️ The username may only contain letters/digits and _ . -."; continue ;;
    esac
    CFG_ADMIN_USER="$u"
    break
  done
  while true; do
    read_secret pw "New password (empty = keep current password): " \
      || die "Input closed; cancelled."
    if [ -z "$pw" ]; then break; fi
    read_secret pw2 "Repeat new password: " \
      || die "Input closed; cancelled."
    if [ "$pw" != "$pw2" ]; then
      say "⚠️ The two passwords do not match; enter them again."
      continue
    fi
    CFG_ADMIN_PASSWORD="$pw"
    PASSWORD_CHANGED=1
    break
  done
  if [ "$CFG_ADMIN_USER" = "$old_user" ] && [ "$PASSWORD_CHANGED" != "1" ]; then
    say "ℹ️ No change was made."
    return 0
  fi
  write_env
  run_panel_cli init-admin "$CFG_ADMIN_USER" "$CFG_ADMIN_PASSWORD"
  fix_data_perms
  svc_action restart tizropanel
  if ! verify_services; then
    die "Username/password were saved but the service did not come up; see tizropanel logs."
  fi
  write_install_result
  say "✅ Username and password updated."
  say "🌐 Panel address:  $(panel_url)"
  say "👤 Username: $CFG_ADMIN_USER"
}

do_credentials_menu() {
  local choice=""
  say "👤 Tizro admin identity"
  say " 1) Manually change username and password"
  say " 2) Randomly reset username/password"
  say " 3) View current login details"
  say " 0) Back"
  read_input choice "Choose: " || return 0
  case "$choice" in
    1) do_change_credentials ;;
    2) do_reset_credentials ;;
    3) do_credentials ;;
    0) ;;
    *) say "⚠️ Invalid choice." ;;
  esac
}

apply_panel_network_change() {
  write_env
  svc_action restart tizropanel
  if ! verify_services; then
    die "The change was saved but the service did not come up; see tizropanel logs."
  fi
  write_install_result
}

do_reset_base_path() {
  need_root
  require_installed
  load_cfg
  local mode="${1:-}" choice="" custom=""
  if [ -z "$mode" ]; then
    say "🛣 Current secret path: ${CFG_BASE_PATH:-no path}"
    say " 1) Create a fresh random path"
    say " 2) Remove the secret path"
    say " 3) Set a custom path"
    say " 0) Back"
    read_input choice "Choose: " || return 0
    case "$choice" in
      1) mode="random" ;;
      2) mode="-" ;;
      3)
        read_input custom "New path (only letters/digits and _ -): " \
          || die "Input closed; cancelled."
        mode="$custom"
        ;;
      0) return 0 ;;
      *) say "⚠️ Invalid choice."; return 0 ;;
    esac
  fi
  if [ "$mode" = "random" ]; then
    CFG_BASE_PATH="$(random_base_path)"
  elif [ "$mode" = "-" ] || [ "$mode" = "none" ]; then
    CFG_BASE_PATH=""
  else
    CFG_BASE_PATH="$(normalize_base_path "$mode")" \
      || die "Invalid path (only letters/digits and _ -): $mode"
  fi
  apply_panel_network_change
  say "✅ Web secret path reset."
  say "🌐 New panel address: $(panel_url)"
}

do_change_port() {
  need_root
  require_installed
  load_cfg
  local old_port="$CFG_PORT" port="${1:-}"
  if [ -z "$port" ]; then
    read_input port "New panel port (current: $CFG_PORT): " \
      || die "Input closed; cancelled."
  fi
  if ! valid_port "$port" || [ "$port" -lt 1024 ]; then
    die "The port must be a number between 1024 and 65535: $port"
  fi
  if [ "$port" != "$old_port" ] && port_in_use "$port"; then
    die "Port $port is in use."
  fi
  CFG_PORT="$port"
  if [ "$port" != "$old_port" ]; then
    firewall_allow "$port" tcp
  fi
  apply_panel_network_change
  if [ "$port" != "$old_port" ]; then
    firewall_delete "$old_port" tcp
  fi
  say "✅ Panel port changed."
  say "🌐 New panel address: $(panel_url)"
}

do_reset_settings() {
  need_root
  require_installed
  load_cfg
  local mode="${1:-}" choice=""
  if [ -z "$mode" ]; then
    say "♻️ Reset Tizro settings"
    say "   Inbounds, clients, username, admin password and 2FA are not deleted."
    say " 1) Only internal panel settings back to defaults"
    say " 2) Internal + network settings (port 2087, random path, SSL off)"
    say " 0) Back"
    read_input choice "Choose: " || return 0
    case "$choice" in
      1) mode="panel" ;;
      2) mode="full" ;;
      0) return 0 ;;
      *) say "⚠️ Invalid choice."; return 0 ;;
    esac
  fi
  case "$mode" in panel|full) ;; *)
    die "Usage: tizropanel reset-settings [panel|full]" ;;
  esac
  if ! confirm_strict "Reset settings? (a backup is taken first)"; then
    say "Cancelled."
    return 0
  fi
  do_backup
  local backup_path="$BACKUP_FILE" old_port="$CFG_PORT"
  svc_action stop tizropanel >/dev/null 2>&1 || true
  db_reset_panel_settings
  if [ "$mode" = "full" ]; then
    CFG_HOST="0.0.0.0"
    CFG_PORT="$DEFAULT_PORT"
    CFG_BASE_PATH="$(random_base_path)"
    CFG_SSL_CERT=""
    CFG_SSL_KEY=""
    CFG_PUBLIC_HOST="$(detect_public_ip)"
  fi
  write_env
  run_panel_cli gen-config >/dev/null 2>&1 || true
  fix_data_perms
  svc_action restart xray || true
  svc_action restart tizropanel
  if ! verify_services; then
    die "Settings were reset but the service did not come up; backup: $backup_path"
  fi
  if [ "$mode" = "full" ] && [ "$CFG_PORT" != "$old_port" ]; then
    firewall_allow "$CFG_PORT" tcp
    firewall_delete "$old_port" tcp
  fi
  write_install_result
  say "✅ Settings restored to defaults. Pre-reset backup: $backup_path"
  say "🌐 Panel address: $(panel_url)"
  say "👤 Username: $CFG_ADMIN_USER"
}

do_current_settings() {
  need_root
  require_installed
  load_cfg
  detect_platform
  local db_size="unknown" latest_backup="none"
  if [ -f "$(panel_db_file)" ]; then
    db_size="$(du -h "$(panel_db_file)" 2>/dev/null | awk '{print $1}')"
  fi
  latest_backup="$(ls -1t "$BACKUP_DIR"/tizropanel-*.tar.gz 2>/dev/null | head -n 1 || true)"
  if [ -z "$latest_backup" ]; then latest_backup="none"; fi
  say "🧭 Current Tizro settings"
  say "────────────────────────────────────────"
  say "🖥 System:          ${OS_ID:-unknown} ${OS_VERSION:-} (${PKG_MANAGER:-?}/${SVC_MANAGER:-?})"
  say "🌐 Panel address:      $(panel_url)"
  say "👤 Username:    $CFG_ADMIN_USER"
  say "🔌 Panel port:      $CFG_PORT"
  say "🛣 Secret path:     ${CFG_BASE_PATH:-no path}"
  say "🏠 Public host:  ${CFG_PUBLIC_HOST:-auto-detect}"
  if [ -n "$CFG_SSL_CERT" ]; then
    say "🔐 SSL:           enabled ($CFG_SSL_CERT)"
  else
    say "🔓 SSL:           disabled"
  fi
  say "🛰 Panel status:     $(svc_state_label tizropanel)"
  say "🧠 Status Xray:    $(svc_state_label xray)"
  say "⏰ Autostart:   $(autostart_label)"
  if [ -x "$XRAY_BIN" ]; then
    say "🧠 Core version:     $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
  fi
  say "🗄 Panel database:   $(panel_db_file) ($db_size)"
  say "💾 Latest backup:    $latest_backup"
  say "📁 Install directory:      $INSTALL_DIR"
  if [ "${1:-}" = "menu" ] || [ "${TIZROPANEL_FROM_MENU:-}" = "1" ]; then
    local choice=""
    say ""
    say " 1) View login details"
    say " 2) Create a backup now"
    say " 3) Sidecar services status"
    say " 4) Choose version Xray"
    say " 0) Back"
    read_input choice "Choose: " || return 0
    case "$choice" in
      1) do_credentials ;;
      2) do_backup ;;
      3) sidecars_status ;;
      4) do_xray_version "" ;;
      0) ;;
      *) say "⚠️ Invalid choice." ;;
    esac
  fi
}

do_start() {
  need_root
  require_installed
  svc_action start xray tizropanel
  if verify_services; then
    say "▶️ Panel and core started."
  else
    die "The services did not fully come up; see tizropanel logs."
  fi
}

do_stop() {
  need_root
  require_installed
  svc_action stop tizropanel xray
  say "⏹ Panel and core stopped."
}

do_restart() {
  need_root
  require_installed
  svc_action restart xray
  svc_action restart tizropanel
  if verify_services; then
    say "🔄 Panel and core restarted."
  else
    die "Restart finished but a service did not come up; see tizropanel logs."
  fi
}

do_restart_xray() {
  need_root
  require_installed
  if [ -x "$XRAY_BIN" ] && [ -f "$XRAY_CONFIG" ]; then
    if ! "$XRAY_BIN" run -test -config "$XRAY_CONFIG" >/dev/null 2>&1; then
      err "The current Xray config is invalid; to avoid an outage, no restart was done."
      "$XRAY_BIN" run -test -config "$XRAY_CONFIG" || true
      return 1
    fi
  fi
  svc_action restart xray
  sleep 1
  if svc_is_active xray; then
    say "🧠 Xray core restarted and is running."
  else
    die "Xray core did not come up after restart; see tizropanel logs xray."
  fi
}

do_autostart_enable() { do_autostart enable; }
do_autostart_disable() { do_autostart disable; }

do_autostart() {
  need_root
  require_installed
  local mode="${1:-}"
  case "$mode" in
    enable|on)
      svc_enable xray tizropanel
      if svc_is_enabled xray && svc_is_enabled tizropanel; then
        say "⏰ Autostart for panel and core enabled."
      else
        die "Enabling autostart did not complete; check the services status."
      fi
      ;;
    disable|off)
      svc_disable xray tizropanel
      if ! svc_is_enabled xray && ! svc_is_enabled tizropanel; then
        say "⏰ Autostart for panel and core disabled (current services were not stopped)."
      else
        die "Disabling autostart did not complete; check the services status."
      fi
      ;;
    status|"")
      say "⏰ Autostart: $(autostart_label)"
      if svc_is_enabled tizropanel; then say "   Panel: enabled"; else say "   Panel: disabled"; fi
      if svc_is_enabled xray; then say "   Xray: enabled"; else say "   Xray: disabled"; fi
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel autostart [enable|disable|status]" >&2
      return 2
      ;;
  esac
}

do_status() {
  detect_platform
  say "🖥 System: ${OS_ID:-unknown} ${OS_VERSION:-} (package: ${PKG_MANAGER:-?}, service: ${SVC_MANAGER:-?})"
  if is_installed; then
    load_cfg
    say "🌐 Panel address:  $(panel_url)"
    say "👤 Username: $CFG_ADMIN_USER"
    say "🛰 Panel: $(svc_state_label tizropanel) · 🧠 Xray: $(svc_state_label xray) · ⏰ Autostart: $(autostart_label)"
    if [ -n "$CFG_SSL_CERT" ]; then
      say "🔐 SSL: enabled ($CFG_SSL_CERT)"
      if command -v openssl >/dev/null 2>&1 && [ -f "$CFG_SSL_CERT" ]; then
        openssl x509 -in "$CFG_SSL_CERT" -noout -issuer -enddate 2>/dev/null || true
      fi
    else
      say "🔓 SSL: disabled (tizropanel ssl)"
    fi
    if [ -f /etc/fail2ban/jail.d/tizropanel.conf ]; then
      say "🛡 fail2ban: jail for TizroPanel is installed (tizropanel fail2ban status)"
    fi
    if [ -x "$TUIC_BIN" ]; then say "🧩 tuic-server: installed ($TUIC_BIN)"; fi
    if command -v awg >/dev/null 2>&1 || [ -x "$AWG_GO_BIN" ]; then
      say "🧩 AmneziaWG: tools installed"
    fi
    if command -v curl >/dev/null 2>&1 && svc_is_active tizropanel; then
      local scheme="http" code=""
      if [ -n "$CFG_SSL_CERT" ]; then scheme="https"; fi
      code="$(curl -k -sS -o /dev/null -w '%{http_code}' --max-time 5 \
        "$scheme://127.0.0.1:$CFG_PORT$CFG_BASE_PATH/" 2>/dev/null || true)"
      if [ -n "$code" ] && [ "$code" != "000" ]; then
        say "🩺 Local panel response: HTTP $code"
      else
        say "⚠️ The panel did not respond on localhost."
      fi
    fi
    if [ -x "$XRAY_BIN" ] && [ -f "$XRAY_CONFIG" ]; then
      if "$XRAY_BIN" run -test -config "$XRAY_CONFIG" >/dev/null 2>&1; then
        say "✅ Xray config is valid."
      else
        say "❌ Xray config has an error; see tizropanel logs xray."
      fi
    fi
    say "💽 Disk: $(df -h "$INSTALL_DIR" 2>/dev/null | awk 'NR==2 {print $3 " of " $2 " (" $5 ")"}')"
    if [ -r /proc/loadavg ]; then
      say "📈 System load: $(awk '{print $1 " " $2 " " $3}' /proc/loadavg)"
    fi
  else
    say "ℹ️ TizroPanel is not installed."
  fi
  if [ -x "$XRAY_BIN" ]; then
    say "🧠 $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
  fi
  if is_installed; then svc_status tizropanel xray; fi
  if [ "${TIZROPANEL_FROM_MENU:-}" = "1" ] && is_installed; then
    local choice=""
    say ""
    say " 1) Create a backup"
    say " 2) Sidecar services status"
    say " 3) View current settings"
    say " 0) Back"
    read_input choice "Choose: " || return 0
    case "$choice" in
      1) do_backup ;;
      2) sidecars_status ;;
      3) TIZROPANEL_FROM_MENU=0 do_current_settings ;;
      0) ;;
      *) say "⚠️ Invalid choice." ;;
    esac
  fi
}

do_logs() {
  local mode="${1:-}" choice=""
  if [ -z "$mode" ] && [ "${TIZROPANEL_FROM_MENU:-}" = "1" ]; then
    say "📜 Tizro event log"
    say " 1) Latest logs of panel and Xray"
    say " 2) Follow logs live"
    say " 3) Panel log only"
    say " 4) Only the log of Xray"
    say " 5) Limit log for IP / fail2ban"
    say " 0) Back"
    read_input choice "Choose: " || return 0
    case "$choice" in
      1) mode="all" ;;
      2) mode="follow" ;;
      3) mode="panel" ;;
      4) mode="xray" ;;
      5) mode="fail2ban" ;;
      0) return 0 ;;
      *) say "⚠️ Invalid choice."; return 0 ;;
    esac
  fi
  case "$mode" in
    ""|all) svc_logs "" -u tizropanel -u xray ;;
    -f|follow) svc_logs follow -u tizropanel -u xray ;;
    panel|tizropanel) svc_logs "" -u tizropanel ;;
    xray) svc_logs "" -u xray ;;
    fail2ban|ip-limit)
      if [ -f "$FAIL2BAN_LOG" ]; then
        tail -n 100 "$FAIL2BAN_LOG"
      else
        say "ℹ️ The IP limit log has not been created yet: $FAIL2BAN_LOG"
      fi
      if command -v fail2ban-client >/dev/null 2>&1; then
        fail2ban-client status tizropanel 2>/dev/null || true
      fi
      ;;
    *)
      err "Invalid log mode: $mode"
      say "Usage: tizropanel logs [all|follow|panel|xray|fail2ban]" >&2
      return 2
      ;;
  esac
}

# ---------- Login details: view and reset ----------
do_credentials() {
  need_root
  require_installed
  load_cfg
  say "🌐 Panel address:  $(panel_url)"
  say "👤 Username: $CFG_ADMIN_USER"
  say "🔑 Password:   $CFG_ADMIN_PASSWORD"
  if [ -n "$CFG_BASE_PATH" ]; then say "🛣 Base path:  $CFG_BASE_PATH"; fi
  if [ -n "$CFG_SSL_CERT" ]; then
    say "🔐 SSL: enabled ($CFG_SSL_CERT)"
  else
    say "🔓 SSL: disabled"
  fi
  say "🧩 Token API:   $CFG_API_TOKEN"
  say "📄 Result file: $RESULT_FILE"
  say "ℹ️ If you changed the password inside the panel itself, this value is old; create a fresh password with 'tizropanel reset-credentials'."
}

do_reset_credentials() {
  need_root
  require_installed
  load_cfg
  if confirm "Make the username random too? (no = keep $CFG_ADMIN_USER)"; then
    CFG_ADMIN_USER="$(random_admin_user)"
  fi
  CFG_ADMIN_PASSWORD="$(rand_hex 12)"
  PASSWORD_GENERATED=1
  PASSWORD_CHANGED=1
  write_env
  run_panel_cli init-admin "$CFG_ADMIN_USER" "$CFG_ADMIN_PASSWORD"
  fix_data_perms
  svc_action restart tizropanel
  if ! verify_services; then
    die "The fresh password was saved but the service did not come up; see tizropanel logs."
  fi
  write_install_result
  say "✅ Fresh login details created:"
  say "🌐 Panel address:  $(panel_url)"
  say "👤 Username: $CFG_ADMIN_USER"
  say "🔑 Password:   $CFG_ADMIN_PASSWORD"
  say "📄 Also saved in $RESULT_FILE (chmod 600)."
}

# ---------- SSL ----------
# Copies the certificate to $SSL_DIR so the restricted panel user can read it
# (the Let's Encrypt private key is readable only by root).
ssl_install_copy() {
  local src_cert="$1" src_key="$2"
  if [ ! -f "$src_cert" ]; then die "Certificate file not found: $src_cert"; fi
  if [ ! -f "$src_key" ]; then die "Private key file not found: $src_key"; fi
  mkdir -p "$SSL_DIR"
  install -m 644 "$src_cert" "$SSL_DIR/panel.crt"
  install -m 640 "$src_key" "$SSL_DIR/panel.key"
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "root:$SERVICE_USER" "$SSL_DIR/panel.key" "$SSL_DIR/panel.crt" || true
    chown "root:$SERVICE_USER" "$SSL_DIR" || true
  fi
  chmod 750 "$SSL_DIR"
  CFG_SSL_CERT="$SSL_DIR/panel.crt"
  CFG_SSL_KEY="$SSL_DIR/panel.key"
}

ssl_apply() {
  write_env
  svc_action restart tizropanel
  if ! verify_services; then
    die "SSL settings were saved but the service did not come up; see tizropanel logs. (If the certificate is broken: tizropanel ssl disable)"
  fi
  write_install_result
  say "🔐 SSL enabled. Panel address: $(panel_url)"
}

write_letsencrypt_hook() {
  local domain="$1" live="/etc/letsencrypt/live/$1"
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/tizropanel.sh <<EOF
#!/usr/bin/env bash
# Generated by TizroPanel install.sh: refresh the panel copy after renewal.
set -e
install -m 644 "$live/fullchain.pem" "$SSL_DIR/panel.crt"
install -m 640 "$live/privkey.pem" "$SSL_DIR/panel.key"
chown "root:$SERVICE_USER" "$SSL_DIR/panel.crt" "$SSL_DIR/panel.key" || true
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl restart tizropanel || true
elif command -v rc-service >/dev/null 2>&1; then
  rc-service tizropanel restart || true
fi
EOF
  chmod 755 /etc/letsencrypt/renewal-hooks/deploy/tizropanel.sh
}

valid_domain() {
  case "$1" in
    ""|*/*|*" "*|*:*|.*|*.|*..*|*[!A-Za-z0-9.-]*) return 1 ;;
    *.*) return 0 ;;
    *) return 1 ;;
  esac
}

ssl_certbot() {
  local domain="${1:-}" email="${2:-}"
  need_root
  require_installed
  load_cfg
  if [ -z "$domain" ]; then
    read_input domain "Panel domain (its DNS must point to this server): " \
      || die "Input closed; cancelled."
  fi
  case "$domain" in
    ""|*/*|*" "*|*:*) die "Invalid domain: $domain" ;;
  esac
  if [ -z "$email" ] && [ -t 0 ]; then
    read_input email "Email for Let's Encrypt (empty = no email): " || email=""
  fi
  ensure_packages certbot || die "Installing certbot failed."
  if ! command -v certbot >/dev/null 2>&1; then
    die "certbot was not installed. On the RHEL family EPEL is required; install it manually and try again."
  fi
  firewall_allow 80 tcp
  say "🔐 Obtaining a certificate for $domain with certbot (standalone, port 80 must be free and DNS correct) ..."
  local args=(certonly --standalone --non-interactive --agree-tos
              --keep-until-expiring -d "$domain")
  if [ -n "$email" ]; then
    args+=(-m "$email")
  else
    args+=(--register-unsafely-without-email)
  fi
  if ! certbot "${args[@]}"; then
    die "certbot failed. This usually means the domain DNS does not point to this server or port 80 is occupied/blocked."
  fi
  local live="/etc/letsencrypt/live/$domain"
  ssl_install_copy "$live/fullchain.pem" "$live/privkey.pem"
  # After each automatic renewal, the copied version and the panel service are refreshed.
  write_letsencrypt_hook "$domain"
  CFG_PUBLIC_HOST="$domain"
  ssl_apply
  say "ℹ️ Automatic renewal runs via the certbot timer/cron and the hook above updates the panel."
}

ssl_self_signed() {
  local host="${1:-}"
  need_root
  require_installed
  load_cfg
  if [ -z "$host" ]; then host="$CFG_PUBLIC_HOST"; fi
  if [ -z "$host" ]; then host="$(detect_public_ip)"; fi
  if [ -z "$host" ]; then host="localhost"; fi
  ensure_packages
  mkdir -p "$SSL_DIR"
  local san="DNS:$host"
  case "$host" in
    *[!0-9.]*) ;;
    *) san="IP:$host" ;;
  esac
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$SSL_DIR/panel.key" -out "$SSL_DIR/panel.crt" \
    -subj "/CN=$host" -addext "subjectAltName=$san" >/dev/null 2>&1 \
    || die "Creating the self-signed certificate failed."
  chmod 644 "$SSL_DIR/panel.crt"
  chmod 640 "$SSL_DIR/panel.key"
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "root:$SERVICE_USER" "$SSL_DIR/panel.crt" "$SSL_DIR/panel.key" || true
    chown "root:$SERVICE_USER" "$SSL_DIR" || true
  fi
  chmod 750 "$SSL_DIR"
  CFG_SSL_CERT="$SSL_DIR/panel.crt"
  CFG_SSL_KEY="$SSL_DIR/panel.key"
  ssl_apply
  say "⚠️ The certificate is self-signed; the browser warns but traffic is encrypted. A domain is required for a valid certificate (tizropanel ssl certbot)."
}

ssl_disable() {
  need_root
  require_installed
  load_cfg
  CFG_SSL_CERT=""
  CFG_SSL_KEY=""
  write_env
  svc_action restart tizropanel
  if ! verify_services; then
    die "SSL was turned off but the service did not come up; see tizropanel logs."
  fi
  write_install_result
  say "🔓 SSL turned off. Panel address: $(panel_url)"
}

do_ssl() {
  local mode="${1:-}"
  case "$mode" in
    certbot) ssl_certbot "${2:-}" "${3:-}" ;;
    self-signed|selfsigned) ssl_self_signed "${2:-}" ;;
    set)
      need_root; require_installed; load_cfg
      if [ -z "${2:-}" ] || [ -z "${3:-}" ]; then
        die "Usage: tizropanel ssl set /path/cert.pem /path/key.pem"
      fi
      ssl_install_copy "$2" "$3"
      ssl_apply
      ;;
    disable|off) ssl_disable ;;
    status)
      require_installed; load_cfg
      if [ -n "$CFG_SSL_CERT" ]; then
        say "🔐 SSL is enabled: $CFG_SSL_CERT"
        if command -v openssl >/dev/null 2>&1 && [ -f "$CFG_SSL_CERT" ]; then
          openssl x509 -in "$CFG_SSL_CERT" -noout -subject -enddate 2>/dev/null || true
        fi
      else
        say "🔓 SSL is disabled."
      fi
      say "🌐 Panel address: $(panel_url)"
      ;;
    "")
      need_root; require_installed; load_cfg
      if [ -n "$CFG_SSL_CERT" ]; then
        say "🔐 SSL is enabled: $CFG_SSL_CERT"
      else
        say "🔓 SSL is disabled."
      fi
      say ""
      say "  🔐 SSL certificate (cert)"
      say "  ──────────────────────────────────────────"
      say "   [ 1 ]  Valid certificate with certbot (domain required)"
      say "   [ 2 ]  Self-signed certificate (no domain, browser warning)"
      say "   [ 3 ]  Use an existing certificate file"
      say "   [ 4 ]  Turn off SSL"
      say "   [ 0 ]  Back"
      say ""
      local choice=""
      read_input choice "  ❯ Choose: " || return 0
      case "$choice" in
        1) ssl_certbot "" "" ;;
        2) ssl_self_signed "" ;;
        3)
          local cert="" key=""
          read_input cert "Certificate file path (cert/fullchain): " || die "Cancelled."
          read_input key "Private key file path (key): " || die "Cancelled."
          ssl_install_copy "$cert" "$key"
          ssl_apply
          ;;
        4) ssl_disable ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode SSL: $mode"
      say "Usage: tizropanel ssl [certbot domain email | self-signed | set cert key | disable | status]" >&2
      return 2
      ;;
  esac
}

# ---------- Certificate for Cloudflare ----------
cloudflare_dns_ssl() {
  local domain="${1:-}" email="${2:-}" token="${TIZROPANEL_CLOUDFLARE_API_TOKEN:-}"
  need_root
  require_installed
  load_cfg
  if [ -z "$domain" ]; then
    read_input domain "Panel domain on Cloudflare (e.g. panel.example.com): " \
      || die "Input closed; cancelled."
  fi
  if ! valid_domain "$domain"; then
    die "Invalid domain: $domain"
  fi
  if [ -z "$email" ] && [ -t 0 ]; then
    read_input email "Let's Encrypt email (empty = no email): " || email=""
  fi
  if [ -z "$token" ]; then
    say "The Cloudflare API token must have Zone -> DNS -> Edit access on this domain."
    read_secret token "Cloudflare API Token: " || die "Input closed; cancelled."
  fi
  if [ -z "$token" ]; then die "The Cloudflare API token is empty."; fi
  ensure_packages certbot certbot-dns-cloudflare \
    || die "Installing certbot or the Cloudflare plugin failed."
  if ! command -v certbot >/dev/null 2>&1; then
    die "certbot was not installed; on the RHEL family EPEL is required."
  fi
  local cred_dir="/root/.secrets/certbot"
  local cred_file="$cred_dir/cloudflare.ini"
  mkdir -p "$cred_dir"
  chmod 700 /root/.secrets "$cred_dir"
  ( umask 077; printf 'dns_cloudflare_api_token = %s\n' "$token" > "$cred_file" )
  chmod 600 "$cred_file"
  token=""
  local propagation="${TIZROPANEL_CLOUDFLARE_PROPAGATION_SECONDS:-30}"
  case "$propagation" in ''|*[!0-9]*) propagation=30 ;; esac
  say "☁️ Obtaining a valid certificate for $domain with the Cloudflare DNS challenge ..."
  local args=(certonly --dns-cloudflare
              --dns-cloudflare-credentials "$cred_file"
              --dns-cloudflare-propagation-seconds "$propagation"
              --non-interactive --agree-tos --keep-until-expiring
              -d "$domain")
  if [ -n "$email" ]; then
    args+=(-m "$email")
  else
    args+=(--register-unsafely-without-email)
  fi
  if ! certbot "${args[@]}"; then
    die "Obtaining the Cloudflare certificate failed; check the token, DNS access and that the domain is in the same account."
  fi
  local live="/etc/letsencrypt/live/$domain"
  ssl_install_copy "$live/fullchain.pem" "$live/privkey.pem"
  write_letsencrypt_hook "$domain"
  CFG_PUBLIC_HOST="$domain"
  ssl_apply
  say "☁️ Cloudflare certificate enabled; automatic renewal uses the same token saved in $cred_file."
}

cloudflare_origin_ssl() {
  local cert="${1:-}" key="${2:-}" domain="${3:-}"
  need_root
  require_installed
  load_cfg
  if [ -z "$cert" ]; then
    read_input cert "Cloudflare Origin CA certificate path: " || die "Cancelled."
  fi
  if [ -z "$key" ]; then
    read_input key "Origin CA private key path: " || die "Cancelled."
  fi
  if [ -z "$domain" ] && [ -t 0 ]; then
    read_input domain "Panel domain (empty = keep current host): " || domain=""
  fi
  if [ -n "$domain" ] && ! valid_domain "$domain"; then
    die "Invalid domain: $domain"
  fi
  ssl_install_copy "$cert" "$key"
  if [ -n "$domain" ]; then CFG_PUBLIC_HOST="$domain"; fi
  ssl_apply
  say "⚠️ The Origin CA certificate only appears valid when the domain record in Cloudflare is Proxied and SSL/TLS is set to Full (Strict)."
}

do_cloudflare_ssl() {
  local mode="${1:-}" choice=""
  case "$mode" in
    dns|certbot) cloudflare_dns_ssl "${2:-}" "${3:-}" ;;
    origin) cloudflare_origin_ssl "${2:-}" "${3:-}" "${4:-}" ;;
    status)
      do_ssl status
      if [ -f /root/.secrets/certbot/cloudflare.ini ]; then
        say "☁️ Cloudflare renewal credentials are saved (readable only by root)."
      else
        say "☁️ Cloudflare renewal credentials are not saved."
      fi
      ;;
    "")
      need_root
      require_installed
      load_cfg
      say "☁️ Cloudflare SSL certificate"
      say " 1) Valid Let's Encrypt certificate with Cloudflare DNS (API Token)"
      say " 2) Install an existing Cloudflare Origin CA certificate"
      say " 3) Certificate and renewal status"
      say " 0) Back"
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) cloudflare_dns_ssl "" "" ;;
        2) cloudflare_origin_ssl "" "" "" ;;
        3) do_cloudflare_ssl status ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel cloudflare-ssl [dns domain email|origin cert key domain|status]" >&2
      return 2
      ;;
  esac
}

# ---------- fail2ban (limit for IP) ----------
# The panel writes one line to $FAIL2BAN_LOG for each IP-limit violation, e.g.:
#   2026-12-17 01:00:00 IP_LIMIT client=ali ip=1.2.3.4 limit=2
# The filter below catches that line (and close variants) and bans <HOST>.
write_fail2ban_config() {
  mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d "$DATA_DIR"
  if [ ! -f "$FAIL2BAN_LOG" ]; then : > "$FAIL2BAN_LOG"; fi
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "$SERVICE_USER:$SERVICE_USER" "$FAIL2BAN_LOG" 2>/dev/null || true
  fi
  chmod 640 "$FAIL2BAN_LOG" 2>/dev/null || true
  cat > /etc/fail2ban/filter.d/tizropanel.conf <<'EOF'
# TizroPanel IP-limit filter — generated by TizroPanel install.sh
[Definition]
failregex = ^.*\bIP_LIMIT\b.*\bip=<HOST>\b.*$
            ^.*\bIP_LIMIT\b.*<HOST>.*$
            ^.*over IP limit.*<HOST>.*$
            ^.*<HOST>.*over IP limit.*$
ignoreregex =
EOF
  local port="${TIZROPANEL_FAIL2BAN_PORT:-0:65535}"
  local maxretry="${TIZROPANEL_FAIL2BAN_MAXRETRY:-3}"
  local findtime="${TIZROPANEL_FAIL2BAN_FINDTIME:-600}"
  local bantime="${TIZROPANEL_FAIL2BAN_BANTIME:-3600}"
  cat > /etc/fail2ban/jail.d/tizropanel.conf <<EOF
# TizroPanel IP-limit jail — generated by TizroPanel install.sh
[tizropanel]
enabled = true
filter = tizropanel
logpath = $FAIL2BAN_LOG
port = $port
maxretry = $maxretry
findtime = $findtime
bantime = $bantime
ignoreip = 127.0.0.1/8 ::1
EOF
  chmod 644 /etc/fail2ban/filter.d/tizropanel.conf /etc/fail2ban/jail.d/tizropanel.conf
  # If the port range did not match this distro's default action, retry with the panel port
  # so the jail comes up at all.
  if command -v fail2ban-client >/dev/null 2>&1; then
    if ! fail2ban-client -t >/dev/null 2>&1; then
      say "⚠️ The fail2ban configuration with port=$port was not accepted; rewriting with the panel port ($CFG_PORT)."
      sed -i "s/^port = .*/port = $CFG_PORT/" /etc/fail2ban/jail.d/tizropanel.conf
      if ! fail2ban-client -t >/dev/null 2>&1; then
        err "The fail2ban configuration still has an error:"
        fail2ban-client -t || true
        return 1
      fi
    fi
  fi
}

remove_fail2ban_config() {
  rm -f /etc/fail2ban/jail.d/tizropanel.conf /etc/fail2ban/filter.d/tizropanel.conf
}

install_fail2ban() {
  need_root
  require_installed
  load_cfg
  ensure_packages fail2ban || return 1
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    err "fail2ban was not installed. On the RHEL family EPEL is required."
    return 1
  fi
  write_fail2ban_config || return 1
  svc_enable fail2ban
  svc_action restart fail2ban || svc_action start fail2ban || true
  sleep 1
  if svc_is_active fail2ban; then
    db_set_settings "fail2ban_enabled=1" "ip_limit_action=fail2ban"
    say "🛡 fail2ban enabled; the TizroPanel jail listens on $FAIL2BAN_LOG."
    say "   The IP-limit action in the panel settings was also set to Fail2ban."
  else
    err "fail2ban did not come up; check its log (journalctl -u fail2ban)."
    return 1
  fi
}

fail2ban_status() {
  if [ ! -f /etc/fail2ban/jail.d/tizropanel.conf ]; then
    say "ℹ️ jail for TizroPanel is not installed. Install: tizropanel fail2ban install"
    return 0
  fi
  say "🛡 jail: /etc/fail2ban/jail.d/tizropanel.conf"
  say "📄 Log: $FAIL2BAN_LOG"
  if command -v fail2ban-client >/dev/null 2>&1; then
    fail2ban-client status tizropanel 2>/dev/null \
      || say "⚠️ fail2ban is not running or the jail is not loaded (tizropanel fail2ban install)."
  else
    say "⚠️ fail2ban-client was not found; fail2ban is not installed."
  fi
  svc_status fail2ban
}

fail2ban_banned() {
  need_root
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    die "fail2ban is not installed; first run the IP-limit install option."
  fi
  fail2ban-client status tizropanel
}

fail2ban_unban() {
  need_root
  local ip="${1:-}"
  if [ -z "$ip" ]; then
    read_input ip "IP to unban: " || die "Input closed; cancelled."
  fi
  case "$ip" in
    ""|*[!0-9A-Fa-f:.]*) die "IP is invalid: $ip" ;;
  esac
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    die "fail2ban is not installed."
  fi
  if fail2ban-client set tizropanel unbanip "$ip" >/dev/null 2>&1; then
    say "✅ Ban on $ip removed."
  else
    die "Unbanning $ip did not work; it may not be in the ban list or the jail is not active."
  fi
}

do_fail2ban() {
  local mode="${1:-}"
  case "$mode" in
    install) install_fail2ban ;;
    status) fail2ban_status ;;
    banned|list) fail2ban_banned ;;
    unban) fail2ban_unban "${2:-}" ;;
    log)
      if [ -f "$FAIL2BAN_LOG" ]; then
        tail -n 100 "$FAIL2BAN_LOG"
      else
        say "ℹ️ No IP-limit violations have been recorded yet."
      fi
      ;;
    "")
      say "🛡 Limit management for IP"
      fail2ban_status
      say " 1) Install/enable Fail2ban and the TizroPanel jail"
      say " 2) View banned IPs"
      say " 3) Unban an IP"
      say " 4) Latest limit violations for IP"
      say " 5) Remove the TizroPanel jail"
      say " 0) Back"
      local choice=""
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) install_fail2ban ;;
        2) fail2ban_banned ;;
        3) fail2ban_unban "" ;;
        4) do_fail2ban log ;;
        5) do_fail2ban uninstall ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    uninstall|remove)
      need_root
      remove_fail2ban_config
      db_set_settings "fail2ban_enabled=0" "ip_limit_action=log"
      svc_action restart fail2ban >/dev/null 2>&1 || true
      say "🗑 jail and filter of TizroPanel were removed from fail2ban (fail2ban itself was not removed)."
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel fail2ban [install|status|banned|unban IP|log|uninstall]" >&2
      return 2
      ;;
  esac
}

do_ip_limit() {
  do_fail2ban "${1:-}" "${2:-}"
}

# ---------- Firewall ----------
firewall_tool() {
  if command -v ufw >/dev/null 2>&1; then
    printf 'ufw'
  elif command -v firewall-cmd >/dev/null 2>&1; then
    printf 'firewalld'
  elif command -v iptables >/dev/null 2>&1; then
    printf 'iptables'
  elif command -v nft >/dev/null 2>&1; then
    printf 'nftables'
  else
    printf 'none'
  fi
}

ssh_port_detect() {
  local port=""
  if command -v sshd >/dev/null 2>&1; then
    port="$(sshd -T 2>/dev/null | awk '$1=="port" {print $2; exit}' || true)"
  fi
  if [ -z "$port" ] && [ -r /etc/ssh/sshd_config ]; then
    port="$(awk '$1=="Port" {print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)"
  fi
  if valid_port "${port:-}"; then printf '%s' "$port"; else printf '22'; fi
}

firewall_status() {
  local tool
  tool="$(firewall_tool)"
  say "🧱 Firewall tool: $tool"
  case "$tool" in
    ufw) ufw status verbose || true ;;
    firewalld)
      firewall-cmd --state 2>/dev/null || say "firewalld is not running."
      firewall-cmd --list-all 2>/dev/null || true
      ;;
    iptables) iptables -S INPUT 2>/dev/null | head -n 80 || true ;;
    nftables) nft list ruleset 2>/dev/null | head -n 100 || true ;;
    none) say "ℹ️ No known firewall is installed." ;;
  esac
  say "🔌 Listening ports:"
  if command -v ss >/dev/null 2>&1; then
    ss -tuln 2>/dev/null | head -n 60 || true
  fi
}

firewall_manage_rule() {
  # $1=allow|delete $2=port $3=tcp|udp|both
  local action="$1" port="$2" proto="${3:-tcp}" tool
  if ! valid_port "$port"; then die "Invalid port: $port"; fi
  case "$proto" in
    tcp|udp) ;;
    both)
      firewall_manage_rule "$action" "$port" tcp
      firewall_manage_rule "$action" "$port" udp
      return 0
      ;;
    *) die "The protocol must be tcp, udp or both: $proto" ;;
  esac
  tool="$(firewall_tool)"
  case "$tool" in
    ufw)
      if [ "$action" = "allow" ]; then
        ufw allow "$port/$proto"
      else
        ufw delete allow "$port/$proto" || true
      fi
      ;;
    firewalld)
      local flag="--add-port"
      if [ "$action" = "delete" ]; then flag="--remove-port"; fi
      if firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --permanent "$flag=$port/$proto"
        firewall-cmd --reload
      elif command -v firewall-offline-cmd >/dev/null 2>&1; then
        firewall-offline-cmd "$flag=$port/$proto"
      else
        die "firewalld is not running and firewall-offline-cmd was not found either."
      fi
      ;;
    iptables)
      local ipt
      for ipt in iptables ip6tables; do
        if ! command -v "$ipt" >/dev/null 2>&1; then continue; fi
        if [ "$action" = "allow" ]; then
          if ! "$ipt" -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null; then
            "$ipt" -I INPUT -p "$proto" --dport "$port" -j ACCEPT
          fi
        else
          while "$ipt" -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null; do
            "$ipt" -D INPUT -p "$proto" --dport "$port" -j ACCEPT || break
          done
        fi
      done
      say "⚠️ The iptables rule is temporary and may be cleared after a restart; install ufw or firewalld for a permanent rule."
      ;;
    *)
      die "No manageable firewall was found; first install ufw/firewalld from this section."
      ;;
  esac
  if [ "$action" = "allow" ]; then
    say "✅ Port $port/$proto opened."
  else
    say "✅ The open rule for port $port/$proto was removed."
  fi
}

firewall_install_tool() {
  need_root
  detect_platform
  case "$PKG_MANAGER" in
    apt|pacman|apk) ensure_packages ufw ;;
    dnf|yum) ensure_packages firewalld ;;
    *) die "Automatic firewall installation is not supported for this distro." ;;
  esac
  say "✅ Firewall tool installed; it has not been enabled automatically yet."
  firewall_status
}

firewall_enable() {
  need_root
  require_installed
  load_cfg
  local tool ssh_port
  tool="$(firewall_tool)"
  ssh_port="$(ssh_port_detect)"
  if [ "$tool" = "none" ] || [ "$tool" = "iptables" ] || [ "$tool" = "nftables" ]; then
    firewall_install_tool
    tool="$(firewall_tool)"
  fi
  say "⚠️ Before enabling, the SSH port ($ssh_port/tcp) and panel port ($CFG_PORT/tcp) are opened so access is not cut off."
  if ! confirm_strict "Enable the firewall?"; then
    say "Cancelled."
    return 0
  fi
  firewall_manage_rule allow "$ssh_port" tcp
  firewall_manage_rule allow "$CFG_PORT" tcp
  case "$tool" in
    ufw) ufw --force enable ;;
    firewalld)
      svc_enable firewalld
      svc_action start firewalld
      firewall_manage_rule allow "$ssh_port" tcp
      firewall_manage_rule allow "$CFG_PORT" tcp
      ;;
    *) die "Automatic enabling of this firewall is not supported: $tool" ;;
  esac
  say "🧱 Firewall enabled."
  firewall_status
}

firewall_disable() {
  need_root
  local tool
  tool="$(firewall_tool)"
  if ! confirm_strict "Disable the firewall?"; then
    say "Cancelled."
    return 0
  fi
  case "$tool" in
    ufw) ufw disable ;;
    firewalld)
      svc_action stop firewalld
      svc_disable firewalld
      ;;
    *) die "Automatic disabling of this firewall is not supported: $tool" ;;
  esac
  say "🧱 Firewall disabled."
}

do_firewall() {
  local mode="${1:-}" choice="" port="" proto=""
  case "$mode" in
    status) firewall_status ;;
    allow|open) need_root; firewall_manage_rule allow "${2:-}" "${3:-tcp}" ;;
    delete|close) need_root; firewall_manage_rule delete "${2:-}" "${3:-tcp}" ;;
    install) firewall_install_tool ;;
    enable) firewall_enable ;;
    disable) firewall_disable ;;
    "")
      need_root
      if is_installed; then load_cfg; fi
      say "🧱 Tizro firewall management"
      firewall_status
      say " 1) Open the panel port (${CFG_PORT}/tcp)"
      say " 2) Open a custom port"
      say " 3) Close/remove a custom port rule"
      say " 4) Install the firewall tool suitable for the distro"
      say " 5) Enable the firewall (keeping SSH and panel)"
      say " 6) Disable the firewall"
      say " 0) Back"
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) firewall_manage_rule allow "$CFG_PORT" tcp ;;
        2|3)
          read_input port "Port: " || die "Cancelled."
          read_input proto "Protocol tcp/udp/both (empty = tcp): " || proto=""
          if [ -z "$proto" ]; then proto="tcp"; fi
          if [ "$choice" = "2" ]; then
            firewall_manage_rule allow "$port" "$proto"
          else
            firewall_manage_rule delete "$port" "$proto"
          fi
          ;;
        4) firewall_install_tool ;;
        5) firewall_enable ;;
        6) firewall_disable ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel firewall [status|allow port protocol|delete port protocol|install|enable|disable]" >&2
      return 2
      ;;
  esac
}

# ---------- Forwarding for SSH ----------
sshd_bin() {
  if command -v sshd >/dev/null 2>&1; then
    command -v sshd
  elif [ -x /usr/sbin/sshd ]; then
    printf '/usr/sbin/sshd'
  else
    return 1
  fi
}

ssh_effective_value() {
  local key="$1" bin
  bin="$(sshd_bin 2>/dev/null || true)"
  if [ -n "$bin" ]; then
    "$bin" -T 2>/dev/null | awk -v k="$key" '$1==k {print $2; exit}' || true
  fi
}

ssh_forwarding_status() {
  local bin
  bin="$(sshd_bin 2>/dev/null || true)"
  if [ -z "$bin" ]; then
    say "ℹ️ OpenSSH Server (sshd) was not found."
    return 0
  fi
  say "🔀 Forwarding for SSH"
  say "   Port for SSH: $(ssh_port_detect)"
  say "   AllowTcpForwarding: $(ssh_effective_value allowtcpforwarding)"
  say "   GatewayPorts: $(ssh_effective_value gatewayports)"
  say "   PermitTunnel: $(ssh_effective_value permittunnel)"
  say "   X11Forwarding: $(ssh_effective_value x11forwarding)"
  if command -v ss >/dev/null 2>&1; then
    say "🔌 Current connections for SSH:"
    ss -tnp state established "( sport = :$(ssh_port_detect) )" 2>/dev/null | head -n 30 || true
  fi
}

ssh_write_setting() {
  local key="$1" value="$2" config="/etc/ssh/sshd_config" target=""
  local bin backup=""
  bin="$(sshd_bin)" || die "sshd was not found."
  if [ ! -f "$config" ]; then die "SSH configuration file not found: $config"; fi
  if grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$config"; then
    mkdir -p /etc/ssh/sshd_config.d
    target="/etc/ssh/sshd_config.d/60-tizropanel-forwarding.conf"
    touch "$target"
  else
    target="$config"
  fi
  backup="$target.tizropanel-$(date +%Y%m%d-%H%M%S).bak"
  cp -a "$target" "$backup"
  python3 - "$target" "$key" "$value" <<'PY'
import re
import sys

path, key, value = sys.argv[1:4]
with open(path, encoding="utf-8", errors="ignore") as fh:
    lines = fh.readlines()
out = []
in_match = False
insert_at = None
pattern = re.compile(r"^\s*#?\s*" + re.escape(key) + r"\b", re.I)
for line in lines:
    if re.match(r"^\s*Match\b", line, re.I):
        if insert_at is None:
            insert_at = len(out)
        in_match = True
    if not in_match and pattern.match(line):
        continue
    out.append(line)
new_line = "%s %s\n" % (key, value)
if insert_at is None:
    if out and not out[-1].endswith("\n"):
        out[-1] += "\n"
    out.append(new_line)
else:
    out.insert(insert_at, new_line)
with open(path, "w", encoding="utf-8") as fh:
    fh.writelines(out)
PY
  chmod 644 "$target"
  if ! "$bin" -t -f "$config"; then
    cp -a "$backup" "$target"
    die "The SSH setting did not validate and the previous file was restored: $backup"
  fi
  say "✅ $key set to $value. Backup: $backup"
}

ssh_reload() {
  need_root
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    if systemctl cat ssh.service >/dev/null 2>&1; then
      systemctl reload ssh || systemctl restart ssh
    elif systemctl cat sshd.service >/dev/null 2>&1; then
      systemctl reload sshd || systemctl restart sshd
    else
      die "The ssh/sshd service was not found in systemd."
    fi
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    rc-service sshd reload || rc-service sshd restart
  else
    die "No service manager was found."
  fi
  say "🔀 SSH service reloaded."
}

do_ssh_forwarding() {
  local mode="${1:-}" choice=""
  case "$mode" in
    status) ssh_forwarding_status ;;
    enable|on)
      need_root
      say "⚠️ Enabling SSH forwarding can create a path to bypass network restrictions; enable it only for trusted users."
      if confirm "Enable TCP forwarding over SSH?"; then
        ssh_write_setting AllowTcpForwarding yes
        ssh_reload
      fi
      ;;
    disable|off)
      need_root
      ssh_write_setting AllowTcpForwarding no
      ssh_write_setting GatewayPorts no
      ssh_reload
      ;;
    gateway-on)
      need_root
      say "⚠️ GatewayPorts lets the forwarded port be heard on all interfaces."
      if confirm_strict "GatewayPorts set to clientspecified?"; then
        ssh_write_setting GatewayPorts clientspecified
        ssh_reload
      fi
      ;;
    gateway-off)
      need_root
      ssh_write_setting GatewayPorts no
      ssh_reload
      ;;
    reload) ssh_reload ;;
    "")
      need_root
      ssh_forwarding_status
      say " 1) Enable forwarding for TCP"
      say " 2) Disable forwarding and GatewayPorts"
      say " 3) Enable GatewayPorts (clientspecified)"
      say " 4) Disable GatewayPorts"
      say " 5) Reload the service of SSH"
      say " 0) Back"
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) do_ssh_forwarding enable ;;
        2) do_ssh_forwarding disable ;;
        3) do_ssh_forwarding gateway-on ;;
        4) do_ssh_forwarding gateway-off ;;
        5) ssh_reload ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel ssh-forwarding [status|enable|disable|gateway-on|gateway-off|reload]" >&2
      return 2
      ;;
  esac
}

# ---------- PostgreSQL ---------- Optional ----------
# TizroPanel itself uses SQLite; this section only manages a separate PostgreSQL server for
# other uses and does not move the panel database.
postgres_psql() {
  if id postgres >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    runuser -u postgres -- psql "$@"
  elif id postgres >/dev/null 2>&1 && command -v su >/dev/null 2>&1; then
    local quoted="" arg
    for arg in "$@"; do
      quoted="$quoted $(printf '%s' "$arg" | sed "s/'/'\\\\''/g; s/^/'/; s/$/'/")"
    done
    su postgres -s /bin/sh -c "psql$quoted"
  else
    psql "$@"
  fi
}

postgres_status() {
  say "🐘 PostgreSQL optional (TizroPanel's own database is SQLite)"
  if command -v psql >/dev/null 2>&1; then
    say "   Client version: $(psql --version 2>/dev/null | head -n 1)"
  else
    say "   psql is not installed."
  fi
  svc_status postgresql
  if command -v pg_isready >/dev/null 2>&1; then
    pg_isready -h 127.0.0.1 -p 5432 || true
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp 2>/dev/null | grep ':5432' || true
  fi
}

postgres_install() {
  need_root
  check_os
  ensure_packages postgresql
  detect_platform
  case "$OS_ID" in
    centos|rhel|almalinux|rocky|fedora)
      if [ ! -f /var/lib/pgsql/data/PG_VERSION ] \
         && command -v postgresql-setup >/dev/null 2>&1; then
        postgresql-setup --initdb
      fi
      ;;
    arch|archlinux)
      if [ ! -f /var/lib/postgres/data/PG_VERSION ] && id postgres >/dev/null 2>&1; then
        mkdir -p /var/lib/postgres/data
        chown postgres:postgres /var/lib/postgres/data
        chmod 700 /var/lib/postgres/data
        runuser -u postgres -- initdb -D /var/lib/postgres/data
      fi
      ;;
    alpine)
      if command -v rc-service >/dev/null 2>&1; then
        rc-service postgresql setup 2>/dev/null || true
      fi
      ;;
  esac
  svc_enable postgresql
  svc_action start postgresql || svc_action restart postgresql
  sleep 1
  if svc_is_active postgresql; then
    say "✅ PostgreSQL installed and running."
  else
    err "PostgreSQL did not come up; check the postgresql service log."
    return 1
  fi
  postgres_status
}

valid_pg_identifier() {
  case "$1" in
    ""|[0-9]*|*[!A-Za-z0-9_]*) return 1 ;;
    *) [ "${#1}" -le 63 ] ;;
  esac
}

postgres_create() {
  need_root
  local db="${1:-}" user="${2:-}" password="${TIZROPANEL_POSTGRES_PASSWORD:-}"
  if ! command -v psql >/dev/null 2>&1; then
    die "PostgreSQL is not installed; first run tizropanel postgres install."
  fi
  if [ -z "$db" ]; then
    read_input db "New database name: " || die "Cancelled."
  fi
  if [ -z "$user" ]; then
    read_input user "Database username: " || die "Cancelled."
  fi
  if ! valid_pg_identifier "$db" || ! valid_pg_identifier "$user"; then
    die "Database/username names may only contain letters, digits and _ and must not start with a digit."
  fi
  if [ -z "$password" ] && [ -t 0 ]; then
    read_secret password "Database user password (empty = generate randomly): " || password=""
  fi
  if [ -z "$password" ]; then password="$(rand_hex 16)"; fi
  local escaped_password role_exists db_exists
  escaped_password="$(printf '%s' "$password" | sed "s/'/''/g")"
  role_exists="$(postgres_psql -d postgres -Atc \
    "SELECT 1 FROM pg_roles WHERE rolname='$user'" 2>/dev/null || true)"
  if [ "$role_exists" = "1" ]; then
    printf "ALTER ROLE \"%s\" WITH LOGIN PASSWORD '%s';\n" \
      "$user" "$escaped_password" \
      | postgres_psql -d postgres -v ON_ERROR_STOP=1 >/dev/null
  else
    printf "CREATE ROLE \"%s\" WITH LOGIN PASSWORD '%s';\n" \
      "$user" "$escaped_password" \
      | postgres_psql -d postgres -v ON_ERROR_STOP=1 >/dev/null
  fi
  db_exists="$(postgres_psql -d postgres -Atc \
    "SELECT 1 FROM pg_database WHERE datname='$db'" 2>/dev/null || true)"
  if [ "$db_exists" != "1" ]; then
    if id postgres >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
      runuser -u postgres -- createdb -O "$user" "$db"
    else
      createdb -O "$user" "$db"
    fi
  else
    postgres_psql -d postgres -v ON_ERROR_STOP=1 \
      -c "ALTER DATABASE \"$db\" OWNER TO \"$user\"" >/dev/null
  fi
  local cred_file="/root/tizropanel-postgresql-$db.env"
  (
    umask 077
    {
      printf 'PGHOST=127.0.0.1\n'
      printf 'PGPORT=5432\n'
      printf 'PGDATABASE=%s\n' "$(quote_env_value "$db")"
      printf 'PGUSER=%s\n' "$(quote_env_value "$user")"
      printf 'PGPASSWORD=%s\n' "$(quote_env_value "$password")"
    } > "$cred_file"
  )
  chmod 600 "$cred_file"
  say "✅ PostgreSQL database created/updated: $db (user: $user)"
  say "🔑 Connection details saved in $cred_file (chmod 600)."
}

postgres_backup() {
  need_root
  local db="${1:-}" file=""
  if [ -z "$db" ]; then
    read_input db "Database name for backup: " || die "Cancelled."
  fi
  if ! valid_pg_identifier "$db"; then die "Invalid database name: $db"; fi
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  file="$BACKUP_DIR/postgresql-$db-$(date +%Y%m%d-%H%M%S).sql"
  if id postgres >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    if ! runuser -u postgres -- pg_dump "$db" > "$file"; then
      rm -f "$file"
      die "PostgreSQL backup failed."
    fi
  elif ! pg_dump "$db" > "$file"; then
    rm -f "$file"
    die "PostgreSQL backup failed."
  fi
  chmod 600 "$file"
  say "💾 PostgreSQL backup created: $file"
}

do_postgres() {
  local mode="${1:-}" choice=""
  case "$mode" in
    status) postgres_status ;;
    install) postgres_install ;;
    start) need_root; svc_action start postgresql; postgres_status ;;
    stop) need_root; svc_action stop postgresql; say "⏹ PostgreSQL stopped." ;;
    restart) need_root; svc_action restart postgresql; postgres_status ;;
    create) postgres_create "${2:-}" "${3:-}" ;;
    backup) postgres_backup "${2:-}" ;;
    list)
      postgres_psql -d postgres -Atc \
        "SELECT datname FROM pg_database WHERE datistemplate=false ORDER BY datname"
      ;;
    "")
      need_root
      postgres_status
      say " 1) Install PostgreSQL"
      say " 2) Start"
      say " 3) Stop"
      say " 4) Restart"
      say " 5) Create database and user"
      say " 6) Back up a database"
      say " 7) List databases"
      say " 0) Back"
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) postgres_install ;;
        2) do_postgres start ;;
        3) do_postgres stop ;;
        4) do_postgres restart ;;
        5) postgres_create "" "" ;;
        6) postgres_backup "" ;;
        7) do_postgres list ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel postgres [status|install|start|stop|restart|create db user|backup db|list]" >&2
      return 2
      ;;
  esac
}

# ---------- BBR and speedtest ----------
bbr_status() {
  say "🚀 Congestion control for TCP"
  say "   Current algorithm: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || printf 'unknown')"
  say "   Default queue: $(sysctl -n net.core.default_qdisc 2>/dev/null || printf 'unknown')"
  say "   Available algorithms: $(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || printf 'unknown')"
  if [ -f /etc/sysctl.d/60-tizropanel-bbr.conf ]; then
    say "   TizroPanel persistent setting: /etc/sysctl.d/60-tizropanel-bbr.conf"
  fi
}

do_bbr() {
  local mode="${1:-}" choice=""
  case "$mode" in
    status) bbr_status ;;
    enable|on)
      need_root
      modprobe tcp_bbr 2>/dev/null || true
      mkdir -p /etc/sysctl.d
      cat > /etc/sysctl.d/60-tizropanel-bbr.conf <<'EOF'
# TizroPanel: BBR congestion control
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
      chmod 644 /etc/sysctl.d/60-tizropanel-bbr.conf
      if sysctl -p /etc/sysctl.d/60-tizropanel-bbr.conf >/dev/null 2>&1 \
         && [ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" = "bbr" ]; then
        say "✅ BBR enabled and persists after restart."
      else
        err "BBR was not enabled on this kernel/container; the setting file was saved but the current algorithm has not changed."
        bbr_status
        return 1
      fi
      bbr_status
      ;;
    disable|off)
      need_root
      rm -f /etc/sysctl.d/60-tizropanel-bbr.conf
      sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
      sysctl -w net.core.default_qdisc=fq_codel >/dev/null 2>&1 || true
      say "ℹ️ The persistent BBR setting was removed and the current algorithm was set to cubic."
      bbr_status
      ;;
    "")
      bbr_status
      say " 1) Enable BBR"
      say " 2) Disable BBR"
      say " 0) Back"
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) do_bbr enable ;;
        2) do_bbr disable ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel bbr [status|enable|disable]" >&2
      return 2
      ;;
  esac
}

speedtest_install() {
  need_root
  ensure_packages
  local arch="" url="" tmp=""
  case "$(uname -m)" in
    x86_64|amd64) arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    armv7l|armv7*) arch="armhf" ;;
    i386|i686) arch="i386" ;;
    *) die "Speedtest official from Ookla for architecture $(uname -m) is not supported in this installer." ;;
  esac
  url="${TIZROPANEL_SPEEDTEST_URL:-https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-${arch}.tgz}"
  say "⬇️ Downloading official Ookla Speedtest from $url ..."
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  curl -fL --retry 3 --connect-timeout 15 -o "$tmp/speedtest.tgz" "$url" \
    || die "Downloading Speedtest failed."
  tar -xzf "$tmp/speedtest.tgz" -C "$tmp" \
    || die "Extracting the Speedtest package failed."
  if [ ! -f "$tmp/speedtest" ]; then
    die "The speedtest binary was not found inside the package."
  fi
  chmod +x "$tmp/speedtest"
  "$tmp/speedtest" --version >/dev/null 2>&1 \
    || die "The Speedtest binary does not run on this server."
  install -m 755 "$tmp/speedtest" /usr/local/bin/speedtest
  say "✅ Speedtest installed: $(/usr/local/bin/speedtest --version 2>/dev/null | head -n 1)"
}

do_speedtest() {
  local mode="${1:-}" choice=""
  case "$mode" in
    install) speedtest_install ;;
    run|"")
      if [ -z "$mode" ] && [ "${TIZROPANEL_FROM_MENU:-}" = "1" ]; then
        say "⚡ Server speedtest (Ookla)"
        if command -v speedtest >/dev/null 2>&1; then
          say "   Installed: $(speedtest --version 2>/dev/null | head -n 1)"
        else
          say "   Speedtest official is not installed yet."
        fi
        say " 1) Run the speedtest"
        say " 2) Install/update official Speedtest"
        say " 0) Back"
        read_input choice "Choose: " || return 0
        case "$choice" in
          1) ;;
          2) speedtest_install; return 0 ;;
          0) return 0 ;;
          *) say "⚠️ Invalid choice."; return 0 ;;
        esac
      fi
      need_root
      if ! command -v speedtest >/dev/null 2>&1; then
        if confirm "Speedtest official from Ookla: install?"; then
          speedtest_install
        else
          say "Cancelled."
          return 0
        fi
      fi
      say "⚡ Running the speedtest; it may take a little while ..."
      speedtest --accept-license --accept-gdpr
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel speedtest [run|install]" >&2
      return 2
      ;;
  esac
}

# ---------- Files geo ----------
update_geo_files() {
  need_root
  ensure_packages || return 1
  mkdir -p "$XRAY_SHARE_DIR"
  local tmp name url
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  for name in geoip.dat geosite.dat; do
    if [ "$name" = "geoip.dat" ]; then
      url="${TIZROPANEL_GEOIP_URL:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat}"
    else
      url="${TIZROPANEL_GEOSITE_URL:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat}"
    fi
    say "⬇️ Downloading $name ..."
    if ! curl -fL --retry 3 --connect-timeout 15 -o "$tmp/$name" "$url"; then
      err "Downloading $name failed: $url"
      return 1
    fi
    local size
    size="$(wc -c < "$tmp/$name" | tr -d ' ')"
    if [ "$size" -lt 10240 ]; then
      err "File $name is suspicious (only $size bytes); not replaced."
      return 1
    fi
    if [ -f "$XRAY_SHARE_DIR/$name" ]; then
      cp -a "$XRAY_SHARE_DIR/$name" "$XRAY_SHARE_DIR/$name.bak"
    fi
    install -m 644 "$tmp/$name" "$XRAY_SHARE_DIR/$name"
    say "✅ $name updated ($size bytes)."
  done
  if is_installed && svc_is_active xray; then
    svc_action restart xray || true
    say "🔄 Xray restarted to read the fresh geo files."
  fi
}

do_geo() {
  update_geo_files
}

# ---------- Choosing the version of Xray ----------
do_xray_version() {
  need_root
  ensure_packages || return 1
  if [ -x "$XRAY_BIN" ]; then
    say "🧠 Current version: $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
  else
    say "ℹ️ Xray is not installed yet."
  fi
  local version="${1:-}"
  if [ -z "$version" ]; then
    say "Latest versions:"
    curl -fsSL --max-time 15 \
      "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=10" 2>/dev/null \
      | grep -o '"tag_name": *"[^"]*"' | cut -d'"' -f4 \
      | sed 's/^/  /' || say "  (the version list could not be fetched)"
    read_input version "Desired version (empty = latest, q = cancel): " || return 0
    case "$version" in q|Q) say "Cancelled."; return 0 ;; esac
    if [ -z "$version" ]; then version="latest"; fi
  fi
  if is_installed; then load_cfg; fi
  download_xray "$version"
  if [ "$version" = "latest" ] || [ -z "$version" ]; then
    CFG_XRAY_VERSION=""
  else
    case "$version" in v*) CFG_XRAY_VERSION="$version" ;; *) CFG_XRAY_VERSION="v$version" ;; esac
  fi
  if is_installed; then
    write_env
    svc_action restart xray || true
    if verify_services; then
      write_install_result
      say "✅ Xray moved to the requested version and the services are healthy."
    else
      err "Xray was changed but a service did not come up."
      if [ -f "$XRAY_BIN.bak" ]; then
        say "↩️ Restoring the previous binary of Xray ..."
        install -m 755 "$XRAY_BIN.bak" "$XRAY_BIN"
        svc_action restart xray || true
      fi
      return 1
    fi
  fi
}

# ---------- Sidecar services: TUIC and AmneziaWG ----------
install_tuic() {
  need_root
  ensure_packages || return 1
  create_user_and_dirs
  detect_arch
  local gh_arch=""
  case "$(uname -m)" in
    x86_64|amd64) gh_arch="x86_64" ;;
    aarch64|arm64) gh_arch="aarch64" ;;
    *) err "tuic-server has no official binary for architecture $(uname -m)."; return 1 ;;
  esac
  local tag="${TIZROPANEL_TUIC_VERSION:-}" url=""
  if [ -n "$tag" ]; then
    url="$(github_asset_url "EAimTY/tuic" "tuic-server.*${gh_arch}" "$tag")"
    if [ -z "$url" ]; then
      url="$(github_asset_url "EAimTY/tuic" "tuic-server.*${gh_arch}" "v${tag#v}")"
    fi
  else
    url="$(github_asset_url "EAimTY/tuic" "tuic-server.*${gh_arch}")"
  fi
  if [ -z "$url" ]; then
    err "The tuic-server binary was not found on GitHub (API rate limit or network?). Specify the version with TIZROPANEL_TUIC_VERSION."
    return 1
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  say "⬇️ Downloading tuic-server from $url ..."
  curl -fL --retry 3 --connect-timeout 15 -o "$tmp/tuic-server" "$url" \
    || { err "Downloading tuic-server failed."; return 1; }
  verify_sha256 "$tmp/tuic-server" "${url}.sha256" "${TIZROPANEL_TUIC_SHA256:-}"
  chmod +x "$tmp/tuic-server"
  if ! "$tmp/tuic-server" --help >/dev/null 2>&1 && ! "$tmp/tuic-server" -h >/dev/null 2>&1; then
    err "The downloaded tuic-server binary does not run on this server."
    return 1
  fi
  install -m 755 "$tmp/tuic-server" "$TUIC_BIN"
  mkdir -p "$TUIC_DIR"
  local port="${TIZROPANEL_TUIC_PORT:-8443}"
  if ! valid_port "$port"; then err "TIZROPANEL_TUIC_PORT is invalid: $port"; return 1; fi
  if [ ! -f "$TUIC_DIR/config.json" ]; then
    # Ready config with random uuid/password and a self-signed certificate; the same values
    # must also be entered in the panel TUIC inbound.
    if is_installed; then load_cfg; fi
    local host="$CFG_PUBLIC_HOST" uuid="" password="" san=""
    if [ -z "$host" ]; then host="$(detect_public_ip)"; fi
    if [ -z "$host" ]; then host="localhost"; fi
    case "$host" in *[!0-9.]*) san="DNS:$host" ;; *) san="IP:$host" ;; esac
    if [ -r /proc/sys/kernel/random/uuid ]; then
      uuid="$(cat /proc/sys/kernel/random/uuid)"
    else
      uuid="$(rand_hex 4)-$(rand_hex 2)-4$(rand_hex 2 | cut -c2-4)-a$(rand_hex 2 | cut -c2-4)-$(rand_hex 6)"
    fi
    password="$(rand_hex 12)"
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
      -keyout "$TUIC_DIR/key.pem" -out "$TUIC_DIR/cert.pem" \
      -subj "/CN=$host" -addext "subjectAltName=$san" >/dev/null 2>&1 \
      || { err "Creating the TUIC certificate failed."; return 1; }
    cat > "$TUIC_DIR/config.json" <<EOF
{
  "server": "[::]:$port",
  "users": { "$uuid": "$password" },
  "certificate": "$TUIC_DIR/cert.pem",
  "private_key": "$TUIC_DIR/key.pem",
  "congestion_control": "bbr",
  "alpn": ["h3"],
  "udp_relay_ipv6": false,
  "zero_rtt_handshake": false,
  "dual_stack": true,
  "auth_timeout": "3s",
  "task_negotiation_timeout": "3s",
  "max_external_packet_size": 1500,
  "send_window": 16777216,
  "receive_window": 8388608,
  "gc_interval": "3s",
  "gc_lifetime": "15s"
}
EOF
    {
      printf 'TIZROPANEL_TUIC_PORT=%s\n' "$port"
      printf 'TIZROPANEL_TUIC_UUID=%s\n' "$uuid"
      printf 'TIZROPANEL_TUIC_PASSWORD=%s\n' "$password"
      printf 'TIZROPANEL_TUIC_HOST=%s\n' "$host"
    } > "$TUIC_DIR/tizropanel-tuic.env"
    chmod 600 "$TUIC_DIR/tizropanel-tuic.env"
    say "🧩 TUIC config created: port $port/udp , uuid=$uuid"
    say "   The password and details are in $TUIC_DIR/tizropanel-tuic.env; enter the same uuid/password/port in the panel TUIC inbound."
  else
    say "ℹ️ Existing config $TUIC_DIR/config.json kept."
    port="$(env_get TIZROPANEL_TUIC_PORT "$TUIC_DIR/tizropanel-tuic.env")"
    if [ -z "$port" ]; then port="8443"; fi
  fi
  chmod 640 "$TUIC_DIR/config.json" "$TUIC_DIR/key.pem" 2>/dev/null || true
  chmod 644 "$TUIC_DIR/cert.pem" 2>/dev/null || true
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown -R "root:$SERVICE_USER" "$TUIC_DIR" || true
  fi
  chmod 750 "$TUIC_DIR"
  detect_platform
  if [ "$SVC_MANAGER" = "systemd" ]; then
    cat > /etc/systemd/system/tuic-server.service <<EOF
[Unit]
Description=TUIC server (installed by TizroPanel)
After=network.target nss-lookup.target
Wants=network.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$TUIC_BIN -c $TUIC_DIR/config.json
Restart=on-failure
RestartSec=3
UMask=0027
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/tuic-server.service
    svc_daemon_reload
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    write_openrc_unit tuic-server "TUIC server (installed by TizroPanel)" \
      "$TUIC_BIN" "-c $TUIC_DIR/config.json" "$TUIC_DIR"
  fi
  svc_enable tuic-server
  svc_action restart tuic-server || svc_action start tuic-server || true
  firewall_allow "$port" udp
  sleep 1
  if svc_is_active tuic-server; then
    say "✅ tuic-server is running (port $port/udp)."
    if is_installed; then load_cfg; write_install_result; fi
  else
    err "tuic-server did not come up; log: journalctl -u tuic-server"
    return 1
  fi
}

install_amneziawg() {
  need_root
  ensure_packages || return 1
  if command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1; then
    say "✅ amneziawg-tools is already installed: $(command -v awg)"
    return 0
  fi
  say "📦 Trying to install amneziawg-tools from the distro repository ..."
  if pkg_install amneziawg-tools && command -v awg >/dev/null 2>&1; then
    say "✅ amneziawg-tools installed."
    say "ℹ️ For real operation, the AmneziaWG kernel module (or DKMS) is also required; the tools alone do not build a tunnel."
    return 0
  fi
  say "⚠️ amneziawg-tools is not in this distro's default repository."
  # Userspace alternative: amneziawg-go (works without a kernel module, but
  # awg/awg-quick is absent and the panel must manage the interface itself).
  local gh_arch=""
  case "$(uname -m)" in
    x86_64|amd64) gh_arch="amd64|x86_64" ;;
    aarch64|arm64) gh_arch="arm64|aarch64" ;;
    *) gh_arch="" ;;
  esac
  if [ -n "$gh_arch" ]; then
    local url=""
    url="$(github_asset_url "amnezia-vpn/amneziawg-go" "linux.*($gh_arch)")"
    if [ -n "$url" ]; then
      local tmp
      tmp="$(mktemp -d)"
      TMP_DIRS+=("$tmp")
      say "⬇️ Downloading amneziawg-go (userspace implementation) from $url ..."
      if curl -fL --retry 3 --connect-timeout 15 -o "$tmp/amneziawg-go" "$url"; then
        case "$url" in
          *.tar.gz|*.tgz) tar -xzf "$tmp/amneziawg-go" -C "$tmp" 2>/dev/null || true ;;
          *.zip) unzip -o -q "$tmp/amneziawg-go" -d "$tmp" 2>/dev/null || true ;;
        esac
        local bin=""
        bin="$(find "$tmp" -maxdepth 2 -type f -name 'amneziawg-go*' ! -name '*.tar.gz' ! -name '*.zip' | head -n 1)"
        if [ -n "$bin" ]; then
          install -m 755 "$bin" "$AWG_GO_BIN"
          say "✅ amneziawg-go installed at $AWG_GO_BIN."
          say "ℹ️ This is not awg/awg-quick; for the official tools add the Amnezia repository (Ubuntu: ppa:amnezia/ppa , Fedora: the relevant COPR , Arch: AUR) and also install the kernel module/DKMS."
          return 0
        fi
      fi
      err "Downloading/extracting amneziawg-go failed."
    fi
  fi
  err "AmneziaWG installation did not complete. Official route: add the Amnezia repository (Ubuntu: ppa:amnezia/ppa , Fedora/RHEL: COPR , Arch: AUR package amneziawg-tools) + kernel module or DKMS, then again: tizropanel sidecars amneziawg"
  return 1
}

sidecars_status() {
  if [ -x "$TUIC_BIN" ]; then
    say "🧩 tuic-server: $TUIC_BIN"
    if [ -f "$TUIC_DIR/tizropanel-tuic.env" ]; then
      say "   Port: $(env_get TIZROPANEL_TUIC_PORT "$TUIC_DIR/tizropanel-tuic.env")/udp , uuid: $(env_get TIZROPANEL_TUIC_UUID "$TUIC_DIR/tizropanel-tuic.env")"
    fi
    svc_status tuic-server
  else
    say "ℹ️ tuic-server is not installed (tizropanel sidecars tuic)."
  fi
  if command -v awg >/dev/null 2>&1; then
    say "🧩 amneziawg-tools: $(command -v awg)"
  elif [ -x "$AWG_GO_BIN" ]; then
    say "🧩 amneziawg-go: $AWG_GO_BIN (official awg tool is not installed)"
  else
    say "ℹ️ AmneziaWG is not installed (tizropanel sidecars amneziawg)."
  fi
}

do_sidecars() {
  local mode="${1:-}" rc=0
  case "$mode" in
    tuic) install_tuic ;;
    amneziawg|awg) install_amneziawg ;;
    all)
      install_tuic || rc=1
      install_amneziawg || rc=1
      return "$rc"
      ;;
    status) sidecars_status ;;
    "")
      say " 1) Install tuic-server"
      say " 2) Install AmneziaWG (tools)"
      say " 3) Install both"
      say " 4) Status"
      say " 0) Back"
      local choice=""
      read_input choice "Choose: " || return 0
      case "$choice" in
        1) install_tuic ;;
        2) install_amneziawg ;;
        3) do_sidecars all ;;
        4) sidecars_status ;;
        0) ;;
        *) say "⚠️ Invalid choice." ;;
      esac
      ;;
    *)
      err "Invalid mode: $mode"
      say "Usage: tizropanel sidecars [tuic|amneziawg|all|status]" >&2
      return 2
      ;;
  esac
}

usage() {
  cat <<'EOF'
TizroPanel — Management panel for Xray

Usage:
  tizropanel [command]        no command = interactive menu 0 to 28
  sudo bash install.sh [command]

Commands:
  install          Install / repair an existing install (data is preserved)
  update           Stable update of panel and Xray (backup first)
  update-dev [branch]
                   Update from the development channel (default: dev)
  update-menu      Refresh the management menu itself and the command tizropanel
  legacy [tag]   Install an older panel version or choose the version of Xray
  uninstall        Uninstall the panel (asks about keeping data)
  credentials-menu Change/reset/view admin login details
  change-credentials
                   Manually change the admin username and password
  reset-credentials
                   Create a fresh random username/password
  reset-base-path [random|-|path]
                   Reset the secret web path
  reset-settings [panel|full]
                   Reset panel settings (data and admin are preserved)
  change-port [port]
                   Change the panel port
  current-settings View current settings and backup/sidecar shortcuts for/Xray
  change           Change port/username/password/base path all at once
  start / stop     Start / stop the panel and Xray
  restart          Restart the panel and Xray
  restart-xray     Restart only the core of Xray
  status           Status and health of panel, core, SSL and config
  logs [all|follow|panel|xray|fail2ban]
                   Manage and view logs
  autostart [enable|disable|status]
                   Autostart for panel and Xray
  ssl              SSL certificate: ssl [certbot domain email|self-signed|set cert key|disable|status]
  cloudflare-ssl   Cloudflare certificate: [dns domain email|origin cert key domain|status]
  ip-limit         Limit for IP: [install|status|banned|unban IP|log|uninstall]
  fail2ban         Alias for the command ip-limit
  firewall         Firewall: [status|allow port protocol|delete port protocol|install|enable|disable]
  ssh-forwarding   Forwarding for SSH: [status|enable|disable|gateway-on|gateway-off|reload]
  postgres         PostgreSQL optional: [status|install|start|stop|restart|create db user|backup db|list]
  bbr              BBR: [status|enable|disable]
  geo              Update geoip.dat and geosite.dat
  speedtest        Speedtest from Ookla: [run|install]
  backup           Back up data and settings in /root/tizropanel-backups
  credentials      View login details
  xray-version [version]
                   Choose the version of Xray
  sidecars         Sidecar services: [tuic|amneziawg|all|status]
  help             This help

Non-interactive install environment variables:
  TIZROPANEL_PORT, TIZROPANEL_ADMIN_USER, TIZROPANEL_ADMIN_PASSWORD,
  TIZROPANEL_RANDOM_CREDENTIALS=1, TIZROPANEL_BASE_PATH=/secret|random,
  TIZROPANEL_RANDOM_BASE_PATH=1, TIZROPANEL_PUBLIC_HOST, TIZROPANEL_REPO,
  TIZROPANEL_DEV_BRANCH=dev, TIZROPANEL_ASSUME_YES=1,
  TIZROPANEL_XRAY_VERSION, TIZROPANEL_XRAY_SHA256,
  TIZROPANEL_SSL_DOMAIN, TIZROPANEL_SSL_EMAIL, TIZROPANEL_SSL_SELF_SIGNED=1,
  TIZROPANEL_SSL_CERT, TIZROPANEL_SSL_KEY, TIZROPANEL_CLOUDFLARE_API_TOKEN,
  TIZROPANEL_FAIL2BAN=1, TIZROPANEL_INSTALL_TUIC=1,
  TIZROPANEL_INSTALL_AMNEZIAWG=1, TIZROPANEL_SIDECARS=tuic,amneziawg
EOF
}

run_menu_action() {
  # The menu action runs in a separate process so set -e inside it works correctly and
  # its error does not close the menu. When the script was run from a pipe there is no file
  # and the action runs right there.
  local action="$1" rc=0
  if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    TIZROPANEL_FROM_MENU=1 bash "$SCRIPT_PATH" "$action" || rc=$?
  else
    TIZROPANEL_FROM_MENU=1 "do_$(printf '%s' "$action" | tr '-' '_')" || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    say "⚠️ Action \"$action\" failed (exit code $rc)."
  fi
  return "$rc"
}

print_menu_chart() {
  # Grouped 0-28 layout with the TizroPanel orbital identity: rounded
  # frame, English section headings, bracketed numbers, live status.
  # Color only on a real terminal; NO_COLOR/TERM=dumb means plain text.
  local installed=0 panel_state="Not installed" xray_state="Unknown"
  local autostart="Unknown" panel_port="$DEFAULT_PORT"
  if is_installed; then
    installed=1
    load_cfg
    panel_port="$CFG_PORT"
    panel_state="$(svc_state_label_en tizropanel)"
    xray_state="$(svc_state_label_en xray)"
    autostart="$(autostart_label_en)"
  fi
  local c_reset="" c_frame="" c_title="" c_sub="" c_section=""
  local c_num="" c_dim="" c_good="" c_warn=""
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
    c_reset=$'\033[0m'
    c_frame=$'\033[38;5;81m'
    c_title=$'\033[1;38;5;121m'
    c_sub=$'\033[38;5;159m'
    c_section=$'\033[1;38;5;221m'
    c_num=$'\033[1;38;5;121m'
    c_dim=$'\033[38;5;245m'
    c_good=$'\033[1;38;5;121m'
    c_warn=$'\033[1;38;5;210m'
  fi
  local line="──────────────────────────────────────────────────────────────"
  local thin="────────────────────────────────────────────────────────────"
  printf '\n'
  printf '%s  ╭%s╮%s\n' "$c_frame" "$line" "$c_reset"
  printf '%s  │%s%19s%s✦  T I Z R O P A N E L  ✦%s%19s%s│%s\n' \
    "$c_frame" "$c_reset" "" "$c_title" "$c_reset" "" "$c_frame" "$c_reset"
  printf '%s  │%s%22s%sXray Panel Manager%s%22s%s│%s\n' \
    "$c_frame" "$c_reset" "" "$c_title" "$c_reset" "" "$c_frame" "$c_reset"
  printf '%s  │%s%20s%sServer Management Menu%s%20s%s│%s\n' \
    "$c_frame" "$c_reset" "" "$c_sub" "$c_reset" "" "$c_frame" "$c_reset"
  printf '%s  ╰%s╯%s\n' "$c_frame" "$line" "$c_reset"
  printf '      %s[ 0 ]%s  🚪  Exit\n' "$c_num" "$c_reset"
  printf '\n'
  printf '    %s◆ Panel Lifecycle%s %s%s%s\n' "$c_section" "$c_reset" "$c_dim" "──────────────────────────────────────────" "$c_reset"
  printf '      %s[ 1 ]%s  📥  Install / Repair TizroPanel\n' "$c_num" "$c_reset"
  printf '      %s[ 2 ]%s  🔄  Update (Stable)\n' "$c_num" "$c_reset"
  printf '      %s[ 3 ]%s  🧪  Update to Dev Channel\n' "$c_num" "$c_reset"
  printf '      %s[ 4 ]%s  🧭  Update Management Menu\n' "$c_num" "$c_reset"
  printf '      %s[ 5 ]%s  🕰  Legacy Version (Panel / Xray)\n' "$c_num" "$c_reset"
  printf '      %s[ 6 ]%s  🗑   Uninstall TizroPanel\n' "$c_num" "$c_reset"
  printf '\n'
  printf '    %s◆ Identity & Panel Address%s %s%s%s\n' "$c_section" "$c_reset" "$c_dim" "────────────────────────────────────────" "$c_reset"
  printf '      %s[ 7 ]%s  👤  Reset Admin Username & Password\n' "$c_num" "$c_reset"
  printf '      %s[ 8 ]%s  🛣   Reset Web Base Path\n' "$c_num" "$c_reset"
  printf '      %s[ 9 ]%s  ♻️   Reset Panel Settings\n' "$c_num" "$c_reset"
  printf '      %s[10 ]%s  🔌  Change Panel Port\n' "$c_num" "$c_reset"
  printf '      %s[11 ]%s  🧭  View Current Settings\n' "$c_num" "$c_reset"
  printf '\n'
  printf '    %s◆ Services%s %s%s%s\n' "$c_section" "$c_reset" "$c_dim" "───────────────────────────────────────────" "$c_reset"
  printf '      %s[12 ]%s  ▶️   Start Panel & Xray\n' "$c_num" "$c_reset"
  printf '      %s[13 ]%s  ⏹   Stop Panel & Xray\n' "$c_num" "$c_reset"
  printf '      %s[14 ]%s  🔁  Restart Panel & Xray\n' "$c_num" "$c_reset"
  printf '      %s[15 ]%s  🧠  Restart Xray Only\n' "$c_num" "$c_reset"
  printf '      %s[16 ]%s  🩺  Check Status & Health\n' "$c_num" "$c_reset"
  printf '      %s[17 ]%s  📜  Logs Management\n' "$c_num" "$c_reset"
  printf '\n'
  printf '    %s◆ Autostart%s %s%s%s\n' "$c_section" "$c_reset" "$c_dim" "─────────────────────────────────────────────" "$c_reset"
  printf '      %s[18 ]%s  ⏰  Enable Autostart\n' "$c_num" "$c_reset"
  printf '      %s[19 ]%s  🌙  Disable Autostart\n' "$c_num" "$c_reset"
  printf '\n'
  printf '    %s◆ Network & Data Protection%s %s%s%s\n' "$c_section" "$c_reset" "$c_dim" "──────────────────────────────────────────" "$c_reset"
  printf '      %s[20 ]%s  🔐  SSL Certificate Management\n' "$c_num" "$c_reset"
  printf '      %s[21 ]%s  ☁️   Cloudflare SSL Certificate\n' "$c_num" "$c_reset"
  printf '      %s[22 ]%s  🛡   IP Limit Management\n' "$c_num" "$c_reset"
  printf '      %s[23 ]%s  🧱  Firewall Management\n' "$c_num" "$c_reset"
  printf '      %s[24 ]%s  🔀  SSH Port Forwarding Management\n' "$c_num" "$c_reset"
  printf '      %s[25 ]%s  🐘  PostgreSQL Management\n' "$c_num" "$c_reset"
  printf '\n'
  printf '    %s◆ Performance & Testing%s %s%s%s\n' "$c_section" "$c_reset" "$c_dim" "────────────────────────────────────────────" "$c_reset"
  printf '      %s[26 ]%s  🚀  Enable BBR\n' "$c_num" "$c_reset"
  printf '      %s[27 ]%s  🌍  Update Geo Files\n' "$c_num" "$c_reset"
  printf '      %s[28 ]%s  ⚡  Server Speedtest (Ookla)\n' "$c_num" "$c_reset"
  printf '    %s%s%s\n' "$c_dim" "$thin" "$c_reset"
  if [ "$installed" = "1" ]; then
    printf '    %s●%s Panel state: %s%s%s   %s·   Port: %s%s\n' \
      "$c_good" "$c_reset" "$c_good" "$panel_state" "$c_reset" \
      "$c_dim" "$panel_port" "$c_reset"
    printf '    %s●%s Autostart: %s   %s·   Xray state: %s%s\n' \
      "$c_good" "$c_reset" "$autostart" "$c_dim" "$xray_state" "$c_reset"
  else
    printf '    %s●%s Panel state: %sNot installed%s   %s·   Default port: %s%s\n' \
      "$c_warn" "$c_reset" "$c_warn" "$c_reset" \
      "$c_dim" "$panel_port" "$c_reset"
  fi
  printf '\n'
}

menu() {
  need_root
  local choice="" dummy="" action="" rc=0
  while true; do
    print_menu_chart
    if ! read_input choice "  ❯ Please enter your selection [0-28]: "; then
      say ""
      break
    fi
    choice="$(printf '%s' "$choice" | tr -d '[:space:]')"
    case "$choice" in
      0[0-9]) choice="${choice#0}" ;;
    esac
    case "$choice" in
      1)  action="install" ;;
      2)  action="update" ;;
      3)  action="update-dev" ;;
      4)  action="update-menu" ;;
      5)  action="legacy" ;;
      6)  action="uninstall" ;;
      7)  action="credentials-menu" ;;
      8)  action="reset-base-path" ;;
      9)  action="reset-settings" ;;
      10) action="change-port" ;;
      11) action="current-settings" ;;
      12) action="start" ;;
      13) action="stop" ;;
      14) action="restart" ;;
      15) action="restart-xray" ;;
      16) action="status" ;;
      17) action="logs" ;;
      18) action="autostart-enable" ;;
      19) action="autostart-disable" ;;
      20) action="ssl" ;;
      21) action="cloudflare-ssl" ;;
      22) action="ip-limit" ;;
      23) action="firewall" ;;
      24) action="ssh-forwarding" ;;
      25) action="postgres" ;;
      26) action="bbr" ;;
      27) action="geo" ;;
      28) action="speedtest" ;;
      0)  break ;;
      *)  say "⚠️ Invalid selection; enter a number between 0 and 28."; continue ;;
    esac
    rc=0
    run_menu_action "$action" || rc=$?
    # After a full uninstall this script file may be gone too;
    # close the menu cleanly so bash does not read a deleted file.
    if [ "$action" = "uninstall" ] && [ ! -f "$INSTALL_DIR/install.sh" ]; then
      break
    fi
    # After updating the menu/panel, load the fresh script version.
    if [ "$rc" -eq 0 ] && is_installed; then
      case "$action" in
        update-menu|update|update-dev|legacy)
          exec bash "$INSTALL_DIR/install.sh"
          ;;
      esac
    fi
    if ! read_input dummy "Press Enter to return to the menu..."; then
      break
    fi
  done
}

main() {
  local cmd="${1:-}"
  case "$cmd" in
    "")        menu ;;
    install)   do_install ;;
    update)    do_update ;;
    update-dev) do_update_dev "${2:-}" ;;
    update-menu) do_update_menu ;;
    legacy)    do_legacy "${2:-}" ;;
    uninstall) do_uninstall ;;
    credentials-menu) do_credentials_menu ;;
    reset-base-path) do_reset_base_path "${2:-}" ;;
    reset-settings) do_reset_settings "${2:-}" ;;
    change-port) do_change_port "${2:-}" ;;
    current-settings|settings) do_current_settings "${2:-}" ;;
    restart)   do_restart ;;
    restart-xray) do_restart_xray ;;
    status)    do_status ;;
    logs)      do_logs "${2:-}" ;;
    autostart) do_autostart "${2:-status}" ;;
    autostart-enable) do_autostart enable ;;
    autostart-disable) do_autostart disable ;;
    backup)    do_backup ;;
    change)    do_change ;;
    change-credentials|change-username|change-password) do_change_credentials ;;
    start)     do_start ;;
    stop)      do_stop ;;
    credentials) do_credentials ;;
    reset-credentials) do_reset_credentials ;;
    ssl)       do_ssl "${2:-}" "${3:-}" "${4:-}" ;;
    cloudflare-ssl|cloudflare) do_cloudflare_ssl "${2:-}" "${3:-}" "${4:-}" "${5:-}" ;;
    ip-limit)  do_ip_limit "${2:-}" "${3:-}" ;;
    fail2ban)  do_fail2ban "${2:-}" "${3:-}" ;;
    firewall)  do_firewall "${2:-}" "${3:-}" "${4:-}" ;;
    ssh-forwarding) do_ssh_forwarding "${2:-}" ;;
    postgres|postgresql) do_postgres "${2:-}" "${3:-}" "${4:-}" ;;
    bbr)       do_bbr "${2:-}" ;;
    geo|update-geo) do_geo ;;
    speedtest) do_speedtest "${2:-}" ;;
    xray-version) do_xray_version "${2:-}" ;;
    sidecars)  do_sidecars "${2:-}" ;;
    tuic)      do_sidecars tuic ;;
    amneziawg) do_sidecars amneziawg ;;
    help|-h|--help) usage ;;
    *)
      err "Invalid command: $cmd"
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
