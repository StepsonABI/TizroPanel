#!/usr/bin/env bash
# TizroPanel — installer / manager
# پنل مدیریت Xray (کد اختصاصی همین پروژه) — نصب، به‌روزرسانی و مدیریت.
# سیستم‌عامل‌ها (مدیر بسته به‌صورت خودکار تشخیص داده می‌شود):
#   Ubuntu/Debian (apt) · Fedora (dnf) · CentOS/RHEL/AlmaLinux/Rocky
#   (dnf/yum) · Arch (pacman) · Alpine (apk + OpenRC؛ اول: apk add bash)
# روی بقیه systemd لازم است؛ بدون systemd/OpenRC از Docker استفاده کنید
# (Dockerfile و docker-compose.yml کنار همین فایل).
#
#   sudo bash install.sh            → منوی تعاملی
#   sudo bash install.sh install    → نصب مستقیم
#   tizropanel                          → منوی مدیریت (بعد از نصب)
#
# تنظیمات غیرتعاملی با متغیر محیطی:
#   TIZROPANEL_PORT, TIZROPANEL_ADMIN_USER, TIZROPANEL_ADMIN_PASSWORD,
#   TIZROPANEL_RANDOM_CREDENTIALS=1 (نام کاربری و رمز تصادفی)،
#   TIZROPANEL_BASE_PATH=/secret یا =random یا TIZROPANEL_RANDOM_BASE_PATH=1،
#   TIZROPANEL_PUBLIC_HOST, TIZROPANEL_REPO, TIZROPANEL_DEV_BRANCH=dev,
#   TIZROPANEL_ASSUME_YES=1,
#   TIZROPANEL_XRAY_VERSION=vX.Y.Z (خالی = آخرین)، TIZROPANEL_XRAY_SHA256،
#   TIZROPANEL_SSL_DOMAIN + TIZROPANEL_SSL_EMAIL (certbot) یا
#   TIZROPANEL_SSL_SELF_SIGNED=1 یا TIZROPANEL_SSL_CERT + TIZROPANEL_SSL_KEY،
#   TIZROPANEL_CLOUDFLARE_API_TOKEN (گواهی DNS کلودفلر)،
#   TIZROPANEL_FAIL2BAN=1، TIZROPANEL_INSTALL_TUIC=1، TIZROPANEL_INSTALL_AMNEZIAWG=1
#   (یا TIZROPANEL_SIDECARS=tuic,amneziawg)
# نتیجه نصب در /opt/tizropanel/install-result.env ذخیره می‌شود (chmod 600).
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
# تشخیص پلتفرم (detect_platform پرشان می‌کند)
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

# مسیر واقعی اسکریپت (وقتی از فایل اجرا می‌شود، نه از pipe)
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
    die "این عملیات باید با root یا sudo اجرا شود / Run as root or with sudo."
  fi
}

# خواندن ورودی از ترمینال (حتی وقتی اسکریپت از pipe اجرا شده باشد).
# EOF با ورودی خالی = خطا، تا حلقه‌های اعتبارسنجی روی stdin بسته نچرخند.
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
  case "$ans" in y|Y|yes|YES|بله) return 0 ;; *) return 1 ;; esac
}

# تأیید سخت‌گیرانه برای حذف داده: TIZROPANEL_ASSUME_YES روی آن اثر ندارد.
confirm_strict() {
  local prompt="$1" ans=""
  read_input ans "$prompt [y/N] " || return 1
  case "$ans" in y|Y|yes|YES|بله) return 0 ;; *) return 1 ;; esac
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

# مقادیر جاری تنظیمات (از .env موجود یا از پرامپت نصب)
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
  # مسیر پایه و SSL ممکن است عمداً خالی باشند؛ مقدار .env ملاک است.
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
  # پنل فقط روی systemd می‌تواند xray را با systemctl ری‌استارت کند؛
  # روی OpenRC مقدار خالی یعنی «ری‌استارت خودکار خاموش» (دستی: tizropanel restart).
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
    die "TizroPanel نصب نیست. اول نصب کنید: sudo bash install.sh install"
  fi
}

# ---------- پلتفرم: توزیع، مدیر بسته، init ----------
# فقط تشخیص (بدون خطا)؛ اعتبارسنجی و توقف در check_os است.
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
        *) say "⚠️ نسخه Ubuntu $OS_VERSION تست نشده (تست‌شده: 20.04/22.04/24.04)؛ ادامه می‌دهیم." ;;
      esac
      ;;
    debian|fedora|centos|rhel|almalinux|rocky|arch|archlinux|alpine) ;;
    *)
      case " $OS_ID_LIKE " in
        *" debian "*|*" ubuntu "*|*" rhel "*|*" fedora "*|*" arch "*) ;;
        *)
          say "⚠️ سیستم‌عامل «${OS_ID:-نامشخص}» جزو موارد پشتیبانی‌شده نیست (Ubuntu/Debian/Fedora/CentOS/RHEL/AlmaLinux/Rocky/Arch/Alpine)."
          if ! confirm "با این حال ادامه دهیم؟"; then die "لغو شد."; fi
          ;;
      esac
      ;;
  esac
  if [ -z "$PKG_MANAGER" ]; then
    die "هیچ مدیر بسته‌ای (apt/dnf/yum/pacman/apk) پیدا نشد."
  fi
  if [ "$OS_ID" = "alpine" ]; then
    say "ℹ️ Alpine: سرویس‌ها با OpenRC اجرا می‌شوند (systemd نیست)؛ ری‌استارت خودکار Xray بعد از تغییر کانفیگ در پنل کار نمی‌کند و باید دستی «tizropanel restart» بزنید."
  fi
  if [ -z "$SVC_MANAGER" ]; then
    die "نه systemd پیدا شد نه OpenRC؛ روی این سیستم از Docker استفاده کنید (docker compose up -d)."
  fi
  if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
    say "⚠️ SELinux فعال است؛ اگر سرویس بالا نیامد، لاگ audit را بررسی کنید (ممکن است لازم شود پورت پنل با semanage برچسب بخورد)."
  fi
}

# نام بسته در هر توزیع (نام عمومی → نام واقعی)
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

# نصب بسته‌ها با نام واقعی توزیع؛ EPEL روی خانواده RHEL برای certbot/fail2ban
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
              say "📦 فعال‌سازی EPEL (برای $p لازم است) ..."
              case "$PKG_MANAGER" in
                dnf) dnf install -y epel-release || say "⚠️ نصب epel-release ناموفق بود؛ ادامه می‌دهیم." ;;
                yum) yum install -y epel-release || say "⚠️ نصب epel-release ناموفق بود؛ ادامه می‌دهیم." ;;
              esac
            fi
            ;;
        esac
      done
      ;;
  esac
  say "📦 نصب بسته‌ها ($PKG_MANAGER): $*"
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
            die "apt-get update ناموفق بود و فهرست بسته‌ای هم نیست؛ شبکه/مخزن اوبونتو را بررسی کنید."
          fi
          say "⚠️ apt-get update ناموفق بود؛ با فهرست موجود ادامه می‌دهیم."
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
    *) die "مدیر بسته ناشناخته است." ;;
  esac
}

# ---------- سرویس‌ها: systemd یا OpenRC ----------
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
    err "مدیر سرویسی (systemd/OpenRC) پیدا نشد."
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
    say "ℹ️ مدیر سرویسی پیدا نشد."
  fi
}

svc_logs() {
  # $1 = follow یا خالی؛ بقیه = نام سرویس‌ها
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
    printf 'در حال اجرا'
  else
    printf 'متوقف'
  fi
}

autostart_label() {
  if svc_is_enabled tizropanel && svc_is_enabled xray; then
    printf 'فعال'
  elif svc_is_enabled tizropanel || svc_is_enabled xray; then
    printf 'ناقص'
  else
    printf 'غیرفعال'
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

# ---------- همگام‌سازی تنظیمات ذخیره‌شده پنل ----------
# پنل هنگام شروع، overrideهای دیتابیس (پورت/مسیر/SSL) را روی .env اعمال
# می‌کند؛ پس تغییر از منوی سرور باید هر دو جا را یکی نگه دارد.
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

# ---------- تصادفی، مسیر پایه، checksum ----------
rand_hex() {
  # $1 = تعداد بایت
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

# نرمال‌سازی مسیر پایه پنل: «/secret» یا خالی؛ نامعتبر = برگرداندن 1
normalize_base_path() {
  local p="$1"
  # فقط فاصله‌های ابتدا/انتها حذف می‌شوند؛ فاصله وسط مسیر نامعتبر است.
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

# راستی‌آزمایی sha256 فایل دانلودشده.
# $1=فایل $2=آدرس فایل checksum (مثل .dgst یا .sha256؛ ممکن است نباشد)
# $3=مقدار مورد انتظار از env (اختیاری؛ اگر باشد اجباری است)
# checksum موجود ولی ناهمخوان = توقف؛ checksum ناموجود = هشدار و ادامه.
verify_sha256() {
  local file="$1" checksum_url="${2:-}" expected="${3:-}" actual=""
  actual="$(sha256_of "$file")"
  if [ -n "$expected" ]; then
    if [ "$actual" != "$expected" ]; then
      die "sha256 فایل دانلودشده با مقدار مورد انتظار یکی نیست (مورد انتظار: $expected ، واقعی: $actual)؛ نصب متوقف شد."
    fi
    say "🔐 sha256 تأیید شد."
    return 0
  fi
  if [ -z "$checksum_url" ]; then
    say "⚠️ checksum برای راستی‌آزمایی در دسترس نیست؛ بدون آن ادامه می‌دهیم."
    return 0
  fi
  local tmp sum=""
  tmp="$(mktemp)"
  TMP_DIRS+=("$tmp")
  if ! curl -fsSL --max-time 30 -o "$tmp" "$checksum_url" 2>/dev/null; then
    say "⚠️ فایل checksum دانلود نشد ($checksum_url)؛ بدون راستی‌آزمایی ادامه می‌دهیم."
    return 0
  fi
  # قالب .dgst گیت‌هاب Xray: «SHA2-256= <hex>»؛ قالب .sha256: «<hex>  نام»
  sum="$(grep -i 'SHA2-256' "$tmp" | grep -oE '[0-9a-fA-F]{64}' | head -n 1 || true)"
  if [ -z "$sum" ]; then
    sum="$(grep -oE '[0-9a-fA-F]{64}' "$tmp" | head -n 1 || true)"
  fi
  if [ -z "$sum" ]; then
    say "⚠️ در فایل checksum مقدار sha256 پیدا نشد؛ بدون راستی‌آزمایی ادامه می‌دهیم."
    return 0
  fi
  sum="$(printf '%s' "$sum" | tr 'A-F' 'a-f')"
  if [ "$actual" != "$sum" ]; then
    die "sha256 فایل دانلودشده ناهمخوان است (checksum: $sum ، واقعی: $actual)؛ فایل خراب یا دستکاری‌شده است و نصب متوقف شد."
  fi
  say "🔐 sha256 تأیید شد."
}

# آدرس asset از آخرین ریلیز (یا تگ مشخص) گیت‌هاب که با الگو جور است.
# $1=owner/repo $2=الگوی grep -E $3=تگ (اختیاری)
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

# ---------- فایل نتیجه نصب ----------
#  اطلاعات ورود بعد از نصب یک جا ذخیره می‌شود تا گم نشود.
# رمز داخل آن است، پس chmod 600 و فقط root.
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
    *) die "معماری «$m» پشتیبانی نمی‌شود (amd64/arm64/armv7)." ;;
  esac
}

# حاضر بودن واقعی یک پیش‌نیاز: برای بیشترشان خود دستور/فایل ملاک است،
# نه ثبت dpkg؛ روی اوبونتوی مینیمال که python3/curl از قبل هست، apt
# اصلاً صدا زده نمی‌شود و نصب چند دقیقه سریع‌تر می‌شود.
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

# نصب پیش‌نیازها؛ اگر همه حاضر باشند مدیر بسته اصلاً صدا زده نمی‌شود.
# آرگومان‌ها = بسته‌های اضافه با نام عمومی (git / certbot / fail2ban / ...)
# tzdata برای منطقه زمانی پنل لازم است (روی ایمیج مینیمال اوبونتو نیست).
ensure_packages() {
  detect_platform
  if [ -z "$PKG_MANAGER" ]; then
    die "هیچ مدیر بسته‌ای (apt/dnf/yum/pacman/apk) پیدا نشد."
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
      die "Python 3.8 یا بالاتر لازم است."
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

# ---------- منبع فایل‌های پنل ----------
# اگر کنار اسکریپت فایل‌ها هستند از همان‌ها استفاده می‌شود؛ اگر اسکریپت
# از pipe اجرا شده (curl | bash) مخزن clone می‌شود.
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
  # $1 = branch/tag (خالی = پیش‌فرض مخزن)
  # $2 = hard (خطا = توقف) | soft (خطا = برگرداندن 1)
  local ref="${1:-}" mode="${2:-hard}" tmp repo
  repo="$(source_repo_url)"
  case "$repo" in
    ""|-*) die "آدرس مخزن نامعتبر است؛ TIZROPANEL_REPO را درست تنظیم کنید." ;;
  esac
  if [ -n "$ref" ] && ! valid_git_ref "$ref"; then
    die "نام شاخه/برچسب نامعتبر است: $ref"
  fi
  ensure_packages git
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  if [ -n "$ref" ]; then
    say "⬇️ دریافت TizroPanel از $repo (شاخه/برچسب: $ref) ..."
  else
    say "⬇️ دریافت TizroPanel از $repo ..."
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
    die "دریافت شاخه/برچسب «$ref» از $repo ناموفق بود؛ وجود آن و آدرس TIZROPANEL_REPO را بررسی کنید."
  fi
  die "clone مخزن ناموفق بود: $repo — آدرس درست را با TIZROPANEL_REPO بدهید یا مخزن را دستی clone و از داخل آن نصب کنید."
}

clone_repo() {
  # $1 = hard (خطا = توقف) | soft (خطا = برگرداندن 1)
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
  # اجرای از داخل /opt/tizropanel (دستور tizropanel) یا از pipe: اول clone را
  # امتحان کن تا آپدیت واقعاً نسخه جدید بیاورد؛ اگر نشد و نسخه نصب‌شده
  # هست، با همان ادامه بده (مثلاً فقط Xray به‌روز و سرویس ری‌استارت شود).
  if clone_repo soft; then return 0; fi
  if [ -f "$INSTALL_DIR/panel.py" ]; then
    say "⚠️ نسخه جدیدی از مخزن گرفته نشد؛ با فایل‌های فعلی $INSTALL_DIR ادامه می‌دهیم."
    SRC_DIR="$INSTALL_DIR"
    return 0
  fi
  die "فایل‌های پنل پیدا نشد و clone هم ناموفق بود ($REPO_URL). آدرس مخزن را با TIZROPANEL_REPO بدهید یا مخزن را دستی clone کنید."
}

# پیش‌ساخت بایت‌کد پایتون (opt-1، هم‌خوان با PYTHONOPTIMIZE=1 در یونیت)
# تا هر ری‌استارت پنل ~۶۰۰KB کد را از اول کامپایل نکند. /opt/tizropanel در
# سندباکس systemd فقط‌خواندنی است، پس کش باید همین‌جا و با root ساخته شود.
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
    die "panel.py در منبع پیدا نشد: $SRC_DIR"
  fi
  mkdir -p "$INSTALL_DIR" "$DATA_DIR"
  if [ "$SRC_DIR" = "$INSTALL_DIR" ]; then precompile_panel; return 0; fi
  # .env و data/ دست نمی‌خورند تا آپدیت تنظیمات و داده را حفظ کند.
  local f
  for f in panel.py demo.html README.md .env.example tizropanel.service xray.service LICENSE Dockerfile docker-compose.yml .dockerignore; do
    if [ -f "$SRC_DIR/$f" ]; then
      install -m 644 "$SRC_DIR/$f" "$INSTALL_DIR/$f"
    fi
  done
  # کتابخانه QR (segno) داخل vendor/ همراه پنل نصب می‌شود.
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
# $1 = نسخه (مثل v25.1.1 یا 25.1.1 یا latest)؛ خالی = TIZROPANEL_XRAY_VERSION
# یا تنظیم ذخیره‌شده یا آخرین نسخه.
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
        *[!A-Za-z0-9._-]*) die "نسخه Xray نامعتبر است: $version" ;;
      esac
      url="https://github.com/XTLS/Xray-core/releases/download/${version}/Xray-linux-${XRAY_ARCH}.zip"
      ;;
  esac
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  say "⬇️ دانلود Xray-core نسخه $version ($XRAY_ARCH) ..."
  curl -fL --retry 3 --connect-timeout 15 -o "$tmp/xray.zip" "$url" \
    || die "دانلود Xray-core ناموفق بود: $url"
  # ریلیزهای Xray فایل .dgst کنار zip دارند؛ اگر بود sha256 چک می‌شود.
  verify_sha256 "$tmp/xray.zip" "${url}.dgst" "${TIZROPANEL_XRAY_SHA256:-}"
  unzip -o -q "$tmp/xray.zip" -d "$tmp/unzipped" \
    || die "باز کردن فایل Xray-core ناموفق بود."
  if [ ! -f "$tmp/unzipped/xray" ]; then
    die "فایل xray داخل بسته دانلودشده نیست."
  fi
  chmod +x "$tmp/unzipped/xray"
  if ! "$tmp/unzipped/xray" version >/dev/null 2>&1; then
    die "باینری Xray دانلودشده روی این سرور اجرا نمی‌شود."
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

# ---------- کاربر و پوشه‌ها ----------
create_user_and_dirs() {
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    local shell="/usr/sbin/nologin"
    if [ ! -x "$shell" ]; then shell="/sbin/nologin"; fi
    if [ ! -x "$shell" ]; then shell="/bin/false"; fi
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --home-dir "$INSTALL_DIR" --shell "$shell" "$SERVICE_USER"
    elif command -v adduser >/dev/null 2>&1; then
      # Alpine/BusyBox: useradd نیست.
      if ! grep -q "^$SERVICE_USER:" /etc/group 2>/dev/null; then
        addgroup -S "$SERVICE_USER"
      fi
      adduser -S -D -H -h "$INSTALL_DIR" -s "$shell" -G "$SERVICE_USER" "$SERVICE_USER"
    else
      die "نه useradd پیدا شد نه adduser؛ کاربر $SERVICE_USER را دستی بسازید."
    fi
    say "👤 کاربر سیستمی $SERVICE_USER ساخته شد."
  fi
  mkdir -p "$INSTALL_DIR" "$DATA_DIR"
  chmod 755 "$INSTALL_DIR"
  chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
  chmod 750 "$DATA_DIR"
  # لاگ fail2ban از اول باشد تا پنل بتواند رویش بنویسد و jail خطا ندهد.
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
  # سندباکس mount-namespace (PrivateTmp/ProtectSystem/...) روی سرورهای
  # کانتینری (LXC/OpenVZ) با خطای 226/NAMESPACE سرویس را کرش‌لوپ می‌کند.
  # یک بار با یک یونیت موقت تست می‌شود؛ اگر نشد، یونیت‌ها بدون سندباکس
  # mount نوشته می‌شوند (کاربر محدود، NoNewPrivileges و UMask می‌مانند).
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

# اسکریپت OpenRC برای Alpine (systemd ندارد).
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

install_units() {
  detect_platform
  if [ "$SVC_MANAGER" = "openrc" ]; then
    # توجه: روی OpenRC قابلیت CAP_NET_BIND_SERVICE نیست، پس اینباندهای
    # زیر پورت 1024 با کاربر محدود بالا نمی‌آیند.
    write_openrc_unit xray "Xray-core (managed by TizroPanel)" \
      "$XRAY_BIN" "run -config $XRAY_CONFIG" "$DATA_DIR"
    write_openrc_unit tizropanel "TizroPanel - Xray management panel" \
      "/usr/bin/python3" "$INSTALL_DIR/panel.py serve" "$INSTALL_DIR" "$ENV_FILE"
    return 0
  fi
  local unit src tmp
  for unit in xray tizropanel; do
    src="$INSTALL_DIR/$unit.service"
    if [ ! -f "$src" ]; then
      die "فایل $unit.service در بسته نصب نیست."
    fi
    tmp="$(mktemp)"
    TMP_DIRS+=("$tmp")
    if sandbox_supported; then
      cp "$src" "$tmp"
    else
      if [ "$SANDBOX_WARNED" != "1" ]; then
        SANDBOX_WARNED=1
        say "⚠️ سندباکس systemd روی این سرور کار نمی‌کند (سرور کانتینری؟)؛ سرویس‌ها بدون سندباکس mount اجرا می‌شوند تا پنل بالا بیاید."
      fi
      grep -v -E '^(PrivateTmp|PrivateDevices|ProtectSystem|ProtectHome|ReadWritePaths|ProtectKernelTunables|ProtectKernelModules|ProtectControlGroups|ProtectHostname|ProtectClock|ProtectKernelLogs|RestrictRealtime)=' \
        "$src" > "$tmp" || true
      printf '# mount sandbox disabled: not supported on this server (226/NAMESPACE)\n' >> "$tmp"
    fi
    install -m 644 "$tmp" "/etc/systemd/system/$unit.service"
  done
  svc_daemon_reload
}

# پنل با کاربر tizropanel اجرا می‌شود ولی باید بتواند سرویس xray را بعد از
# تغییر کانفیگ ری‌استارت کند؛ این اجازه با polkit داده می‌شود.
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
  # polkit قدیمی (Ubuntu 20.04/22.04) فایل .pkla می‌خواند و محدودیت
  # یونیت ندارد؛ روی آن نسخه‌ها این فایل لازم است تا ری‌استارت کار کند.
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

# اجرای CLI پنل با متغیرهای .env
run_panel_cli() {
  (
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
    exec "$(command -v python3 || printf '/usr/bin/python3')" "$INSTALL_DIR/panel.py" "$@"
  )
}

# باز کردن پورت در فایروال فعال سرور: ufw (Ubuntu/Debian) یا
# firewalld (Fedora/RHEL). روی Arch/Alpine فایروال پیش‌فرضی نیست.
firewall_allow() {
  local port="$1" proto="${2:-tcp}"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$port/$proto" >/dev/null 2>&1 || true
    say "🧱 پورت $port/$proto در ufw باز شد."
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$port/$proto" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    say "🧱 پورت $port/$proto در firewalld باز شد."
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
      err "سرویس $unit بالا نیامد. آخرین لاگ‌ها:"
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
  if [ -z "$host" ]; then host="<IP-سرور>"; fi
  if [ -n "$CFG_SSL_CERT" ]; then scheme="https"; fi
  printf '%s://%s:%s%s' "$scheme" "$host" "$CFG_PORT" "$CFG_BASE_PATH"
}

# ---------- پرامپت‌های نصب ----------
PASSWORD_GENERATED=0
PASSWORD_CHANGED=0
ADMIN_CHANGED=0

prompt_install_config() {
  local existing=0
  if is_installed; then
    existing=1
    load_cfg
    say "ℹ️ نصب موجود پیدا شد؛ تنظیمات فعلی پیش‌فرض هستند و داده‌ها حفظ می‌شوند."
  fi

  # پورت
  if [ -n "${TIZROPANEL_PORT:-}" ]; then
    CFG_PORT="$TIZROPANEL_PORT"
    if ! valid_port "$CFG_PORT"; then die "TIZROPANEL_PORT نامعتبر است: $CFG_PORT"; fi
  else
    local p=""
    while true; do
      read_input p "پورت پنل [$CFG_PORT]: " || die "ورودی بسته شد؛ نصب لغو شد."
      if [ -z "$p" ]; then p="$CFG_PORT"; fi
      if ! valid_port "$p"; then
        say "⚠️ پورت باید عددی بین 1 تا 65535 باشد."
        continue
      fi
      if [ "$p" -lt 1024 ]; then
        say "⚠️ پنل با کاربر محدود اجرا می‌شود و پورت زیر 1024 را نمی‌تواند بگیرد؛ پورت بالاتری انتخاب کنید."
        continue
      fi
      if port_in_use "$p" && ! { [ "$existing" = "1" ] && [ "$p" = "$CFG_PORT" ]; }; then
        say "⚠️ پورت $p در حال استفاده است؛ پورت دیگری انتخاب کنید."
        continue
      fi
      CFG_PORT="$p"
      break
    done
  fi

  # نام کاربری و رمز تصادفی () با TIZROPANEL_RANDOM_CREDENTIALS=1
  local random_creds=0
  if [ "${TIZROPANEL_RANDOM_CREDENTIALS:-}" = "1" ] || [ "${TIZROPANEL_RANDOM_ADMIN:-}" = "1" ]; then
    random_creds=1
  fi

  # نام کاربری مدیر
  if [ -n "${TIZROPANEL_ADMIN_USER:-}" ]; then
    CFG_ADMIN_USER="$TIZROPANEL_ADMIN_USER"
    ADMIN_CHANGED=1
  elif [ "$random_creds" = "1" ]; then
    CFG_ADMIN_USER="$(random_admin_user)"
    ADMIN_CHANGED=1
  else
    local u=""
    while true; do
      read_input u "نام کاربری مدیر [$CFG_ADMIN_USER] (random = تصادفی): " || die "ورودی بسته شد؛ نصب لغو شد."
      if [ -z "$u" ]; then u="$CFG_ADMIN_USER"; fi
      if [ "$u" = "random" ]; then u="$(random_admin_user)"; fi
      case "$u" in
        *[!A-Za-z0-9_.-]*) say "⚠️ نام کاربری فقط حرف/عدد و _ . - می‌تواند داشته باشد."; continue ;;
      esac
      if [ "$u" != "$CFG_ADMIN_USER" ]; then ADMIN_CHANGED=1; fi
      CFG_ADMIN_USER="$u"
      break
    done
  fi

  # رمز مدیر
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
        read_secret pw "رمز مدیر (خالی = حفظ رمز فعلی): " || die "ورودی بسته شد؛ نصب لغو شد."
      else
        read_secret pw "رمز مدیر (خالی = ساخت رمز تصادفی): " || die "ورودی بسته شد؛ نصب لغو شد."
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
      read_secret pw2 "تکرار رمز مدیر: " || die "ورودی بسته شد؛ نصب لغو شد."
      if [ "$pw" != "$pw2" ]; then
        say "⚠️ دو رمز یکی نیستند؛ دوباره تلاش کنید."
        continue
      fi
      CFG_ADMIN_PASSWORD="$pw"
      PASSWORD_CHANGED=1
      break
    done
  fi

  # هاست عمومی (برای لینک اشتراک)
  if [ -n "${TIZROPANEL_PUBLIC_HOST:-}" ]; then
    CFG_PUBLIC_HOST="$TIZROPANEL_PUBLIC_HOST"
  else
    local detected h=""
    detected="$(detect_public_ip)"
    if [ -z "$CFG_PUBLIC_HOST" ]; then CFG_PUBLIC_HOST="$detected"; fi
    read_input h "دامنه یا IP عمومی برای لینک اشتراک [$CFG_PUBLIC_HOST]: " || die "ورودی بسته شد؛ نصب لغو شد."
    if [ -n "$h" ]; then CFG_PUBLIC_HOST="$h"; fi
  fi

  # مسیر پایه پنل (پنل زیر /<مسیر تصادفی> باز می‌شود)
  if [ -n "${TIZROPANEL_BASE_PATH:-}" ]; then
    if [ "$TIZROPANEL_BASE_PATH" = "random" ]; then
      CFG_BASE_PATH="$(random_base_path)"
    else
      CFG_BASE_PATH="$(normalize_base_path "$TIZROPANEL_BASE_PATH")" \
        || die "TIZROPANEL_BASE_PATH نامعتبر است (فقط حرف/عدد و _ -): $TIZROPANEL_BASE_PATH"
    fi
  elif [ "${TIZROPANEL_RANDOM_BASE_PATH:-}" = "1" ]; then
    CFG_BASE_PATH="$(random_base_path)"
  elif [ "$existing" = "0" ] && [ -t 0 ]; then
    # فقط در نصب تعاملی پرسیده می‌شود تا نصب اسکریپتی/pipe نشکند.
    local bp=""
    while true; do
      read_input bp "مسیر پایه پنل (خالی = بدون مسیر، random = تصادفی، یا مسیر دلخواه): " \
        || die "ورودی بسته شد؛ نصب لغو شد."
      if [ "$bp" = "random" ]; then
        CFG_BASE_PATH="$(random_base_path)"
        break
      fi
      if CFG_BASE_PATH="$(normalize_base_path "$bp")"; then break; fi
      say "⚠️ مسیر فقط حرف/عدد و _ - می‌تواند داشته باشد (بدون / وسط)."
    done
  fi

  # SSL و نسخه Xray از env (اجرای certbot بعد از بالا آمدن سرویس‌هاست)
  if [ -n "${TIZROPANEL_SSL_CERT:-}" ]; then CFG_SSL_CERT="$TIZROPANEL_SSL_CERT"; fi
  if [ -n "${TIZROPANEL_SSL_KEY:-}" ]; then CFG_SSL_KEY="$TIZROPANEL_SSL_KEY"; fi
  if [ -n "${TIZROPANEL_XRAY_VERSION:-}" ]; then CFG_XRAY_VERSION="$TIZROPANEL_XRAY_VERSION"; fi

  # کلیدها: موجود حفظ، نبود ساخت
  if [ -z "$CFG_SECRET" ]; then CFG_SECRET="$(rand_hex 32)"; fi
  if [ -z "$CFG_API_TOKEN" ]; then CFG_API_TOKEN="$(rand_hex 24)"; fi
}

# ---------- عملیات ----------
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
    die "نصب انجام شد ولی سرویس‌ها بالا نیامدند؛ لاگ بالا را بررسی کنید (tizropanel logs)."
  fi
  # گزینه‌های اضافه از env؛ خطایشان نصب اصلی را خراب نمی‌کند.
  if [ -n "${TIZROPANEL_SSL_DOMAIN:-}" ] && [ -z "$CFG_SSL_CERT" ]; then
    ssl_certbot "$TIZROPANEL_SSL_DOMAIN" "${TIZROPANEL_SSL_EMAIL:-}" \
      || say "⚠️ گرفتن گواهی SSL ناموفق بود؛ بعداً با «tizropanel ssl» دوباره تلاش کنید."
  elif [ "${TIZROPANEL_SSL_SELF_SIGNED:-}" = "1" ] && [ -z "$CFG_SSL_CERT" ]; then
    ssl_self_signed "$CFG_PUBLIC_HOST" \
      || say "⚠️ ساخت گواهی self-signed ناموفق بود."
  fi
  if [ "${TIZROPANEL_FAIL2BAN:-}" = "1" ]; then
    install_fail2ban || say "⚠️ نصب fail2ban ناموفق بود؛ بعداً با «tizropanel fail2ban» تلاش کنید."
  fi
  case ",${TIZROPANEL_SIDECARS:-}," in
    *,tuic,*) install_tuic || say "⚠️ نصب tuic-server ناموفق بود." ;;
  esac
  if [ "${TIZROPANEL_INSTALL_TUIC:-}" = "1" ]; then
    install_tuic || say "⚠️ نصب tuic-server ناموفق بود."
  fi
  case ",${TIZROPANEL_SIDECARS:-}," in
    *,amneziawg,*|*,awg,*) install_amneziawg || say "⚠️ نصب AmneziaWG کامل نشد (توضیح بالا)." ;;
  esac
  if [ "${TIZROPANEL_INSTALL_AMNEZIAWG:-}" = "1" ]; then
    install_amneziawg || say "⚠️ نصب AmneziaWG کامل نشد (توضیح بالا)."
  fi
  write_install_result
  say ""
  say "🎉 نصب TizroPanel تمام شد!"
  say "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  say "🌐 آدرس پنل:  $(panel_url)"
  say "👤 نام کاربری: $CFG_ADMIN_USER"
  if [ "$PASSWORD_GENERATED" = "1" ] || [ "$PASSWORD_CHANGED" = "1" ]; then
    say "🔑 رمز عبور:   $CFG_ADMIN_PASSWORD"
  else
    say "🔑 رمز عبور:   همان رمز قبلی حفظ شد."
  fi
  if [ -n "$CFG_BASE_PATH" ]; then
    say "🛣 مسیر پایه:  $CFG_BASE_PATH (بدون این مسیر پنل باز نمی‌شود)"
  fi
  say "🧩 توکن API:   $CFG_API_TOKEN"
  say "📄 نتیجه نصب:  $RESULT_FILE (اطلاعات ورود؛ chmod 600)"
  say "🛠 مدیریت:     دستور tizropanel (منو) یا tizropanel help"
  say "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  say "قدم بعدی: وارد پنل شوید، یک اینباند بسازید، کلاینت اضافه کنید و لینک اشتراک را بردارید."
  say "توجه: پورت اینباندهایی که می‌سازید را هم در فایروال سرور باز کنید."
}

do_backup() {
  need_root
  if [ ! -d "$INSTALL_DIR" ]; then
    die "پوشه $INSTALL_DIR نیست؛ چیزی برای بکاپ نیست."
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
    die "داده یا .env برای بکاپ پیدا نشد."
  fi
  tar -czf "$BACKUP_FILE" -C "$INSTALL_DIR" "${items[@]}"
  chmod 600 "$BACKUP_FILE"
  say "💾 بکاپ ساخته شد: $BACKUP_FILE"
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
  local label="${1:-پایدار}" backup_path="$UPDATE_BACKUP_FILE"
  copy_package
  load_cfg
  download_xray
  create_user_and_dirs
  # .env با کلیدهای جدید (مسیر پایه/SSL/fail2ban) بازنویسی می‌شود؛
  # مقادیر موجود حفظ می‌شوند.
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
    say "✅ به‌روزرسانی ($label) تمام شد. بکاپ قبل از آپدیت: $backup_path"
  else
    err "بعد از آپدیت سرویس‌ها بالا نیامدند."
    if [ -f "$XRAY_BIN.bak" ]; then
      say "↩️ برگرداندن باینری قبلی Xray ..."
      install -m 755 "$XRAY_BIN.bak" "$XRAY_BIN"
      svc_action restart xray || true
    fi
    say "برای برگرداندن داده و تنظیمات: tar -xzf $backup_path -C $INSTALL_DIR"
    say "سپس: tizropanel restart"
    exit 1
  fi
}

do_update() {
  prepare_update
  resolve_source
  finish_update "پایدار"
}

do_update_dev() {
  local branch="${1:-${TIZROPANEL_DEV_BRANCH:-dev}}"
  if ! valid_git_ref "$branch"; then
    die "نام شاخه توسعه نامعتبر است: $branch"
  fi
  say "🧪 کانال توسعه ممکن است ناپایدار باشد؛ قبل از نصب بکاپ گرفته می‌شود."
  if ! confirm "به‌روزرسانی از شاخه «$branch» انجام شود؟"; then
    say "لغو شد."
    return 0
  fi
  prepare_update
  clone_repo_ref "$branch" hard
  finish_update "کانال توسعه: $branch"
}

do_update_menu() {
  need_root
  check_os
  ensure_packages
  resolve_source
  if [ ! -f "$SRC_DIR/install.sh" ]; then
    die "install.sh در منبع پیدا نشد: $SRC_DIR"
  fi
  bash -n "$SRC_DIR/install.sh" \
    || die "نسخه تازه منو خطای نحوی دارد و جایگزین نشد."
  local target=""
  if is_installed; then
    target="$INSTALL_DIR/install.sh"
  elif [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    target="$SCRIPT_PATH"
  else
    die "اول تیزرو‌پنل را نصب کنید تا منوی مدیریت روی سرور ثبت شود."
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
    say "ℹ️ منبع تازه‌ای از مخزن گرفته نشد؛ منوی فعلی دوباره ثبت می‌شود."
  fi
  if is_installed; then
    install_tizropanel_command
  fi
  say "✅ منوی مدیریت تازه شد: $target"
  say "   اجرای بعدی: tizropanel"
}

do_legacy() {
  local ref="${1:-}" choice=""
  need_root
  require_installed
  if [ -z "$ref" ]; then
    say "🕰 نسخه قدیمی‌تر تیزرو"
    say " 1) نصب شاخه/برچسب قدیمی‌تر پنل از مخزن"
    say " 2) انتخاب نسخه قدیمی‌تر هسته Xray"
    say " 0) بازگشت"
    read_input choice "انتخاب کنید: " || return 0
    case "$choice" in
      1)
        read_input ref "نام برچسب یا شاخه قدیمی (مثل v1.0.0): " \
          || die "ورودی بسته شد؛ لغو شد."
        ;;
      2) do_xray_version ""; return $? ;;
      0) return 0 ;;
      *) say "⚠️ انتخاب نامعتبر است."; return 0 ;;
    esac
  fi
  if ! valid_git_ref "$ref"; then
    die "نام برچسب/شاخه نامعتبر است: $ref"
  fi
  say "⚠️ برگشت به نسخه قدیمی‌تر ممکن است با دیتابیس فعلی سازگار نباشد."
  say "   قبل از نصب بکاپ کامل گرفته می‌شود تا راه برگشت داشته باشید."
  if ! confirm_strict "نسخه «$ref» نصب شود؟"; then
    say "لغو شد."
    return 0
  fi
  prepare_update
  clone_repo_ref "$ref" hard
  finish_update "نسخه قدیمی‌تر: $ref"
}

do_uninstall() {
  need_root
  require_installed
  load_cfg
  local port="$CFG_PORT"
  if ! confirm "TizroPanel حذف شود؟ (سرویس‌ها و دستور tizropanel برداشته می‌شوند)"; then
    say "لغو شد."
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
    say "ℹ️ jail مربوط به TizroPanel از fail2ban برداشته شد (خود fail2ban حذف نشد)."
  fi
  svc_daemon_reload || true
  say "ℹ️ باینری‌های جانبی (tuic-server/amneziawg) و گواهی‌های SSL حذف نشدند." 
  ufw_delete_port "$port"
  if confirm_strict "داده‌ها و تنظیمات ($INSTALL_DIR) هم کامل حذف شوند؟"; then
    rm -rf "$INSTALL_DIR"
    say "🗑 داده‌ها حذف شدند."
  else
    say "📁 داده‌ها و تنظیمات در $INSTALL_DIR حفظ شدند (برای نصب دوباره کافی است دوباره نصب کنید)."
  fi
  if confirm_strict "باینری Xray ($XRAY_BIN و $XRAY_SHARE_DIR) هم حذف شود؟"; then
    rm -f "$XRAY_BIN" "$XRAY_BIN.bak"
    rm -rf "$XRAY_SHARE_DIR"
    say "🗑 Xray حذف شد."
  else
    say "ℹ️ باینری Xray و کاربر سیستمی $SERVICE_USER باقی ماندند."
  fi
  say "✅ حذف TizroPanel تمام شد."
}

do_change() {
  need_root
  require_installed
  load_cfg
  local old_port="$CFG_PORT" old_user="$CFG_ADMIN_USER"
  local p="" u="" pw="" pw2=""

  while true; do
    read_input p "پورت جدید پنل (خالی = حفظ $CFG_PORT): " || die "ورودی بسته شد؛ لغو شد."
    if [ -z "$p" ]; then break; fi
    if ! valid_port "$p"; then say "⚠️ پورت نامعتبر است."; continue; fi
    if [ "$p" -lt 1024 ]; then
      say "⚠️ پنل پورت زیر 1024 را نمی‌تواند بگیرد؛ پورت بالاتری انتخاب کنید."
      continue
    fi
    if [ "$p" != "$CFG_PORT" ] && port_in_use "$p"; then
      say "⚠️ پورت $p در حال استفاده است."
      continue
    fi
    CFG_PORT="$p"
    break
  done

  while true; do
    read_input u "نام کاربری مدیر (خالی = حفظ $CFG_ADMIN_USER): " || die "ورودی بسته شد؛ لغو شد."
    if [ -z "$u" ]; then break; fi
    case "$u" in
      *[!A-Za-z0-9_.-]*) say "⚠️ نام کاربری نامعتبر است."; continue ;;
    esac
    CFG_ADMIN_USER="$u"
    break
  done

  while true; do
    read_secret pw "رمز جدید مدیر (خالی = حفظ رمز فعلی): " || die "ورودی بسته شد؛ لغو شد."
    if [ -z "$pw" ]; then break; fi
    read_secret pw2 "تکرار رمز جدید: " || die "ورودی بسته شد؛ لغو شد."
    if [ "$pw" != "$pw2" ]; then say "⚠️ دو رمز یکی نیستند."; continue; fi
    CFG_ADMIN_PASSWORD="$pw"
    PASSWORD_CHANGED=1
    break
  done

  if [ -n "${TIZROPANEL_BASE_PATH:-}" ]; then
    if [ "$TIZROPANEL_BASE_PATH" = "random" ]; then
      CFG_BASE_PATH="$(random_base_path)"
    else
      CFG_BASE_PATH="$(normalize_base_path "$TIZROPANEL_BASE_PATH")" \
        || die "TIZROPANEL_BASE_PATH نامعتبر است: $TIZROPANEL_BASE_PATH"
    fi
  elif [ -t 0 ]; then
    local bp=""
    while true; do
      read_input bp "مسیر پایه پنل (خالی = حفظ «${CFG_BASE_PATH:-بدون مسیر}»، random = تصادفی، - = حذف مسیر): " \
        || die "ورودی بسته شد؛ لغو شد."
      if [ -z "$bp" ]; then break; fi
      if [ "$bp" = "-" ]; then CFG_BASE_PATH=""; break; fi
      if [ "$bp" = "random" ]; then CFG_BASE_PATH="$(random_base_path)"; break; fi
      if CFG_BASE_PATH="$(normalize_base_path "$bp")"; then break; fi
      say "⚠️ مسیر فقط حرف/عدد و _ - می‌تواند داشته باشد."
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
    die "تغییرات ذخیره شد ولی سرویس بالا نیامد؛ tizropanel logs را ببینید."
  fi
  write_install_result
  say "✅ تغییرات اعمال شد."
  say "🌐 آدرس پنل:  $(panel_url)"
  say "👤 نام کاربری: $CFG_ADMIN_USER"
}


# تغییر مستقیم نام کاربری و رمز عبور مدیر از منوی سرور.
# خالی‌گذاشتن هر فیلد یعنی حفظ مقدار فعلی؛ پورت و مسیر پایه دست نمی‌خورند.
do_change_credentials() {
  need_root
  require_installed
  load_cfg
  local old_user="$CFG_ADMIN_USER" u="" pw="" pw2=""
  say "👤 نام کاربری فعلی: $CFG_ADMIN_USER"
  while true; do
    read_input u "نام کاربری جدید (خالی = حفظ نام فعلی): " \
      || die "ورودی بسته شد؛ لغو شد."
    if [ -z "$u" ]; then break; fi
    case "$u" in
      *[!A-Za-z0-9_.-]*) say "⚠️ نام کاربری فقط حرف/عدد و _ . - می‌تواند داشته باشد."; continue ;;
    esac
    CFG_ADMIN_USER="$u"
    break
  done
  while true; do
    read_secret pw "رمز عبور جدید (خالی = حفظ رمز فعلی): " \
      || die "ورودی بسته شد؛ لغو شد."
    if [ -z "$pw" ]; then break; fi
    read_secret pw2 "تکرار رمز عبور جدید: " \
      || die "ورودی بسته شد؛ لغو شد."
    if [ "$pw" != "$pw2" ]; then
      say "⚠️ دو رمز یکی نیستند؛ دوباره وارد کنید."
      continue
    fi
    CFG_ADMIN_PASSWORD="$pw"
    PASSWORD_CHANGED=1
    break
  done
  if [ "$CFG_ADMIN_USER" = "$old_user" ] && [ "$PASSWORD_CHANGED" != "1" ]; then
    say "ℹ️ تغییری داده نشد."
    return 0
  fi
  write_env
  run_panel_cli init-admin "$CFG_ADMIN_USER" "$CFG_ADMIN_PASSWORD"
  fix_data_perms
  svc_action restart tizropanel
  if ! verify_services; then
    die "نام کاربری/رمز ذخیره شد ولی سرویس بالا نیامد؛ tizropanel logs را ببینید."
  fi
  write_install_result
  say "✅ نام کاربری و رمز عبور به‌روزرسانی شد."
  say "🌐 آدرس پنل:  $(panel_url)"
  say "👤 نام کاربری: $CFG_ADMIN_USER"
}

do_credentials_menu() {
  local choice=""
  say "👤 هویت مدیر تیزرو"
  say " 1) تغییر دستی نام کاربری و رمز عبور"
  say " 2) بازنشانی تصادفی نام کاربری/رمز عبور"
  say " 3) مشاهده اطلاعات ورود فعلی"
  say " 0) بازگشت"
  read_input choice "انتخاب کنید: " || return 0
  case "$choice" in
    1) do_change_credentials ;;
    2) do_reset_credentials ;;
    3) do_credentials ;;
    0) ;;
    *) say "⚠️ انتخاب نامعتبر است." ;;
  esac
}

apply_panel_network_change() {
  write_env
  svc_action restart tizropanel
  if ! verify_services; then
    die "تغییر ذخیره شد ولی سرویس بالا نیامد؛ tizropanel logs را ببینید."
  fi
  write_install_result
}

do_reset_base_path() {
  need_root
  require_installed
  load_cfg
  local mode="${1:-}" choice="" custom=""
  if [ -z "$mode" ]; then
    say "🛣 مسیر مخفی فعلی: ${CFG_BASE_PATH:-بدون مسیر}"
    say " 1) ساخت مسیر تصادفی تازه"
    say " 2) حذف مسیر مخفی"
    say " 3) تعیین مسیر دلخواه"
    say " 0) بازگشت"
    read_input choice "انتخاب کنید: " || return 0
    case "$choice" in
      1) mode="random" ;;
      2) mode="-" ;;
      3)
        read_input custom "مسیر تازه (فقط حرف/عدد و _ -): " \
          || die "ورودی بسته شد؛ لغو شد."
        mode="$custom"
        ;;
      0) return 0 ;;
      *) say "⚠️ انتخاب نامعتبر است."; return 0 ;;
    esac
  fi
  if [ "$mode" = "random" ]; then
    CFG_BASE_PATH="$(random_base_path)"
  elif [ "$mode" = "-" ] || [ "$mode" = "none" ]; then
    CFG_BASE_PATH=""
  else
    CFG_BASE_PATH="$(normalize_base_path "$mode")" \
      || die "مسیر نامعتبر است (فقط حرف/عدد و _ -): $mode"
  fi
  apply_panel_network_change
  say "✅ مسیر مخفی وب بازنشانی شد."
  say "🌐 آدرس تازه پنل: $(panel_url)"
}

do_change_port() {
  need_root
  require_installed
  load_cfg
  local old_port="$CFG_PORT" port="${1:-}"
  if [ -z "$port" ]; then
    read_input port "پورت تازه پنل (فعلی: $CFG_PORT): " \
      || die "ورودی بسته شد؛ لغو شد."
  fi
  if ! valid_port "$port" || [ "$port" -lt 1024 ]; then
    die "پورت باید عددی بین 1024 تا 65535 باشد: $port"
  fi
  if [ "$port" != "$old_port" ] && port_in_use "$port"; then
    die "پورت $port در حال استفاده است."
  fi
  CFG_PORT="$port"
  if [ "$port" != "$old_port" ]; then
    firewall_allow "$port" tcp
  fi
  apply_panel_network_change
  if [ "$port" != "$old_port" ]; then
    firewall_delete "$old_port" tcp
  fi
  say "✅ پورت پنل تغییر کرد."
  say "🌐 آدرس تازه پنل: $(panel_url)"
}

do_reset_settings() {
  need_root
  require_installed
  load_cfg
  local mode="${1:-}" choice=""
  if [ -z "$mode" ]; then
    say "♻️ بازنشانی تنظیمات تیزرو"
    say "   اینباندها، کلاینت‌ها، نام کاربری، رمز مدیر و 2FA حذف نمی‌شوند."
    say " 1) فقط تنظیمات داخلی پنل به پیش‌فرض برگردد"
    say " 2) تنظیمات داخلی + شبکه (پورت 2087، مسیر تصادفی، SSL خاموش)"
    say " 0) بازگشت"
    read_input choice "انتخاب کنید: " || return 0
    case "$choice" in
      1) mode="panel" ;;
      2) mode="full" ;;
      0) return 0 ;;
      *) say "⚠️ انتخاب نامعتبر است."; return 0 ;;
    esac
  fi
  case "$mode" in panel|full) ;; *)
    die "استفاده: tizropanel reset-settings [panel|full]" ;;
  esac
  if ! confirm_strict "تنظیمات بازنشانی شود؟ (قبلش بکاپ گرفته می‌شود)"; then
    say "لغو شد."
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
    die "تنظیمات بازنشانی شد ولی سرویس بالا نیامد؛ بکاپ: $backup_path"
  fi
  if [ "$mode" = "full" ] && [ "$CFG_PORT" != "$old_port" ]; then
    firewall_allow "$CFG_PORT" tcp
    firewall_delete "$old_port" tcp
  fi
  write_install_result
  say "✅ تنظیمات به پیش‌فرض برگشت. بکاپ قبل از بازنشانی: $backup_path"
  say "🌐 آدرس پنل: $(panel_url)"
  say "👤 نام کاربری: $CFG_ADMIN_USER"
}

do_current_settings() {
  need_root
  require_installed
  load_cfg
  detect_platform
  local db_size="نامشخص" latest_backup="ندارد"
  if [ -f "$(panel_db_file)" ]; then
    db_size="$(du -h "$(panel_db_file)" 2>/dev/null | awk '{print $1}')"
  fi
  latest_backup="$(ls -1t "$BACKUP_DIR"/tizropanel-*.tar.gz 2>/dev/null | head -n 1 || true)"
  if [ -z "$latest_backup" ]; then latest_backup="ندارد"; fi
  say "🧭 تنظیمات فعلی تیزرو"
  say "────────────────────────────────────────"
  say "🖥 سیستم:          ${OS_ID:-نامشخص} ${OS_VERSION:-} (${PKG_MANAGER:-?}/${SVC_MANAGER:-?})"
  say "🌐 آدرس پنل:      $(panel_url)"
  say "👤 نام کاربری:    $CFG_ADMIN_USER"
  say "🔌 پورت پنل:      $CFG_PORT"
  say "🛣 مسیر مخفی:     ${CFG_BASE_PATH:-بدون مسیر}"
  say "🏠 میزبان عمومی:  ${CFG_PUBLIC_HOST:-تشخیص خودکار}"
  if [ -n "$CFG_SSL_CERT" ]; then
    say "🔐 SSL:           فعال ($CFG_SSL_CERT)"
  else
    say "🔓 SSL:           غیرفعال"
  fi
  say "🛰 وضعیت پنل:     $(svc_state_label tizropanel)"
  say "🧠 وضعیت Xray:    $(svc_state_label xray)"
  say "⏰ شروع خودکار:   $(autostart_label)"
  if [ -x "$XRAY_BIN" ]; then
    say "🧠 نسخه هسته:     $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
  fi
  say "🗄 دیتابیس پنل:   $(panel_db_file) ($db_size)"
  say "💾 آخرین بکاپ:    $latest_backup"
  say "📁 پوشه نصب:      $INSTALL_DIR"
  if [ "${1:-}" = "menu" ] || [ "${TIZROPANEL_FROM_MENU:-}" = "1" ]; then
    local choice=""
    say ""
    say " 1) مشاهده اطلاعات ورود"
    say " 2) ساخت بکاپ همین حالا"
    say " 3) وضعیت سرویس‌های جانبی"
    say " 4) انتخاب نسخه Xray"
    say " 0) بازگشت"
    read_input choice "انتخاب کنید: " || return 0
    case "$choice" in
      1) do_credentials ;;
      2) do_backup ;;
      3) sidecars_status ;;
      4) do_xray_version "" ;;
      0) ;;
      *) say "⚠️ انتخاب نامعتبر است." ;;
    esac
  fi
}

do_start() {
  need_root
  require_installed
  svc_action start xray tizropanel
  if verify_services; then
    say "▶️ پنل و هسته روشن شدند."
  else
    die "سرویس‌ها کامل بالا نیامدند؛ tizropanel logs را ببینید."
  fi
}

do_stop() {
  need_root
  require_installed
  svc_action stop tizropanel xray
  say "⏹ پنل و هسته خاموش شدند."
}

do_restart() {
  need_root
  require_installed
  svc_action restart xray
  svc_action restart tizropanel
  if verify_services; then
    say "🔄 پنل و هسته ری‌استارت شدند."
  else
    die "ری‌استارت انجام شد ولی سرویسی بالا نیامد؛ tizropanel logs را ببینید."
  fi
}

do_restart_xray() {
  need_root
  require_installed
  if [ -x "$XRAY_BIN" ] && [ -f "$XRAY_CONFIG" ]; then
    if ! "$XRAY_BIN" run -test -config "$XRAY_CONFIG" >/dev/null 2>&1; then
      err "کانفیگ فعلی Xray معتبر نیست؛ برای جلوگیری از قطعی، ری‌استارت انجام نشد."
      "$XRAY_BIN" run -test -config "$XRAY_CONFIG" || true
      return 1
    fi
  fi
  svc_action restart xray
  sleep 1
  if svc_is_active xray; then
    say "🧠 هسته Xray ری‌استارت شد و در حال اجراست."
  else
    die "هسته Xray بعد از ری‌استارت بالا نیامد؛ tizropanel logs xray را ببینید."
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
        say "⏰ شروع خودکار پنل و هسته فعال شد."
      else
        die "فعال‌سازی شروع خودکار کامل نشد؛ وضعیت سرویس‌ها را بررسی کنید."
      fi
      ;;
    disable|off)
      svc_disable xray tizropanel
      if ! svc_is_enabled xray && ! svc_is_enabled tizropanel; then
        say "⏰ شروع خودکار پنل و هسته غیرفعال شد (سرویس‌های فعلی خاموش نشدند)."
      else
        die "غیرفعال‌سازی شروع خودکار کامل نشد؛ وضعیت سرویس‌ها را بررسی کنید."
      fi
      ;;
    status|"")
      say "⏰ شروع خودکار: $(autostart_label)"
      if svc_is_enabled tizropanel; then say "   پنل: فعال"; else say "   پنل: غیرفعال"; fi
      if svc_is_enabled xray; then say "   Xray: فعال"; else say "   Xray: غیرفعال"; fi
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel autostart [enable|disable|status]" >&2
      return 2
      ;;
  esac
}

do_status() {
  detect_platform
  say "🖥 سیستم: ${OS_ID:-نامشخص} ${OS_VERSION:-} (بسته: ${PKG_MANAGER:-?}، سرویس: ${SVC_MANAGER:-?})"
  if is_installed; then
    load_cfg
    say "🌐 آدرس پنل:  $(panel_url)"
    say "👤 نام کاربری: $CFG_ADMIN_USER"
    say "🛰 پنل: $(svc_state_label tizropanel) · 🧠 Xray: $(svc_state_label xray) · ⏰ شروع خودکار: $(autostart_label)"
    if [ -n "$CFG_SSL_CERT" ]; then
      say "🔐 SSL: فعال ($CFG_SSL_CERT)"
      if command -v openssl >/dev/null 2>&1 && [ -f "$CFG_SSL_CERT" ]; then
        openssl x509 -in "$CFG_SSL_CERT" -noout -issuer -enddate 2>/dev/null || true
      fi
    else
      say "🔓 SSL: غیرفعال (tizropanel ssl)"
    fi
    if [ -f /etc/fail2ban/jail.d/tizropanel.conf ]; then
      say "🛡 fail2ban: jail مربوط به TizroPanel نصب است (tizropanel fail2ban status)"
    fi
    if [ -x "$TUIC_BIN" ]; then say "🧩 tuic-server: نصب است ($TUIC_BIN)"; fi
    if command -v awg >/dev/null 2>&1 || [ -x "$AWG_GO_BIN" ]; then
      say "🧩 AmneziaWG: ابزارها نصب‌اند"
    fi
    if command -v curl >/dev/null 2>&1 && svc_is_active tizropanel; then
      local scheme="http" code=""
      if [ -n "$CFG_SSL_CERT" ]; then scheme="https"; fi
      code="$(curl -k -sS -o /dev/null -w '%{http_code}' --max-time 5 \
        "$scheme://127.0.0.1:$CFG_PORT$CFG_BASE_PATH/" 2>/dev/null || true)"
      if [ -n "$code" ] && [ "$code" != "000" ]; then
        say "🩺 پاسخ محلی پنل: HTTP $code"
      else
        say "⚠️ پنل روی localhost پاسخ نداد."
      fi
    fi
    if [ -x "$XRAY_BIN" ] && [ -f "$XRAY_CONFIG" ]; then
      if "$XRAY_BIN" run -test -config "$XRAY_CONFIG" >/dev/null 2>&1; then
        say "✅ کانفیگ Xray معتبر است."
      else
        say "❌ کانفیگ Xray خطا دارد؛ tizropanel logs xray را ببینید."
      fi
    fi
    say "💽 دیسک: $(df -h "$INSTALL_DIR" 2>/dev/null | awk 'NR==2 {print $3 " از " $2 " (" $5 ")"}')"
    if [ -r /proc/loadavg ]; then
      say "📈 بار سیستم: $(awk '{print $1 " " $2 " " $3}' /proc/loadavg)"
    fi
  else
    say "ℹ️ TizroPanel نصب نیست."
  fi
  if [ -x "$XRAY_BIN" ]; then
    say "🧠 $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
  fi
  if is_installed; then svc_status tizropanel xray; fi
  if [ "${TIZROPANEL_FROM_MENU:-}" = "1" ] && is_installed; then
    local choice=""
    say ""
    say " 1) ساخت بکاپ"
    say " 2) وضعیت سرویس‌های جانبی"
    say " 3) مشاهده تنظیمات فعلی"
    say " 0) بازگشت"
    read_input choice "انتخاب کنید: " || return 0
    case "$choice" in
      1) do_backup ;;
      2) sidecars_status ;;
      3) TIZROPANEL_FROM_MENU=0 do_current_settings ;;
      0) ;;
      *) say "⚠️ انتخاب نامعتبر است." ;;
    esac
  fi
}

do_logs() {
  local mode="${1:-}" choice=""
  if [ -z "$mode" ] && [ "${TIZROPANEL_FROM_MENU:-}" = "1" ]; then
    say "📜 دفتر رویداد تیزرو"
    say " 1) آخرین لاگ پنل و Xray"
    say " 2) دنبال‌کردن زنده لاگ‌ها"
    say " 3) فقط لاگ پنل"
    say " 4) فقط لاگ Xray"
    say " 5) لاگ محدودیت IP / fail2ban"
    say " 0) بازگشت"
    read_input choice "انتخاب کنید: " || return 0
    case "$choice" in
      1) mode="all" ;;
      2) mode="follow" ;;
      3) mode="panel" ;;
      4) mode="xray" ;;
      5) mode="fail2ban" ;;
      0) return 0 ;;
      *) say "⚠️ انتخاب نامعتبر است."; return 0 ;;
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
        say "ℹ️ لاگ محدودیت IP هنوز ساخته نشده است: $FAIL2BAN_LOG"
      fi
      if command -v fail2ban-client >/dev/null 2>&1; then
        fail2ban-client status tizropanel 2>/dev/null || true
      fi
      ;;
    *)
      err "حالت نامعتبر لاگ: $mode"
      say "استفاده: tizropanel logs [all|follow|panel|xray|fail2ban]" >&2
      return 2
      ;;
  esac
}

# ---------- اطلاعات ورود: مشاهده و بازنشانی ----------
do_credentials() {
  need_root
  require_installed
  load_cfg
  say "🌐 آدرس پنل:  $(panel_url)"
  say "👤 نام کاربری: $CFG_ADMIN_USER"
  say "🔑 رمز عبور:   $CFG_ADMIN_PASSWORD"
  if [ -n "$CFG_BASE_PATH" ]; then say "🛣 مسیر پایه:  $CFG_BASE_PATH"; fi
  if [ -n "$CFG_SSL_CERT" ]; then
    say "🔐 SSL: فعال ($CFG_SSL_CERT)"
  else
    say "🔓 SSL: غیرفعال"
  fi
  say "🧩 توکن API:   $CFG_API_TOKEN"
  say "📄 فایل نتیجه: $RESULT_FILE"
  say "ℹ️ اگر رمز را داخل خود پنل عوض کرده‌اید، این مقدار قدیمی است؛ با «tizropanel reset-credentials» رمز تازه بسازید."
}

do_reset_credentials() {
  need_root
  require_installed
  load_cfg
  if confirm "نام کاربری هم تصادفی شود؟ (نه = حفظ $CFG_ADMIN_USER)"; then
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
    die "رمز تازه ذخیره شد ولی سرویس بالا نیامد؛ tizropanel logs را ببینید."
  fi
  write_install_result
  say "✅ اطلاعات ورود تازه ساخته شد:"
  say "🌐 آدرس پنل:  $(panel_url)"
  say "👤 نام کاربری: $CFG_ADMIN_USER"
  say "🔑 رمز عبور:   $CFG_ADMIN_PASSWORD"
  say "📄 در $RESULT_FILE هم ذخیره شد (chmod 600)."
}

# ---------- SSL ----------
# گواهی را به $SSL_DIR کپی می‌کند تا کاربر محدود پنل بتواند بخواند
# (کلید خصوصی Let's Encrypt فقط برای root خواندنی است).
ssl_install_copy() {
  local src_cert="$1" src_key="$2"
  if [ ! -f "$src_cert" ]; then die "فایل گواهی پیدا نشد: $src_cert"; fi
  if [ ! -f "$src_key" ]; then die "فایل کلید خصوصی پیدا نشد: $src_key"; fi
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
    die "تنظیم SSL ذخیره شد ولی سرویس بالا نیامد؛ tizropanel logs را ببینید. (اگر گواهی خراب است: tizropanel ssl disable)"
  fi
  write_install_result
  say "🔐 SSL فعال شد. آدرس پنل: $(panel_url)"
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
    read_input domain "دامنه پنل (باید DNS آن به همین سرور اشاره کند): " \
      || die "ورودی بسته شد؛ لغو شد."
  fi
  case "$domain" in
    ""|*/*|*" "*|*:*) die "دامنه نامعتبر است: $domain" ;;
  esac
  if [ -z "$email" ] && [ -t 0 ]; then
    read_input email "ایمیل برای Let's Encrypt (خالی = بدون ایمیل): " || email=""
  fi
  ensure_packages certbot || die "نصب certbot ناموفق بود."
  if ! command -v certbot >/dev/null 2>&1; then
    die "certbot نصب نشد. روی خانواده RHEL به EPEL نیاز است؛ دستی نصبش کنید و دوباره تلاش کنید."
  fi
  firewall_allow 80 tcp
  say "🔐 گرفتن گواهی برای $domain با certbot (standalone، پورت 80 باید آزاد و DNS درست باشد) ..."
  local args=(certonly --standalone --non-interactive --agree-tos
              --keep-until-expiring -d "$domain")
  if [ -n "$email" ]; then
    args+=(-m "$email")
  else
    args+=(--register-unsafely-without-email)
  fi
  if ! certbot "${args[@]}"; then
    die "certbot ناموفق بود. معمولاً یعنی DNS دامنه به این سرور اشاره نمی‌کند یا پورت 80 اشغال/بسته است."
  fi
  local live="/etc/letsencrypt/live/$domain"
  ssl_install_copy "$live/fullchain.pem" "$live/privkey.pem"
  # بعد از هر تمدید خودکار، نسخه کپی‌شده و سرویس پنل تازه شوند.
  write_letsencrypt_hook "$domain"
  CFG_PUBLIC_HOST="$domain"
  ssl_apply
  say "ℹ️ تمدید خودکار با تایمر/کرون certbot انجام می‌شود و hook بالا پنل را به‌روز می‌کند."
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
    || die "ساخت گواهی self-signed ناموفق بود."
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
  say "⚠️ گواهی self-signed است؛ مرورگر هشدار می‌دهد ولی ترافیک رمزنگاری می‌شود. برای گواهی معتبر دامنه لازم است (tizropanel ssl certbot)."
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
    die "SSL خاموش شد ولی سرویس بالا نیامد؛ tizropanel logs را ببینید."
  fi
  write_install_result
  say "🔓 SSL خاموش شد. آدرس پنل: $(panel_url)"
}

do_ssl() {
  local mode="${1:-}"
  case "$mode" in
    certbot) ssl_certbot "${2:-}" "${3:-}" ;;
    self-signed|selfsigned) ssl_self_signed "${2:-}" ;;
    set)
      need_root; require_installed; load_cfg
      if [ -z "${2:-}" ] || [ -z "${3:-}" ]; then
        die "استفاده: tizropanel ssl set /path/cert.pem /path/key.pem"
      fi
      ssl_install_copy "$2" "$3"
      ssl_apply
      ;;
    disable|off) ssl_disable ;;
    status)
      require_installed; load_cfg
      if [ -n "$CFG_SSL_CERT" ]; then
        say "🔐 SSL فعال است: $CFG_SSL_CERT"
        if command -v openssl >/dev/null 2>&1 && [ -f "$CFG_SSL_CERT" ]; then
          openssl x509 -in "$CFG_SSL_CERT" -noout -subject -enddate 2>/dev/null || true
        fi
      else
        say "🔓 SSL غیرفعال است."
      fi
      say "🌐 آدرس پنل: $(panel_url)"
      ;;
    "")
      need_root; require_installed; load_cfg
      if [ -n "$CFG_SSL_CERT" ]; then
        say "🔐 SSL فعال است: $CFG_SSL_CERT"
      else
        say "🔓 SSL غیرفعال است."
      fi
      say ""
      say "  🔐 گواهی SSL (سرتیفیکت)"
      say "  ──────────────────────────────────────────"
      say "   [ 1 ]  گواهی معتبر با certbot (دامنه لازم است)"
      say "   [ 2 ]  گواهی self-signed (بدون دامنه، هشدار مرورگر)"
      say "   [ 3 ]  استفاده از فایل گواهی موجود"
      say "   [ 4 ]  خاموش‌کردن SSL"
      say "   [ 0 ]  بازگشت"
      say ""
      local choice=""
      read_input choice "  ❯ انتخاب کنید: " || return 0
      case "$choice" in
        1) ssl_certbot "" "" ;;
        2) ssl_self_signed "" ;;
        3)
          local cert="" key=""
          read_input cert "مسیر فایل گواهی (cert/fullchain): " || die "لغو شد."
          read_input key "مسیر فایل کلید خصوصی (key): " || die "لغو شد."
          ssl_install_copy "$cert" "$key"
          ssl_apply
          ;;
        4) ssl_disable ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر SSL: $mode"
      say "استفاده: tizropanel ssl [certbot دامنه ایمیل | self-signed | set cert key | disable | status]" >&2
      return 2
      ;;
  esac
}

# ---------- گواهی Cloudflare ----------
cloudflare_dns_ssl() {
  local domain="${1:-}" email="${2:-}" token="${TIZROPANEL_CLOUDFLARE_API_TOKEN:-}"
  need_root
  require_installed
  load_cfg
  if [ -z "$domain" ]; then
    read_input domain "دامنه پنل روی Cloudflare (مثل panel.example.com): " \
      || die "ورودی بسته شد؛ لغو شد."
  fi
  if ! valid_domain "$domain"; then
    die "دامنه نامعتبر است: $domain"
  fi
  if [ -z "$email" ] && [ -t 0 ]; then
    read_input email "ایمیل Let's Encrypt (خالی = بدون ایمیل): " || email=""
  fi
  if [ -z "$token" ]; then
    say "توکن API کلودفلر باید دسترسی Zone → DNS → Edit روی همین دامنه داشته باشد."
    read_secret token "Cloudflare API Token: " || die "ورودی بسته شد؛ لغو شد."
  fi
  if [ -z "$token" ]; then die "توکن API کلودفلر خالی است."; fi
  ensure_packages certbot certbot-dns-cloudflare \
    || die "نصب certbot یا افزونه Cloudflare ناموفق بود."
  if ! command -v certbot >/dev/null 2>&1; then
    die "certbot نصب نشد؛ روی خانواده RHEL به EPEL نیاز است."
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
  say "☁️ گرفتن گواهی معتبر برای $domain با چالش DNS کلودفلر ..."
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
    die "گرفتن گواهی Cloudflare ناموفق بود؛ توکن، دسترسی DNS و بودن دامنه در همان حساب را بررسی کنید."
  fi
  local live="/etc/letsencrypt/live/$domain"
  ssl_install_copy "$live/fullchain.pem" "$live/privkey.pem"
  write_letsencrypt_hook "$domain"
  CFG_PUBLIC_HOST="$domain"
  ssl_apply
  say "☁️ گواهی Cloudflare فعال شد؛ تمدید خودکار با همان توکن ذخیره‌شده در $cred_file انجام می‌شود."
}

cloudflare_origin_ssl() {
  local cert="${1:-}" key="${2:-}" domain="${3:-}"
  need_root
  require_installed
  load_cfg
  if [ -z "$cert" ]; then
    read_input cert "مسیر گواهی Origin CA کلودفلر: " || die "لغو شد."
  fi
  if [ -z "$key" ]; then
    read_input key "مسیر کلید خصوصی Origin CA: " || die "لغو شد."
  fi
  if [ -z "$domain" ] && [ -t 0 ]; then
    read_input domain "دامنه پنل (خالی = حفظ میزبان فعلی): " || domain=""
  fi
  if [ -n "$domain" ] && ! valid_domain "$domain"; then
    die "دامنه نامعتبر است: $domain"
  fi
  ssl_install_copy "$cert" "$key"
  if [ -n "$domain" ]; then CFG_PUBLIC_HOST="$domain"; fi
  ssl_apply
  say "⚠️ گواهی Origin CA فقط وقتی معتبر دیده می‌شود که رکورد دامنه در Cloudflare روی حالت Proxied باشد و SSL/TLS روی Full (Strict) تنظیم شده باشد."
}

do_cloudflare_ssl() {
  local mode="${1:-}" choice=""
  case "$mode" in
    dns|certbot) cloudflare_dns_ssl "${2:-}" "${3:-}" ;;
    origin) cloudflare_origin_ssl "${2:-}" "${3:-}" "${4:-}" ;;
    status)
      do_ssl status
      if [ -f /root/.secrets/certbot/cloudflare.ini ]; then
        say "☁️ اعتبار تمدید Cloudflare ذخیره شده است (فقط root می‌خواند)."
      else
        say "☁️ اعتبار تمدید Cloudflare ذخیره نشده است."
      fi
      ;;
    "")
      need_root
      require_installed
      load_cfg
      say "☁️ گواهی SSL کلودفلر"
      say " 1) گواهی معتبر Let's Encrypt با DNS کلودفلر (API Token)"
      say " 2) نصب گواهی Origin CA موجود کلودفلر"
      say " 3) وضعیت گواهی و تمدید"
      say " 0) بازگشت"
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) cloudflare_dns_ssl "" "" ;;
        2) cloudflare_origin_ssl "" "" "" ;;
        3) do_cloudflare_ssl status ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel cloudflare-ssl [dns دامنه ایمیل|origin cert key دامنه|status]" >&2
      return 2
      ;;
  esac
}

# ---------- fail2ban (محدودیت IP) ----------
# پنل برای هر تخلف محدودیت IP یک خط در $FAIL2BAN_LOG می‌نویسد، مثل:
#   2026-12-17 01:00:00 IP_LIMIT client=ali ip=1.2.3.4 limit=2
# فیلتر زیر همان خط (و شکل‌های نزدیکش) را می‌گیرد و <HOST> را بن می‌کند.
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
  # اگر پورت بازه‌ای با action پیش‌فرض این توزیع جور نبود، با پورت پنل
  # دوباره امتحان کن تا jail اصلاً بالا بیاید.
  if command -v fail2ban-client >/dev/null 2>&1; then
    if ! fail2ban-client -t >/dev/null 2>&1; then
      say "⚠️ پیکربندی fail2ban با port=$port قبول نشد؛ با پورت پنل ($CFG_PORT) دوباره نوشته می‌شود."
      sed -i "s/^port = .*/port = $CFG_PORT/" /etc/fail2ban/jail.d/tizropanel.conf
      if ! fail2ban-client -t >/dev/null 2>&1; then
        err "پیکربندی fail2ban هنوز خطا دارد:"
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
    err "fail2ban نصب نشد. روی خانواده RHEL به EPEL نیاز است."
    return 1
  fi
  write_fail2ban_config || return 1
  svc_enable fail2ban
  svc_action restart fail2ban || svc_action start fail2ban || true
  sleep 1
  if svc_is_active fail2ban; then
    db_set_settings "fail2ban_enabled=1" "ip_limit_action=fail2ban"
    say "🛡 fail2ban فعال شد؛ jail مربوط به TizroPanel روی $FAIL2BAN_LOG گوش می‌دهد."
    say "   اقدام محدودیت IP در تنظیمات پنل هم روی Fail2ban گذاشته شد."
  else
    err "fail2ban بالا نیامد؛ لاگش را بررسی کنید (journalctl -u fail2ban)."
    return 1
  fi
}

fail2ban_status() {
  if [ ! -f /etc/fail2ban/jail.d/tizropanel.conf ]; then
    say "ℹ️ jail مربوط به TizroPanel نصب نیست. نصب: tizropanel fail2ban install"
    return 0
  fi
  say "🛡 jail: /etc/fail2ban/jail.d/tizropanel.conf"
  say "📄 لاگ: $FAIL2BAN_LOG"
  if command -v fail2ban-client >/dev/null 2>&1; then
    fail2ban-client status tizropanel 2>/dev/null \
      || say "⚠️ fail2ban در حال اجرا نیست یا jail لود نشده (tizropanel fail2ban install)."
  else
    say "⚠️ fail2ban-client پیدا نشد؛ fail2ban نصب نیست."
  fi
  svc_status fail2ban
}

fail2ban_banned() {
  need_root
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    die "fail2ban نصب نیست؛ اول گزینه نصب محدودیت IP را اجرا کنید."
  fi
  fail2ban-client status tizropanel
}

fail2ban_unban() {
  need_root
  local ip="${1:-}"
  if [ -z "$ip" ]; then
    read_input ip "IP برای رفع بن: " || die "ورودی بسته شد؛ لغو شد."
  fi
  case "$ip" in
    ""|*[!0-9A-Fa-f:.]*) die "IP نامعتبر است: $ip" ;;
  esac
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    die "fail2ban نصب نیست."
  fi
  if fail2ban-client set tizropanel unbanip "$ip" >/dev/null 2>&1; then
    say "✅ بن $ip برداشته شد."
  else
    die "رفع بن $ip انجام نشد؛ شاید در فهرست بن نیست یا jail فعال نیست."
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
        say "ℹ️ هنوز تخلف محدودیت IP ثبت نشده است."
      fi
      ;;
    "")
      say "🛡 مدیریت محدودیت IP"
      fail2ban_status
      say " 1) نصب/فعال‌سازی Fail2ban و jail تیزرو‌پنل"
      say " 2) مشاهده IPهای بن‌شده"
      say " 3) رفع بن یک IP"
      say " 4) آخرین تخلف‌های محدودیت IP"
      say " 5) برداشتن jail تیزرو‌پنل"
      say " 0) بازگشت"
      local choice=""
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) install_fail2ban ;;
        2) fail2ban_banned ;;
        3) fail2ban_unban "" ;;
        4) do_fail2ban log ;;
        5) do_fail2ban uninstall ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    uninstall|remove)
      need_root
      remove_fail2ban_config
      db_set_settings "fail2ban_enabled=0" "ip_limit_action=log"
      svc_action restart fail2ban >/dev/null 2>&1 || true
      say "🗑 jail و فیلتر TizroPanel از fail2ban برداشته شدند (خود fail2ban حذف نشد)."
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel fail2ban [install|status|banned|unban IP|log|uninstall]" >&2
      return 2
      ;;
  esac
}

do_ip_limit() {
  do_fail2ban "${1:-}" "${2:-}"
}

# ---------- فایروال ----------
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
  say "🧱 ابزار فایروال: $tool"
  case "$tool" in
    ufw) ufw status verbose || true ;;
    firewalld)
      firewall-cmd --state 2>/dev/null || say "firewalld در حال اجرا نیست."
      firewall-cmd --list-all 2>/dev/null || true
      ;;
    iptables) iptables -S INPUT 2>/dev/null | head -n 80 || true ;;
    nftables) nft list ruleset 2>/dev/null | head -n 100 || true ;;
    none) say "ℹ️ فایروال شناخته‌شده‌ای نصب نیست." ;;
  esac
  say "🔌 پورت‌های در حال گوش‌دادن:"
  if command -v ss >/dev/null 2>&1; then
    ss -tuln 2>/dev/null | head -n 60 || true
  fi
}

firewall_manage_rule() {
  # $1=allow|delete $2=port $3=tcp|udp|both
  local action="$1" port="$2" proto="${3:-tcp}" tool
  if ! valid_port "$port"; then die "پورت نامعتبر است: $port"; fi
  case "$proto" in
    tcp|udp) ;;
    both)
      firewall_manage_rule "$action" "$port" tcp
      firewall_manage_rule "$action" "$port" udp
      return 0
      ;;
    *) die "پروتکل باید tcp، udp یا both باشد: $proto" ;;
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
        die "firewalld در حال اجرا نیست و firewall-offline-cmd هم پیدا نشد."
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
      say "⚠️ قانون iptables موقت است و بعد از ری‌استارت ممکن است پاک شود؛ برای قانون دائمی ufw یا firewalld نصب کنید."
      ;;
    *)
      die "فایروال قابل مدیریتی پیدا نشد؛ اول از همین بخش ufw/firewalld را نصب کنید."
      ;;
  esac
  if [ "$action" = "allow" ]; then
    say "✅ پورت $port/$proto باز شد."
  else
    say "✅ قانون بازبودن پورت $port/$proto برداشته شد."
  fi
}

firewall_install_tool() {
  need_root
  detect_platform
  case "$PKG_MANAGER" in
    apt|pacman|apk) ensure_packages ufw ;;
    dnf|yum) ensure_packages firewalld ;;
    *) die "برای این توزیع نصب خودکار فایروال پشتیبانی نمی‌شود." ;;
  esac
  say "✅ ابزار فایروال نصب شد؛ هنوز خودکار فعال نشده است."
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
  say "⚠️ قبل از فعال‌سازی، پورت SSH ($ssh_port/tcp) و پنل ($CFG_PORT/tcp) باز می‌شوند تا دسترسی قطع نشود."
  if ! confirm_strict "فایروال فعال شود؟"; then
    say "لغو شد."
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
    *) die "فعال‌سازی خودکار این فایروال پشتیبانی نمی‌شود: $tool" ;;
  esac
  say "🧱 فایروال فعال شد."
  firewall_status
}

firewall_disable() {
  need_root
  local tool
  tool="$(firewall_tool)"
  if ! confirm_strict "فایروال غیرفعال شود؟"; then
    say "لغو شد."
    return 0
  fi
  case "$tool" in
    ufw) ufw disable ;;
    firewalld)
      svc_action stop firewalld
      svc_disable firewalld
      ;;
    *) die "غیرفعال‌سازی خودکار این فایروال پشتیبانی نمی‌شود: $tool" ;;
  esac
  say "🧱 فایروال غیرفعال شد."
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
      say "🧱 مدیریت فایروال تیزرو"
      firewall_status
      say " 1) بازکردن پورت پنل (${CFG_PORT}/tcp)"
      say " 2) بازکردن پورت دلخواه"
      say " 3) بستن/حذف قانون پورت دلخواه"
      say " 4) نصب ابزار فایروال مناسب توزیع"
      say " 5) فعال‌کردن فایروال (با حفظ SSH و پنل)"
      say " 6) غیرفعال‌کردن فایروال"
      say " 0) بازگشت"
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) firewall_manage_rule allow "$CFG_PORT" tcp ;;
        2|3)
          read_input port "پورت: " || die "لغو شد."
          read_input proto "پروتکل tcp/udp/both (خالی = tcp): " || proto=""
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
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel firewall [status|allow پورت پروتکل|delete پورت پروتکل|install|enable|disable]" >&2
      return 2
      ;;
  esac
}

# ---------- فورواردینگ SSH ----------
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
    say "ℹ️ OpenSSH Server (sshd) پیدا نشد."
    return 0
  fi
  say "🔀 فورواردینگ SSH"
  say "   پورت SSH: $(ssh_port_detect)"
  say "   AllowTcpForwarding: $(ssh_effective_value allowtcpforwarding)"
  say "   GatewayPorts: $(ssh_effective_value gatewayports)"
  say "   PermitTunnel: $(ssh_effective_value permittunnel)"
  say "   X11Forwarding: $(ssh_effective_value x11forwarding)"
  if command -v ss >/dev/null 2>&1; then
    say "🔌 اتصال‌های فعلی SSH:"
    ss -tnp state established "( sport = :$(ssh_port_detect) )" 2>/dev/null | head -n 30 || true
  fi
}

ssh_write_setting() {
  local key="$1" value="$2" config="/etc/ssh/sshd_config" target=""
  local bin backup=""
  bin="$(sshd_bin)" || die "sshd پیدا نشد."
  if [ ! -f "$config" ]; then die "فایل تنظیمات SSH پیدا نشد: $config"; fi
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
    die "تنظیم SSH معتبر نشد و فایل قبلی برگشت: $backup"
  fi
  say "✅ $key روی $value گذاشته شد. بکاپ: $backup"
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
      die "سرویس ssh/sshd در systemd پیدا نشد."
    fi
  elif [ "$SVC_MANAGER" = "openrc" ]; then
    rc-service sshd reload || rc-service sshd restart
  else
    die "مدیر سرویس پیدا نشد."
  fi
  say "🔀 سرویس SSH بارگذاری مجدد شد."
}

do_ssh_forwarding() {
  local mode="${1:-}" choice=""
  case "$mode" in
    status) ssh_forwarding_status ;;
    enable|on)
      need_root
      say "⚠️ فعال‌کردن فورواردینگ SSH می‌تواند مسیر دورزدن محدودیت‌های شبکه بسازد؛ فقط برای کاربران مطمئن فعال کنید."
      if confirm "فورواردینگ TCP از راه SSH فعال شود؟"; then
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
      say "⚠️ GatewayPorts اجازه می‌دهد پورت فورواردشده روی همه اینترفیس‌ها شنیده شود."
      if confirm_strict "GatewayPorts روی clientspecified گذاشته شود؟"; then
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
      say " 1) فعال‌کردن فورواردینگ TCP"
      say " 2) غیرفعال‌کردن فورواردینگ و GatewayPorts"
      say " 3) فعال‌کردن GatewayPorts (clientspecified)"
      say " 4) غیرفعال‌کردن GatewayPorts"
      say " 5) بارگذاری مجدد سرویس SSH"
      say " 0) بازگشت"
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) do_ssh_forwarding enable ;;
        2) do_ssh_forwarding disable ;;
        3) do_ssh_forwarding gateway-on ;;
        4) do_ssh_forwarding gateway-off ;;
        5) ssh_reload ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel ssh-forwarding [status|enable|disable|gateway-on|gateway-off|reload]" >&2
      return 2
      ;;
  esac
}

# ---------- PostgreSQL اختیاری ----------
# تیزرو‌پنل خودش SQLite دارد؛ این بخش فقط سرور PostgreSQL جدا را برای
# کاربردهای دیگر مدیریت می‌کند و دیتابیس پنل را جابه‌جا نمی‌کند.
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
  say "🐘 PostgreSQL اختیاری (دیتابیس خود تیزرو‌پنل SQLite است)"
  if command -v psql >/dev/null 2>&1; then
    say "   نسخه کلاینت: $(psql --version 2>/dev/null | head -n 1)"
  else
    say "   psql نصب نیست."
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
    say "✅ PostgreSQL نصب و در حال اجراست."
  else
    err "PostgreSQL بالا نیامد؛ لاگ سرویس postgresql را بررسی کنید."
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
    die "PostgreSQL نصب نیست؛ اول tizropanel postgres install را اجرا کنید."
  fi
  if [ -z "$db" ]; then
    read_input db "نام دیتابیس تازه: " || die "لغو شد."
  fi
  if [ -z "$user" ]; then
    read_input user "نام کاربر دیتابیس: " || die "لغو شد."
  fi
  if ! valid_pg_identifier "$db" || ! valid_pg_identifier "$user"; then
    die "نام دیتابیس/کاربر فقط حرف، عدد و _ می‌تواند داشته باشد و نباید با عدد شروع شود."
  fi
  if [ -z "$password" ] && [ -t 0 ]; then
    read_secret password "رمز کاربر دیتابیس (خالی = ساخت تصادفی): " || password=""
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
  say "✅ دیتابیس PostgreSQL ساخته/به‌روز شد: $db (کاربر: $user)"
  say "🔑 اطلاعات اتصال در $cred_file ذخیره شد (chmod 600)."
}

postgres_backup() {
  need_root
  local db="${1:-}" file=""
  if [ -z "$db" ]; then
    read_input db "نام دیتابیس برای بکاپ: " || die "لغو شد."
  fi
  if ! valid_pg_identifier "$db"; then die "نام دیتابیس نامعتبر است: $db"; fi
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  file="$BACKUP_DIR/postgresql-$db-$(date +%Y%m%d-%H%M%S).sql"
  if id postgres >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    if ! runuser -u postgres -- pg_dump "$db" > "$file"; then
      rm -f "$file"
      die "بکاپ PostgreSQL ناموفق بود."
    fi
  elif ! pg_dump "$db" > "$file"; then
    rm -f "$file"
    die "بکاپ PostgreSQL ناموفق بود."
  fi
  chmod 600 "$file"
  say "💾 بکاپ PostgreSQL ساخته شد: $file"
}

do_postgres() {
  local mode="${1:-}" choice=""
  case "$mode" in
    status) postgres_status ;;
    install) postgres_install ;;
    start) need_root; svc_action start postgresql; postgres_status ;;
    stop) need_root; svc_action stop postgresql; say "⏹ PostgreSQL خاموش شد." ;;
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
      say " 1) نصب PostgreSQL"
      say " 2) روشن‌کردن"
      say " 3) خاموش‌کردن"
      say " 4) ری‌استارت"
      say " 5) ساخت دیتابیس و کاربر"
      say " 6) بکاپ یک دیتابیس"
      say " 7) فهرست دیتابیس‌ها"
      say " 0) بازگشت"
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) postgres_install ;;
        2) do_postgres start ;;
        3) do_postgres stop ;;
        4) do_postgres restart ;;
        5) postgres_create "" "" ;;
        6) postgres_backup "" ;;
        7) do_postgres list ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel postgres [status|install|start|stop|restart|create db user|backup db|list]" >&2
      return 2
      ;;
  esac
}

# ---------- BBR و تست سرعت ----------
bbr_status() {
  say "🚀 کنترل ازدحام TCP"
  say "   الگوریتم فعلی: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || printf 'نامشخص')"
  say "   صف پیش‌فرض: $(sysctl -n net.core.default_qdisc 2>/dev/null || printf 'نامشخص')"
  say "   الگوریتم‌های موجود: $(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || printf 'نامشخص')"
  if [ -f /etc/sysctl.d/60-tizropanel-bbr.conf ]; then
    say "   تنظیم دائمی تیزرو‌پنل: /etc/sysctl.d/60-tizropanel-bbr.conf"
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
        say "✅ BBR فعال شد و بعد از ری‌استارت هم می‌ماند."
      else
        err "BBR روی این کرنل/کانتینر فعال نشد؛ فایل تنظیم ذخیره شد ولی الگوریتم فعلی عوض نشده است."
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
      say "ℹ️ تنظیم دائمی BBR برداشته شد و الگوریتم فعلی روی cubic گذاشته شد."
      bbr_status
      ;;
    "")
      bbr_status
      say " 1) فعال‌کردن BBR"
      say " 2) غیرفعال‌کردن BBR"
      say " 0) بازگشت"
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) do_bbr enable ;;
        2) do_bbr disable ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel bbr [status|enable|disable]" >&2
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
    *) die "Speedtest رسمی Ookla برای معماری $(uname -m) در این نصب‌کننده پشتیبانی نمی‌شود." ;;
  esac
  url="${TIZROPANEL_SPEEDTEST_URL:-https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-${arch}.tgz}"
  say "⬇️ دانلود Speedtest رسمی Ookla از $url ..."
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  curl -fL --retry 3 --connect-timeout 15 -o "$tmp/speedtest.tgz" "$url" \
    || die "دانلود Speedtest ناموفق بود."
  tar -xzf "$tmp/speedtest.tgz" -C "$tmp" \
    || die "بازکردن بسته Speedtest ناموفق بود."
  if [ ! -f "$tmp/speedtest" ]; then
    die "باینری speedtest داخل بسته پیدا نشد."
  fi
  chmod +x "$tmp/speedtest"
  "$tmp/speedtest" --version >/dev/null 2>&1 \
    || die "باینری Speedtest روی این سرور اجرا نمی‌شود."
  install -m 755 "$tmp/speedtest" /usr/local/bin/speedtest
  say "✅ Speedtest نصب شد: $(/usr/local/bin/speedtest --version 2>/dev/null | head -n 1)"
}

do_speedtest() {
  local mode="${1:-}" choice=""
  case "$mode" in
    install) speedtest_install ;;
    run|"")
      if [ -z "$mode" ] && [ "${TIZROPANEL_FROM_MENU:-}" = "1" ]; then
        say "⚡ تست سرعت سرور (Ookla)"
        if command -v speedtest >/dev/null 2>&1; then
          say "   نصب است: $(speedtest --version 2>/dev/null | head -n 1)"
        else
          say "   Speedtest رسمی هنوز نصب نیست."
        fi
        say " 1) اجرای تست سرعت"
        say " 2) نصب/به‌روزرسانی Speedtest رسمی"
        say " 0) بازگشت"
        read_input choice "انتخاب کنید: " || return 0
        case "$choice" in
          1) ;;
          2) speedtest_install; return 0 ;;
          0) return 0 ;;
          *) say "⚠️ انتخاب نامعتبر است."; return 0 ;;
        esac
      fi
      need_root
      if ! command -v speedtest >/dev/null 2>&1; then
        if confirm "Speedtest رسمی Ookla نصب شود؟"; then
          speedtest_install
        else
          say "لغو شد."
          return 0
        fi
      fi
      say "⚡ اجرای تست سرعت؛ ممکن است کمی طول بکشد ..."
      speedtest --accept-license --accept-gdpr
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel speedtest [run|install]" >&2
      return 2
      ;;
  esac
}

# ---------- فایل‌های geo ----------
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
    say "⬇️ دانلود $name ..."
    if ! curl -fL --retry 3 --connect-timeout 15 -o "$tmp/$name" "$url"; then
      err "دانلود $name ناموفق بود: $url"
      return 1
    fi
    local size
    size="$(wc -c < "$tmp/$name" | tr -d ' ')"
    if [ "$size" -lt 10240 ]; then
      err "فایل $name مشکوک است (فقط $size بایت)؛ جایگزین نشد."
      return 1
    fi
    if [ -f "$XRAY_SHARE_DIR/$name" ]; then
      cp -a "$XRAY_SHARE_DIR/$name" "$XRAY_SHARE_DIR/$name.bak"
    fi
    install -m 644 "$tmp/$name" "$XRAY_SHARE_DIR/$name"
    say "✅ $name به‌روز شد ($size بایت)."
  done
  if is_installed && svc_is_active xray; then
    svc_action restart xray || true
    say "🔄 Xray ری‌استارت شد تا فایل‌های geo تازه را بخواند."
  fi
}

do_geo() {
  update_geo_files
}

# ---------- انتخاب نسخه Xray ----------
do_xray_version() {
  need_root
  ensure_packages || return 1
  if [ -x "$XRAY_BIN" ]; then
    say "🧠 نسخه فعلی: $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
  else
    say "ℹ️ Xray هنوز نصب نیست."
  fi
  local version="${1:-}"
  if [ -z "$version" ]; then
    say "آخرین نسخه‌ها:"
    curl -fsSL --max-time 15 \
      "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=10" 2>/dev/null \
      | grep -o '"tag_name": *"[^"]*"' | cut -d'"' -f4 \
      | sed 's/^/  /' || say "  (فهرست نسخه‌ها گرفته نشد)"
    read_input version "نسخه موردنظر (خالی = آخرین، q = لغو): " || return 0
    case "$version" in q|Q) say "لغو شد."; return 0 ;; esac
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
      say "✅ Xray به نسخه درخواستی رفت و سرویس‌ها سالم‌اند."
    else
      err "Xray عوض شد ولی سرویسی بالا نیامد."
      if [ -f "$XRAY_BIN.bak" ]; then
        say "↩️ برگرداندن باینری قبلی Xray ..."
        install -m 755 "$XRAY_BIN.bak" "$XRAY_BIN"
        svc_action restart xray || true
      fi
      return 1
    fi
  fi
}

# ---------- سرویس‌های جانبی: TUIC و AmneziaWG ----------
install_tuic() {
  need_root
  ensure_packages || return 1
  create_user_and_dirs
  detect_arch
  local gh_arch=""
  case "$(uname -m)" in
    x86_64|amd64) gh_arch="x86_64" ;;
    aarch64|arm64) gh_arch="aarch64" ;;
    *) err "tuic-server برای معماری $(uname -m) باینری رسمی ندارد."; return 1 ;;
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
    err "باینری tuic-server از گیت‌هاب پیدا نشد (محدودیت نرخ API یا شبکه؟). نسخه را با TIZROPANEL_TUIC_VERSION مشخص کنید."
    return 1
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("$tmp")
  say "⬇️ دانلود tuic-server از $url ..."
  curl -fL --retry 3 --connect-timeout 15 -o "$tmp/tuic-server" "$url" \
    || { err "دانلود tuic-server ناموفق بود."; return 1; }
  verify_sha256 "$tmp/tuic-server" "${url}.sha256" "${TIZROPANEL_TUIC_SHA256:-}"
  chmod +x "$tmp/tuic-server"
  if ! "$tmp/tuic-server" --help >/dev/null 2>&1 && ! "$tmp/tuic-server" -h >/dev/null 2>&1; then
    err "باینری tuic-server دانلودشده روی این سرور اجرا نمی‌شود."
    return 1
  fi
  install -m 755 "$tmp/tuic-server" "$TUIC_BIN"
  mkdir -p "$TUIC_DIR"
  local port="${TIZROPANEL_TUIC_PORT:-8443}"
  if ! valid_port "$port"; then err "TIZROPANEL_TUIC_PORT نامعتبر است: $port"; return 1; fi
  if [ ! -f "$TUIC_DIR/config.json" ]; then
    # کانفیگ آماده با uuid/رمز تصادفی و گواهی self-signed؛ همین مقادیر
    # باید در اینباند TUIC پنل هم وارد شوند.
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
      || { err "ساخت گواهی TUIC ناموفق بود."; return 1; }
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
    say "🧩 کانفیگ TUIC ساخته شد: پورت $port/udp ، uuid=$uuid"
    say "   رمز و جزئیات در $TUIC_DIR/tizropanel-tuic.env است؛ در اینباند TUIC پنل همین uuid/رمز/پورت را وارد کنید."
  else
    say "ℹ️ کانفیگ موجود $TUIC_DIR/config.json حفظ شد."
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
    say "✅ tuic-server در حال اجراست (پورت $port/udp)."
    if is_installed; then load_cfg; write_install_result; fi
  else
    err "tuic-server بالا نیامد؛ لاگ: journalctl -u tuic-server"
    return 1
  fi
}

install_amneziawg() {
  need_root
  ensure_packages || return 1
  if command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1; then
    say "✅ amneziawg-tools از قبل نصب است: $(command -v awg)"
    return 0
  fi
  say "📦 تلاش برای نصب amneziawg-tools از مخزن توزیع ..."
  if pkg_install amneziawg-tools && command -v awg >/dev/null 2>&1; then
    say "✅ amneziawg-tools نصب شد."
    say "ℹ️ برای کارکرد واقعی، ماژول کرنل AmneziaWG (یا DKMS) هم لازم است؛ ابزارها به‌تنهایی تونل نمی‌سازند."
    return 0
  fi
  say "⚠️ amneziawg-tools در مخزن پیش‌فرض این توزیع نیست."
  # جایگزین فضای کاربر: amneziawg-go (بدون ماژول کرنل کار می‌کند، ولی
  # awg/awg-quick نیست و پنل باید خودش اینترفیس را مدیریت کند).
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
      say "⬇️ دانلود amneziawg-go (پیاده‌سازی فضای کاربر) از $url ..."
      if curl -fL --retry 3 --connect-timeout 15 -o "$tmp/amneziawg-go" "$url"; then
        case "$url" in
          *.tar.gz|*.tgz) tar -xzf "$tmp/amneziawg-go" -C "$tmp" 2>/dev/null || true ;;
          *.zip) unzip -o -q "$tmp/amneziawg-go" -d "$tmp" 2>/dev/null || true ;;
        esac
        local bin=""
        bin="$(find "$tmp" -maxdepth 2 -type f -name 'amneziawg-go*' ! -name '*.tar.gz' ! -name '*.zip' | head -n 1)"
        if [ -n "$bin" ]; then
          install -m 755 "$bin" "$AWG_GO_BIN"
          say "✅ amneziawg-go در $AWG_GO_BIN نصب شد."
          say "ℹ️ این awg/awg-quick نیست؛ برای ابزار رسمی مخزن Amnezia را اضافه کنید (Ubuntu: ppa:amnezia/ppa ، Fedora: COPR مربوطه ، Arch: AUR) و ماژول کرنل/DKMS را هم نصب کنید."
          return 0
        fi
      fi
      err "دانلود/بازکردن amneziawg-go ناموفق بود."
    fi
  fi
  err "نصب AmneziaWG کامل نشد. راه رسمی: افزودن مخزن Amnezia (Ubuntu: ppa:amnezia/ppa ، Fedora/RHEL: COPR ، Arch: AUR بسته amneziawg-tools) + ماژول کرنل یا DKMS، بعد دوباره: tizropanel sidecars amneziawg"
  return 1
}

sidecars_status() {
  if [ -x "$TUIC_BIN" ]; then
    say "🧩 tuic-server: $TUIC_BIN"
    if [ -f "$TUIC_DIR/tizropanel-tuic.env" ]; then
      say "   پورت: $(env_get TIZROPANEL_TUIC_PORT "$TUIC_DIR/tizropanel-tuic.env")/udp ، uuid: $(env_get TIZROPANEL_TUIC_UUID "$TUIC_DIR/tizropanel-tuic.env")"
    fi
    svc_status tuic-server
  else
    say "ℹ️ tuic-server نصب نیست (tizropanel sidecars tuic)."
  fi
  if command -v awg >/dev/null 2>&1; then
    say "🧩 amneziawg-tools: $(command -v awg)"
  elif [ -x "$AWG_GO_BIN" ]; then
    say "🧩 amneziawg-go: $AWG_GO_BIN (ابزار رسمی awg نصب نیست)"
  else
    say "ℹ️ AmneziaWG نصب نیست (tizropanel sidecars amneziawg)."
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
      say " 1) نصب tuic-server"
      say " 2) نصب AmneziaWG (ابزارها)"
      say " 3) نصب هر دو"
      say " 4) وضعیت"
      say " 0) بازگشت"
      local choice=""
      read_input choice "انتخاب کنید: " || return 0
      case "$choice" in
        1) install_tuic ;;
        2) install_amneziawg ;;
        3) do_sidecars all ;;
        4) sidecars_status ;;
        0) ;;
        *) say "⚠️ انتخاب نامعتبر است." ;;
      esac
      ;;
    *)
      err "حالت نامعتبر: $mode"
      say "استفاده: tizropanel sidecars [tuic|amneziawg|all|status]" >&2
      return 2
      ;;
  esac
}

usage() {
  cat <<'EOF'
TizroPanel — پنل مدیریت Xray

استفاده:
  tizropanel [دستور]        بدون دستور = منوی تعاملی 0 تا 28
  sudo bash install.sh [دستور]

دستورها:
  install          نصب / تعمیر نصب موجود (داده حفظ می‌شود)
  update           به‌روزرسانی پایدار پنل و Xray (قبلش بکاپ)
  update-dev [شاخه]
                   به‌روزرسانی از کانال توسعه (پیش‌فرض: dev)
  update-menu      تازه‌سازی خود منوی مدیریت و دستور tizropanel
  legacy [برچسب]   نصب نسخه قدیمی‌تر پنل یا انتخاب نسخه Xray
  uninstall        حذف پنل (درباره نگه‌داشتن داده سؤال می‌شود)
  credentials-menu تغییر/بازنشانی/مشاهده اطلاعات ورود مدیر
  change-credentials
                   تغییر دستی نام کاربری و رمز عبور مدیر
  reset-credentials
                   ساخت نام کاربری/رمز تصادفی تازه
  reset-base-path [random|-|مسیر]
                   بازنشانی مسیر مخفی وب
  reset-settings [panel|full]
                   بازنشانی تنظیمات پنل (داده و مدیر حفظ می‌شوند)
  change-port [پورت]
                   تغییر پورت پنل
  current-settings مشاهده تنظیمات فعلی و میانبر بکاپ/جانبی/Xray
  change           تغییر یکجای پورت/نام کاربری/رمز/مسیر پایه
  start / stop     روشن / خاموش‌کردن پنل و Xray
  restart          ری‌استارت پنل و Xray
  restart-xray     ری‌استارت فقط هسته Xray
  status           وضعیت و سلامت پنل، هسته، SSL و کانفیگ
  logs [all|follow|panel|xray|fail2ban]
                   مدیریت و مشاهده لاگ‌ها
  autostart [enable|disable|status]
                   شروع خودکار پنل و Xray
  ssl              گواهی SSL: ssl [certbot دامنه ایمیل|self-signed|set cert key|disable|status]
  cloudflare-ssl   گواهی Cloudflare: [dns دامنه ایمیل|origin cert key دامنه|status]
  ip-limit         محدودیت IP: [install|status|banned|unban IP|log|uninstall]
  fail2ban         نام دیگر دستور ip-limit
  firewall         فایروال: [status|allow پورت پروتکل|delete پورت پروتکل|install|enable|disable]
  ssh-forwarding   فورواردینگ SSH: [status|enable|disable|gateway-on|gateway-off|reload]
  postgres         PostgreSQL اختیاری: [status|install|start|stop|restart|create db user|backup db|list]
  bbr              BBR: [status|enable|disable]
  geo              به‌روزرسانی geoip.dat و geosite.dat
  speedtest        تست سرعت Ookla: [run|install]
  backup           بکاپ داده و تنظیمات در /root/tizropanel-backups
  credentials      مشاهده اطلاعات ورود
  xray-version [نسخه]
                   انتخاب نسخه Xray
  sidecars         سرویس‌های جانبی: [tuic|amneziawg|all|status]
  help             همین راهنما

متغیرهای محیطی نصب غیرتعاملی:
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
  # اکشن منو در پروسه جدا اجرا می‌شود تا set -e داخل آن درست کار کند و
  # خطایش منو را نبندد. وقتی اسکریپت از pipe اجرا شده فایلی در کار نیست
  # و اکشن همان‌جا اجرا می‌شود.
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
      err "دستور نامعتبر: $cmd"
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
