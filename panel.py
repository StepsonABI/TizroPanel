#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TizroPanel - standalone Xray panel (stdlib only, Python 3.8+).

Environment:
  TIZROPANEL_HOST            bind host            (default 0.0.0.0)
  TIZROPANEL_PORT            bind port            (default 2087)
  TIZROPANEL_DATA_DIR        data directory       (default ./data)
  TIZROPANEL_XRAY_BIN        xray binary          (default xray)
  TIZROPANEL_XRAY_CONFIG     generated config     (default <data>/xray.json)
  TIZROPANEL_ADMIN_USER      initial admin user   (only used before admin exists)
  TIZROPANEL_ADMIN_PASSWORD  initial admin pass   (stored PBKDF2-hashed)
  TIZROPANEL_SECRET          session signing secret (optional; generated+persisted)
  TIZROPANEL_PUBLIC_HOST     public host for share links (optional)
  TIZROPANEL_API_TOKEN       bearer API token     (optional)
  TIZROPANEL_XRAY_SERVICE    systemd unit to restart (default xray;
                         empty or "none" disables restart)
  TIZROPANEL_STATS_INTERVAL  traffic poll seconds (default 60, 0 disables)
  TIZROPANEL_BASE_PATH       secret panel path prefix (e.g. /my-panel)
  TIZROPANEL_SSL_CERT/KEY    serve panel over HTTPS directly
  TIZROPANEL_ACCESS_LOG      1 = log every HTTP request (default: errors only,
                         so journald is not flooded on small servers)

CLI:
  panel.py serve
  panel.py init-admin USER PASS
  panel.py gen-config
  panel.py hash-password PASS

Known limitation (Shadowsocks): legacy Shadowsocks in Xray is single-user,
so for a shadowsocks inbound the first enabled client's password is used as
the inbound password and other clients on that inbound share it. Multi-user
SS-2022 would need a server password + per-user keys; that is intentionally
not used here so the generated config stays valid legacy SS. The UI notes
this too. Client names are globally unique so Xray user stats
(user>>>NAME>>>traffic>>>...) map unambiguously to one client.
"""
import argparse
import base64
import csv
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import smtplib
import datetime as datetime_mod
from email.message import EmailMessage
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
import io
import ipaddress
import platform
import socket
import ssl as ssl_mod
import uuid as uuid_mod
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote, unquote

PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "wireguard",
             "amneziawg", "tuic", "hysteria", "hysteria2", "socks",
             "mixed", "http", "dokodemo-door", "tunnel", "tun", "mtproto")
SIDECAR_PROTOCOLS = ("amneziawg", "tuic")
NETWORKS = ("tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp",
            "mkcp", "kcp", "hysteria")
SECURITIES = ("none", "tls", "reality", "xtls")
FLOWS = ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")
SS_METHODS = ("aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
              "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
              "2022-blake3-aes-256-gcm",
              "2022-blake3-chacha20-poly1305", "none", "plain")
# Protocols whose clients are credential rows in the clients table.
CLIENT_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks",
                    "wireguard", "amneziawg", "tuic", "hysteria",
                    "hysteria2", "socks", "mixed", "http", "mtproto")
SETTING_DEFAULTS = {
    "panel_title": "TizroPanel", "page_size": "50", "theme": "dark",
    "language": "fa", "sub_title": "TizroPanel",
    "sub_update_interval": "12", "sub_support_url": "",
    "sub_announce": "", "sub_routing": "", "sub_enable": "1",
    "sub_show_info": "1", "traffic_reset_day": "0",
    "expire_warning_days": "3", "log_level": "warning",
    "access_log": "", "error_log": "", "xray_template_json": "",
    "routing_basic_json": "",
    "tg_bot_token": "", "tg_chat_id": "", "tg_notify": "0",
    "discord_webhook": "", "ip_limit_action": "log",
    "session_ttl_hours": "168", "remark_template": "{remark}-{name}",
    "totp_enabled": "0", "webhook_url": "",
    "auto_backup_hours": "0", "auto_backup_keep": "7",
    "alert_disk_percent": "90", "alert_expiry_days": "3",
    "alert_usage_percent": "90",
    "trusted_ips": "", "fail2ban_enabled": "0",
    "tg_bot_enabled": "0", "tg_admin_ids": "",
    "sub_template_html": "", "sub_dummy_info": "0",
    "sub_month_end_expiry": "0", "sub_dns": "1.1.1.1,8.8.8.8",
    "sub_routing_preset": "", "node_sync": "0",
    "tunnel_health_enabled": "0",
    "tunnel_health_url": "https://www.cloudflare.com/cdn-cgi/trace",
    "tunnel_health_proxy": "", "tunnel_health_failures": "3",
    "geoip_url": "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
    "geosite_url": "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
    "mtproto_adtag": "", "hwid_enabled": "1",
    # Command-deck settings (original TizroPanel grouping/design).
    "panel_listen_ip": "", "panel_listen_domain": "",
    "panel_listen_port": "", "panel_uri_path": "",
    "session_duration_minutes": "10080",
    "public_ip_refresh_minutes": "5", "detect_public_ipv6": "1",
    "public_ipv4_override": "", "public_ipv6_override": "",
    "trusted_proxy_cidrs": "127.0.0.1/32,::1/128",
    "reality_scan_candidates": (
        "www.cloudflare.com:443,www.microsoft.com:443,"
        "www.amazon.com:443,www.samsung.com:443,www.nvidia.com:443,"
        "www.amd.com:443,www.intel.com:443,www.sony.com:443"),
    "ip_limit_allowlist": "",
    "notify_enabled": "1", "notify_events": "login,expiry,usage,disk,backup,certificate",
    "notify_parse_mode": "",
    "discord_username": "TizroPanel", "discord_avatar_url": "",
    "webhook_secret": "", "email_notify_enabled": "0",
    "smtp_host": "", "smtp_port": "587", "smtp_username": "",
    "smtp_password": "", "smtp_from": "", "smtp_to": "",
    "smtp_tls": "starttls",
    "panel_ssl_enabled": "", "panel_cert_path": "",
    "panel_key_path": "", "panel_cert_domain": "",
    "acme_email": "", "acme_auto_renew": "1",
    "cert_renew_days": "30", "panel_tls_min_version": "1.2",
    "panel_hsts": "0",
    "external_traffic_enabled": "0", "external_traffic_name": "",
    "external_traffic_url": "", "external_traffic_token": "",
    "external_traffic_allow_private": "0",
    "external_traffic_interval_minutes": "60",
    "external_traffic_reset_day": "1",
    "external_traffic_quota_gb": "0",
    "external_traffic_up": "0", "external_traffic_down": "0",
    "panel_timezone": "Asia/Tehran", "date_format": "YYYY/MM/DD",
    "time_format": "24h", "week_start": "saturday",
    "ntp_server": "pool.ntp.org",
    "ldap_enabled": "0", "ldap_host": "", "ldap_port": "389",
    "ldap_security": "starttls", "ldap_bind_dn": "",
    "ldap_bind_password": "", "ldap_base_dn": "",
    "ldap_user_filter": "(uid={username})",
    "ldap_username_attribute": "uid", "ldap_admin_group_dn": "",
    "ldap_group_member_attribute": "member",
    "ldap_timeout_seconds": "8", "ldap_allow_local_fallback": "1",
    "ldap_verify_tls": "1",
}
API_PORT = 10085
SESSION_TTL = 7 * 24 * 3600
PBKDF2_ITERATIONS = 200000
MAX_BODY = 1024 * 1024


# --------------------------------------------------------------------------
# Password hashing (PBKDF2-HMAC-SHA256)
# --------------------------------------------------------------------------
def hash_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                             PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"))


def verify_password(password, stored):
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                                 int(iters))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def totp_new_secret():
    """New base32 TOTP secret (RFC 6238, SHA-1, 30s, 6 digits)."""
    return base64.b32encode(secrets.token_bytes(20)).decode(
        "ascii").rstrip("=")


def totp_code(secret, ts=None, digits=6):
    if ts is None:
        ts = int(time.time())
    padded = secret.upper() + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded)
    counter = int(ts) // 30
    digest = hmac.new(key, counter.to_bytes(8, "big"),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (int.from_bytes(digest[offset:offset + 4], "big")
             & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


def verify_totp(secret, code, ts=None):
    code = str(code or "").strip().replace(" ", "")
    if not secret or not code.isdigit():
        return False
    if ts is None:
        ts = int(time.time())
    return any(hmac.compare_digest(totp_code(secret, ts + delta), code)
               for delta in (-30, 0, 30))


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
class Config(object):
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.host = env.get("TIZROPANEL_HOST") or "0.0.0.0"
        try:
            self.port = int(env.get("TIZROPANEL_PORT") or 2087)
        except ValueError:
            self.port = 2087
        self.data_dir = env.get("TIZROPANEL_DATA_DIR") or "./data"
        self.xray_bin = env.get("TIZROPANEL_XRAY_BIN") or "xray"
        self.xray_config = env.get("TIZROPANEL_XRAY_CONFIG") or os.path.join(
            self.data_dir, "xray.json")
        self.admin_user = env.get("TIZROPANEL_ADMIN_USER") or ""
        self.admin_password = env.get("TIZROPANEL_ADMIN_PASSWORD") or ""
        self.secret = env.get("TIZROPANEL_SECRET") or ""
        self.public_host = env.get("TIZROPANEL_PUBLIC_HOST") or ""
        self.api_token = env.get("TIZROPANEL_API_TOKEN") or ""
        svc = env.get("TIZROPANEL_XRAY_SERVICE")
        self.xray_service = "xray" if svc is None else svc.strip()
        base = (env.get("TIZROPANEL_BASE_PATH") or "").strip().strip("/")
        self.base_path = ("/" + base) if base else ""
        self.ssl_cert = env.get("TIZROPANEL_SSL_CERT") or ""
        self.ssl_key = env.get("TIZROPANEL_SSL_KEY") or ""
        self.listen_domain = (env.get("TIZROPANEL_LISTEN_DOMAIN") or "").strip().lower()
        try:
            self.stats_interval = int(env.get("TIZROPANEL_STATS_INTERVAL")
                                      if env.get("TIZROPANEL_STATS_INTERVAL")
                                      not in (None, "") else 60)
        except ValueError:
            self.stats_interval = 60
        self.access_log = str(env.get("TIZROPANEL_ACCESS_LOG") or "").strip(
        ).lower() in ("1", "true", "yes", "on")

    @property
    def db_path(self):
        return os.path.join(self.data_dir, "panel.db")

    @property
    def restart_enabled(self):
        return self.xray_service.lower() not in ("", "none", "off", "false")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status = status
        self.message = message


def _int(value, field, default=0, minimum=None, maximum=None):
    if value is None or value == "":
        value = default
    try:
        if isinstance(value, bool):
            raise ValueError()
        value = int(value)
    except (TypeError, ValueError):
        raise ApiError(400, "%s must be an integer" % field)
    if minimum is not None and value < minimum:
        raise ApiError(400, "%s must be >= %d" % (field, minimum))
    if maximum is not None and value > maximum:
        raise ApiError(400, "%s must be <= %d" % (field, maximum))
    return value


def _bool(value, default=True):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _str(value, default=""):
    if value is None:
        return default
    return str(value).strip()


def _header_safe(value):
    return str(value or "").replace("\r", " ").replace("\n", " ").strip()


def _split_list(value):
    """Accept list or comma/space separated string -> list of strings."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [p for p in re.split(r"[,\s]+", str(value).strip()) if p]


def _json_obj(value, field):
    """Accept dict or JSON string -> dict ({} when empty)."""
    if value is None or value == "":
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except ValueError:
            raise ApiError(400, "%s must be valid JSON" % field)
        if not isinstance(data, dict):
            raise ApiError(400, "%s must be a JSON object" % field)
        return data
    raise ApiError(400, "%s must be a JSON object" % field)


def _json_list(value, field):
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except ValueError:
            raise ApiError(400, "%s must be valid JSON" % field)
        if not isinstance(data, list):
            raise ApiError(400, "%s must be a JSON array" % field)
        return data
    raise ApiError(400, "%s must be a JSON array" % field)


def _deep_merge(base, extra):
    out = dict(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def x25519_keypair():
    """Generate an X25519 keypair (pure Python, RFC 7748).
    Returns (private_b64url, public_b64url) as Reality expects."""
    p_ = 2 ** 255 - 19
    a24 = 121665

    def clamp(k):
        b = bytearray(k)
        b[0] &= 248
        b[31] &= 127
        b[31] |= 64
        return int.from_bytes(bytes(b), "little")

    def ladder(scalar, u=9):
        x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
        for t in range(254, -1, -1):
            bit = (scalar >> t) & 1
            swap ^= bit
            if swap:
                x2, x3 = x3, x2
                z2, z3 = z3, z2
            swap = bit
            a = (x2 + z2) % p_
            aa = a * a % p_
            b = (x2 - z2) % p_
            bb = b * b % p_
            e = (aa - bb) % p_
            c = (x3 + z3) % p_
            d = (x3 - z3) % p_
            da = d * a % p_
            cb = c * b % p_
            x3 = (da + cb) ** 2 % p_
            z3 = x1 * (da - cb) ** 2 % p_
            x2 = aa * bb % p_
            z2 = e * (aa + a24 * e) % p_
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        return (x2 * pow(z2, p_ - 2, p_)) % p_

    priv_raw = secrets.token_bytes(32)
    scalar = clamp(priv_raw)
    pub = ladder(scalar).to_bytes(32, "little")
    enc = lambda b: base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")
    # Reality private key is the clamped scalar bytes, base64url.
    return enc(scalar.to_bytes(32, "little")), enc(pub)


def wireguard_keypair():
    priv, pub = x25519_keypair()
    pad = lambda v: base64.b64encode(
        base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))).decode("ascii")
    return pad(priv), pad(pub)


SETTING_SECRET_KEYS = ("webhook_secret", "smtp_password",
                       "external_traffic_token", "ldap_bind_password",
                       "tg_bot_token", "discord_webhook", "webhook_url")
NOTIFY_EVENT_KEYS = ("login", "expiry", "usage", "disk", "backup",
                     "certificate", "external_traffic", "system")


def _valid_hostname(value, field="domain", allow_wildcard=False):
    value = _str(value).lower().rstrip(".")
    if not value:
        return ""
    check = value[2:] if allow_wildcard and value.startswith("*.") else value
    if len(check) > 253 or not re.match(
            r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", check):
        raise ApiError(400, "%s is not a valid domain" % field)
    return value


def _valid_ip(value, field, version=None):
    value = _str(value).strip("[]")
    if not value:
        return ""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ApiError(400, "%s is not a valid IP address" % field)
    if version and ip.version != version:
        raise ApiError(400, "%s must be IPv%d" % (field, version))
    return str(ip)


def _valid_cidr_list(value, field):
    items = _split_list(value)
    out = []
    for item in items:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ApiError(400, "%s contains an invalid IP/CIDR: %s"
                           % (field, item))
        out.append(str(network))
    return ",".join(out)


def _ip_in_cidrs(ip, cidrs):
    try:
        address = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    for item in _split_list(cidrs):
        try:
            if address in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def _valid_uri_path(value):
    value = _str(value)
    if value in ("", "/"):
        return ""
    if any(c in value for c in " \t\r\n?#\\") or ".." in value.split("/"):
        raise ApiError(400, "panel_uri_path contains invalid characters")
    if not re.match(r"^/?[A-Za-z0-9._~!$&'()*+,;=:@%/-]+/?$", value):
        raise ApiError(400, "panel_uri_path contains invalid characters")
    return "/" + value.strip("/")


def _valid_url(value, field, schemes=("http", "https")):
    value = _str(value)
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme not in schemes or not parsed.hostname or \
            parsed.username or parsed.password:
        raise ApiError(400, "%s must be a valid %s URL without credentials"
                       % (field, "/".join(schemes)))
    return value


def _valid_timezone(value):
    value = _str(value) or "UTC"
    if value in ("UTC", "Etc/UTC"):
        return value
    if not re.match(r"^[A-Za-z_+-]+(?:/[A-Za-z0-9_+-]+){1,2}$", value):
        raise ApiError(400, "panel_timezone must be an IANA timezone")
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(value)
        return value
    except Exception:
        pass
    for root in ("/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"):
        if os.path.isfile(os.path.join(root, value)):
            return value
    # A small built-in set keeps validation useful on minimal images.
    if value in ("Asia/Tehran", "Europe/Berlin", "Europe/London",
                 "America/New_York", "America/Los_Angeles",
                 "Asia/Dubai", "Asia/Istanbul", "Europe/Moscow"):
        return value
    raise ApiError(400, "unknown panel_timezone: %s" % value)


def _timezone_info(name):
    name = _str(name) or "UTC"
    if name in ("UTC", "Etc/UTC"):
        return datetime_mod.timezone.utc
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        offsets = {"Asia/Tehran": 3.5, "Asia/Dubai": 4,
                   "Asia/Istanbul": 3, "Europe/Moscow": 3}
        return datetime_mod.timezone(
            datetime_mod.timedelta(hours=offsets.get(name, 0)), name)


# --- Minimal LDAPv3 client (simple bind + subtree search, stdlib only) ---
def _ldap_len(length):
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ldap_tlv(tag, value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return bytes([tag]) + _ldap_len(len(value)) + value


def _ldap_int(value, tag=0x02):
    raw = int(value).to_bytes(max(1, (int(value).bit_length() + 8) // 8),
                               "big", signed=True)
    return _ldap_tlv(tag, raw)


def _ldap_read(sock):
    first = sock.recv(1)
    if not first:
        raise ApiError(502, "LDAP server closed the connection")
    tag = first[0]
    raw_len = sock.recv(1)
    if not raw_len:
        raise ApiError(502, "incomplete LDAP response")
    length = raw_len[0]
    if length & 0x80:
        count = length & 0x7f
        if count == 0 or count > 4:
            raise ApiError(502, "invalid LDAP response length")
        length = int.from_bytes(sock.recv(count), "big")
    body = b""
    while len(body) < length:
        chunk = sock.recv(min(65536, length - len(body)))
        if not chunk:
            raise ApiError(502, "incomplete LDAP response")
        body += chunk
    return tag, body


def _ldap_parse(data, offset=0):
    if offset + 2 > len(data):
        raise ApiError(502, "invalid LDAP response")
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7f
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ApiError(502, "invalid LDAP response")
    return tag, data[offset:end], end


def _ldap_children(data):
    out, offset = [], 0
    while offset < len(data):
        tag, body, offset = _ldap_parse(data, offset)
        out.append((tag, body))
    return out


def _ldap_escape_filter(value):
    return "".join("\\%02x" % ord(c) if c in "\\*()\x00" else c
                   for c in str(value))


def _html_escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def client_active(client, now=None):
    now = int(time.time()) if now is None else now
    if not client.get("enable"):
        return False
    if client.get("expiry_ts") and 0 < client["expiry_ts"] <= now:
        return False
    total = client.get("total_bytes") or 0
    if total and (client.get("up", 0) + client.get("down", 0)) >= total:
        return False
    return True


# --------------------------------------------------------------------------
# Panel core (DB + config generation + xray control + stats)
# --------------------------------------------------------------------------
class Panel(object):
    def __init__(self, config):
        self.config = config
        self.lock = threading.RLock()
        self.login_failures = {}  # ip -> [timestamps]
        self._stop = threading.Event()
        self._poll_thread = None
        # Short-lived settings cache: panel_settings()/get_setting() are
        # called on nearly every request and used to open a fresh SQLite
        # connection each time. 2s TTL keeps external edits (the `tizropanel`
        # CLI writes the DB directly) visible almost immediately.
        self._settings_lock = threading.Lock()
        self._settings_cache = None
        self._settings_cache_until = 0.0
        os.makedirs(config.data_dir, exist_ok=True)
        cfg_dir = os.path.dirname(os.path.abspath(config.xray_config))
        os.makedirs(cfg_dir, exist_ok=True)
        self._init_db()
        self._init_defaults()

    # ----- DB plumbing -----------------------------------------------------
    def connect(self):
        conn = sqlite3.connect(self.config.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        # WAL is persistent in the DB header once set in _init_db(); the
        # per-connection pragmas below are the cheap, effective ones for
        # a small Ubuntu VPS: NORMAL sync is crash-safe under WAL without
        # an fsync per commit, an 8 MiB page cache and memory temp store
        # keep list/stats queries off disk.
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-8192")
        conn.execute("PRAGMA temp_store=MEMORY")
        return conn

    def _raw_settings(self):
        now = time.monotonic()
        with self._settings_lock:
            if (self._settings_cache is not None
                    and now < self._settings_cache_until):
                return dict(self._settings_cache)
        conn = self.connect()
        try:
            raw = {row["key"]: row["value"] for row in conn.execute(
                "SELECT key,value FROM settings")}
        finally:
            conn.close()
        with self._settings_lock:
            self._settings_cache = dict(raw)
            self._settings_cache_until = time.monotonic() + 2.0
        return raw

    def _invalidate_settings_cache(self):
        with self._settings_lock:
            self._settings_cache = None
            self._settings_cache_until = 0.0

    def _init_db(self):
        self._invalidate_settings_cache()
        conn = self.connect()
        try:
            # Set once here; WAL persists in the database header, so
            # connect() does not need to re-issue it on every request.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=1000")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS inbounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    remark TEXT NOT NULL DEFAULT '',
                    protocol TEXT NOT NULL DEFAULT 'vless',
                    port INTEGER NOT NULL,
                    listen TEXT NOT NULL DEFAULT '0.0.0.0',
                    network TEXT NOT NULL DEFAULT 'tcp',
                    security TEXT NOT NULL DEFAULT 'none',
                    path TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    service_name TEXT NOT NULL DEFAULT '',
                    tls_cert TEXT NOT NULL DEFAULT '',
                    tls_key TEXT NOT NULL DEFAULT '',
                    reality_dest TEXT NOT NULL DEFAULT '',
                    reality_server_names TEXT NOT NULL DEFAULT '',
                    reality_private_key TEXT NOT NULL DEFAULT '',
                    reality_public_key TEXT NOT NULL DEFAULT '',
                    reality_short_ids TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL DEFAULT 'aes-128-gcm',
                    sniffing INTEGER NOT NULL DEFAULT 1,
                    enable INTEGER NOT NULL DEFAULT 1,
                    tag TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inbound_id INTEGER NOT NULL REFERENCES inbounds(id)
                        ON DELETE CASCADE,
                    name TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL DEFAULT '',
                    uuid TEXT NOT NULL DEFAULT '',
                    password TEXT NOT NULL DEFAULT '',
                    sub_id TEXT NOT NULL DEFAULT '',
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    expiry_ts INTEGER NOT NULL DEFAULT 0,
                    enable INTEGER NOT NULL DEFAULT 1,
                    limit_ip INTEGER NOT NULL DEFAULT 0,
                    up INTEGER NOT NULL DEFAULT 0,
                    down INTEGER NOT NULL DEFAULT 0,
                    created INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(inbound_id, email)
                );
                CREATE INDEX IF NOT EXISTS idx_clients_sub
                    ON clients(sub_id);
                CREATE INDEX IF NOT EXISTS idx_clients_inbound
                    ON clients(inbound_id);
                CREATE TABLE IF NOT EXISTS client_inbounds (
                    client_id INTEGER NOT NULL REFERENCES clients(id)
                        ON DELETE CASCADE,
                    inbound_id INTEGER NOT NULL REFERENCES inbounds(id)
                        ON DELETE CASCADE,
                    PRIMARY KEY(client_id, inbound_id)
                );
                CREATE INDEX IF NOT EXISTS idx_client_inbounds_inbound
                    ON client_inbounds(inbound_id);
                CREATE TABLE IF NOT EXISTS client_groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    comment TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS traffic_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    client_id INTEGER,
                    inbound_id INTEGER,
                    up INTEGER NOT NULL DEFAULT 0,
                    down INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_ts
                    ON traffic_history(ts);
                CREATE TABLE IF NOT EXISTS panel_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    level TEXT NOT NULL DEFAULT 'info',
                    message TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS api_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL DEFAULT '',
                    token_hash TEXT NOT NULL,
                    scopes TEXT NOT NULL DEFAULT 'read,write',
                    expires_ts INTEGER NOT NULL DEFAULT 0,
                    created INTEGER NOT NULL DEFAULT 0,
                    last_used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '',
                    ip TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS client_templates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    quota_gb REAL NOT NULL DEFAULT 0,
                    days INTEGER NOT NULL DEFAULT 0,
                    limit_ip INTEGER NOT NULL DEFAULT 0,
                    flow TEXT NOT NULL DEFAULT '',
                    group_id INTEGER,
                    reset_days INTEGER NOT NULL DEFAULT 0,
                    comment TEXT NOT NULL DEFAULT '',
                    created INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS sub_access (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    sub_id TEXT NOT NULL DEFAULT '',
                    ip TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    format TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS hwid_devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sub_id TEXT NOT NULL DEFAULT '',
                    hwid TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    first_seen INTEGER NOT NULL DEFAULT 0,
                    last_seen INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(sub_id, hwid)
                );
                CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inbound_id INTEGER NOT NULL REFERENCES inbounds(id)
                        ON DELETE CASCADE,
                    remark TEXT NOT NULL DEFAULT '',
                    address TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 0,
                    path TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    sni TEXT NOT NULL DEFAULT '',
                    security TEXT NOT NULL DEFAULT '',
                    enable INTEGER NOT NULL DEFAULT 1,
                    description TEXT NOT NULL DEFAULT '',
                    inbound_ids TEXT NOT NULL DEFAULT '[]',
                    tags TEXT NOT NULL DEFAULT '[]',
                    node_ids TEXT NOT NULL DEFAULT '[]',
                    alpn TEXT NOT NULL DEFAULT '',
                    fingerprint TEXT NOT NULL DEFAULT '',
                    allow_insecure INTEGER NOT NULL DEFAULT 0,
                    service_name TEXT NOT NULL DEFAULT '',
                    network TEXT NOT NULL DEFAULT '',
                    flow TEXT NOT NULL DEFAULT '',
                    clash_udp INTEGER NOT NULL DEFAULT 1,
                    clash_skip_cert_verify INTEGER NOT NULL DEFAULT 0,
                    clash_fingerprint TEXT NOT NULL DEFAULT '',
                    clash_extra_json TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL DEFAULT '',
                    token TEXT NOT NULL DEFAULT '',
                    enable INTEGER NOT NULL DEFAULT 1,
                    remark TEXT NOT NULL DEFAULT '',
                    last_status TEXT NOT NULL DEFAULT '',
                    scheme TEXT NOT NULL DEFAULT 'https',
                    address TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 2087,
                    base_path TEXT NOT NULL DEFAULT '/',
                    allow_private INTEGER NOT NULL DEFAULT 0,
                    tls_verify TEXT NOT NULL DEFAULT 'verify',
                    connection_outbound TEXT NOT NULL DEFAULT 'direct',
                    inbound_import TEXT NOT NULL DEFAULT 'all'
                );
                """)
            # Additive migrations for databases created by older TizroPanel.
            migrations = {
                "inbounds": [
                    ("total_bytes", "INTEGER NOT NULL DEFAULT 0"),
                    ("expiry_ts", "INTEGER NOT NULL DEFAULT 0"),
                    ("up", "INTEGER NOT NULL DEFAULT 0"),
                    ("down", "INTEGER NOT NULL DEFAULT 0"),
                    ("reset_day", "INTEGER NOT NULL DEFAULT 0"),
                    ("password", "TEXT NOT NULL DEFAULT ''"),
                    ("settings_json", "TEXT NOT NULL DEFAULT ''"),
                    ("stream_json", "TEXT NOT NULL DEFAULT ''"),
                    ("sniffing_json", "TEXT NOT NULL DEFAULT ''"),
                    ("fallbacks_json", "TEXT NOT NULL DEFAULT ''"),
                    ("external_proxy_json", "TEXT NOT NULL DEFAULT ''"),
                ],
                "clients": [
                    ("comment", "TEXT NOT NULL DEFAULT ''"),
                    ("tg_id", "TEXT NOT NULL DEFAULT ''"),
                    ("group_id", "INTEGER"),
                    ("flow", "TEXT NOT NULL DEFAULT ''"),
                    ("reset_days", "INTEGER NOT NULL DEFAULT 0"),
                    ("last_reset", "INTEGER NOT NULL DEFAULT 0"),
                    ("last_online", "INTEGER NOT NULL DEFAULT 0"),
                    ("online_ips", "TEXT NOT NULL DEFAULT ''"),
                    ("private_key", "TEXT NOT NULL DEFAULT ''"),
                    ("public_key", "TEXT NOT NULL DEFAULT ''"),
                    ("allowed_ips", "TEXT NOT NULL DEFAULT ''"),
                    ("hwid_limit", "INTEGER NOT NULL DEFAULT 0"),
                    ("trusted_ips", "TEXT NOT NULL DEFAULT ''"),
                    ("auto_renewal", "TEXT NOT NULL DEFAULT ''"),
                    ("host_rule_override", "TEXT NOT NULL DEFAULT ''"),
                ],
                "hosts": [
                    ("description", "TEXT NOT NULL DEFAULT ''"),
                    ("inbound_ids", "TEXT NOT NULL DEFAULT '[]'"),
                    ("tags", "TEXT NOT NULL DEFAULT '[]'"),
                    ("node_ids", "TEXT NOT NULL DEFAULT '[]'"),
                    ("alpn", "TEXT NOT NULL DEFAULT ''"),
                    ("fingerprint", "TEXT NOT NULL DEFAULT ''"),
                    ("allow_insecure",
                     "INTEGER NOT NULL DEFAULT 0"),
                    ("service_name", "TEXT NOT NULL DEFAULT ''"),
                    ("network", "TEXT NOT NULL DEFAULT ''"),
                    ("flow", "TEXT NOT NULL DEFAULT ''"),
                    ("clash_udp", "INTEGER NOT NULL DEFAULT 1"),
                    ("clash_skip_cert_verify",
                     "INTEGER NOT NULL DEFAULT 0"),
                    ("clash_fingerprint", "TEXT NOT NULL DEFAULT ''"),
                    ("clash_extra_json", "TEXT NOT NULL DEFAULT ''"),
                ],
                "nodes": [
                    ("scheme", "TEXT NOT NULL DEFAULT 'https'"),
                    ("address", "TEXT NOT NULL DEFAULT ''"),
                    ("port", "INTEGER NOT NULL DEFAULT 2087"),
                    ("base_path", "TEXT NOT NULL DEFAULT '/'"),
                    ("allow_private", "INTEGER NOT NULL DEFAULT 0"),
                    ("tls_verify", "TEXT NOT NULL DEFAULT 'verify'"),
                    ("connection_outbound",
                     "TEXT NOT NULL DEFAULT 'direct'"),
                    ("inbound_import", "TEXT NOT NULL DEFAULT 'all'"),
                ],
            }
            for table, cols in migrations.items():
                existing = [r[1] for r in conn.execute(
                    "PRAGMA table_info(%s)" % table).fetchall()]
                for col, ddl in cols:
                    if col not in existing:
                        conn.execute("ALTER TABLE %s ADD COLUMN %s %s"
                                     % (table, col, ddl))
            conn.execute(
                "INSERT OR IGNORE INTO client_inbounds(client_id,inbound_id) "
                "SELECT id,inbound_id FROM clients")
            conn.commit()
        finally:
            conn.close()

    def get_setting(self, key, default=""):
        return self._raw_settings().get(key, default)

    def set_setting(self, key, value):
        conn = self.connect()
        try:
            conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)))
            conn.commit()
        finally:
            conn.close()
        with self._settings_lock:
            if self._settings_cache is not None:
                self._settings_cache[key] = str(value)
                self._settings_cache_until = time.monotonic() + 2.0

    def panel_settings(self):
        out = dict(SETTING_DEFAULTS)
        for key, value in self._raw_settings().items():
            if key in out:
                out[key] = value
        # Effective runtime values are shown when no saved override exists;
        # saved listen/cert values take effect on panel restart.
        if not out.get("panel_listen_ip"):
            out["panel_listen_ip"] = self.config.host
        if not out.get("panel_listen_domain"):
            out["panel_listen_domain"] = getattr(
                self.config, "listen_domain", "")
        if not out.get("panel_listen_port"):
            out["panel_listen_port"] = str(self.config.port)
        if not out.get("panel_uri_path"):
            out["panel_uri_path"] = (self.config.base_path + "/"
                                     if self.config.base_path else "/")
        elif out["panel_uri_path"] != "/":
            out["panel_uri_path"] = out["panel_uri_path"].rstrip("/") + "/"
        if out.get("panel_ssl_enabled") == "":
            out["panel_ssl_enabled"] = "1" if (
                self.config.ssl_cert and self.config.ssl_key) else "0"
        if not out.get("panel_cert_path"):
            out["panel_cert_path"] = self.config.ssl_cert
        if not out.get("panel_key_path"):
            out["panel_key_path"] = self.config.ssl_key
        out["public_host"] = self.public_host()
        out["admin_user"] = self.get_setting("admin_user", "admin")
        out["has_api_token"] = bool(self.api_token())
        for key in SETTING_SECRET_KEYS:
            out["has_" + key] = bool(out.get(key))
            out[key] = ""
        out["public_ipv4_detected"] = self.get_setting(
            "public_ipv4_detected")
        out["public_ipv6_detected"] = self.get_setting(
            "public_ipv6_detected")
        out["public_ip_last_refresh"] = self.get_setting(
            "public_ip_last_refresh", "0")
        out["external_traffic_last_sync"] = self.get_setting(
            "external_traffic_last_sync", "0")
        out["external_traffic_error"] = self.get_setting(
            "external_traffic_error")
        out["restart_required"] = self.panel_restart_required(out)
        out["effective_panel"] = {
            "listen_ip": self.config.host,
            "listen_domain": getattr(self.config, "listen_domain", ""),
            "listen_port": self.config.port,
            "uri_path": (self.config.base_path + "/"
                         if self.config.base_path else "/"),
            "ssl_enabled": bool(self.config.ssl_cert
                                and self.config.ssl_key),
            "cert_path": self.config.ssl_cert,
            "key_path": self.config.ssl_key,
        }
        now = self.panel_now(out.get("panel_timezone"))
        out["panel_current_time"] = now.strftime("%Y-%m-%d %H:%M:%S %Z")
        out["panel_utc_offset"] = now.strftime("%z")
        return out

    def panel_restart_required(self, settings=None):
        settings = settings or self.panel_settings()
        desired_path = _valid_uri_path(settings.get("panel_uri_path"))
        desired_ssl = settings.get("panel_ssl_enabled") in ("1", "true")
        return bool(
            _str(settings.get("panel_listen_ip")) != self.config.host
            or _str(settings.get("panel_listen_domain")).lower()
            != getattr(self.config, "listen_domain", "")
            or str(settings.get("panel_listen_port") or "")
            != str(self.config.port)
            or desired_path != self.config.base_path
            or desired_ssl != bool(self.config.ssl_cert
                                   and self.config.ssl_key)
            or (desired_ssl and (
                _str(settings.get("panel_cert_path"))
                != self.config.ssl_cert
                or _str(settings.get("panel_key_path"))
                != self.config.ssl_key)))

    def apply_saved_panel_config(self):
        """Apply saved listen/URI/certificate settings at process start."""
        raw = {}
        conn = self.connect()
        try:
            raw = {r["key"]: r["value"] for r in conn.execute(
                "SELECT key,value FROM settings")}
        finally:
            conn.close()
        if raw.get("panel_listen_ip"):
            self.config.host = _valid_ip(raw["panel_listen_ip"],
                                         "panel_listen_ip")
        if raw.get("panel_listen_domain"):
            self.config.listen_domain = _valid_hostname(
                raw["panel_listen_domain"], "panel_listen_domain")
        if raw.get("panel_listen_port"):
            self.config.port = _int(raw["panel_listen_port"],
                                    "panel_listen_port", minimum=1,
                                    maximum=65535)
        if "panel_uri_path" in raw:
            self.config.base_path = _valid_uri_path(raw["panel_uri_path"])
        if raw.get("panel_ssl_enabled") in ("1", "true"):
            cert = _str(raw.get("panel_cert_path")) or self.config.ssl_cert
            key = _str(raw.get("panel_key_path")) or self.config.ssl_key
            if not cert or not key or not os.path.isfile(cert) \
                    or not os.path.isfile(key):
                raise ApiError(
                    400, "panel SSL certificate/key files were not found")
            self.config.ssl_cert, self.config.ssl_key = cert, key
        elif raw.get("panel_ssl_enabled") in ("0", "false"):
            self.config.ssl_cert = self.config.ssl_key = ""
        return self.config

    def _validate_setting(self, key, value):
        text = value if isinstance(value, str) else \
            json.dumps(value, ensure_ascii=False) \
            if isinstance(value, (dict, list)) else str(value)
        text = text.strip()
        bool_keys = {
            "sub_enable", "sub_show_info", "tg_notify", "totp_enabled",
            "fail2ban_enabled", "tg_bot_enabled", "sub_dummy_info",
            "sub_month_end_expiry", "node_sync", "tunnel_health_enabled",
            "hwid_enabled", "detect_public_ipv6", "notify_enabled",
            "email_notify_enabled", "panel_ssl_enabled",
            "acme_auto_renew", "panel_hsts",
            "external_traffic_enabled",
            "external_traffic_allow_private", "ldap_enabled",
            "ldap_allow_local_fallback", "ldap_verify_tls"}
        int_ranges = {
            "page_size": (1, 1000), "sub_update_interval": (1, 8760),
            "traffic_reset_day": (0, 31), "expire_warning_days": (0, 365),
            "session_ttl_hours": (1, 8760),
            "session_duration_minutes": (5, 43200),
            "public_ip_refresh_minutes": (0, 1440),
            "auto_backup_hours": (0, 8760), "auto_backup_keep": (1, 365),
            "alert_disk_percent": (0, 100), "alert_expiry_days": (0, 365),
            "alert_usage_percent": (0, 100), "smtp_port": (1, 65535),
            "cert_renew_days": (1, 365),
            "external_traffic_interval_minutes": (1, 10080),
            "external_traffic_reset_day": (0, 31),
            "external_traffic_quota_gb": (0, 10000000),
            "external_traffic_up": (0, 10 ** 18),
            "external_traffic_down": (0, 10 ** 18),
            "ldap_port": (1, 65535), "ldap_timeout_seconds": (1, 60),
            "tunnel_health_failures": (1, 100)}
        if key in bool_keys:
            return "1" if _bool(text, False) else "0"
        if key in int_ranges:
            low, high = int_ranges[key]
            return str(_int(text, key, default=low, minimum=low,
                            maximum=high))
        if key == "panel_listen_ip":
            return _valid_ip(text, key)
        if key in ("panel_listen_domain", "panel_cert_domain",
                   "smtp_host", "ldap_host", "ntp_server"):
            return _valid_hostname(text, key) if text else ""
        if key == "panel_listen_port":
            return "" if not text else str(_int(
                text, key, minimum=1, maximum=65535))
        if key == "panel_uri_path":
            path = _valid_uri_path(text)
            return path + "/" if path else "/"
        if key == "public_ipv4_override":
            return _valid_ip(text, key, version=4)
        if key == "public_ipv6_override":
            return _valid_ip(text, key, version=6)
        if key in ("trusted_proxy_cidrs", "ip_limit_allowlist",
                   "trusted_ips"):
            return _valid_cidr_list(text, key)
        if key == "reality_scan_candidates":
            items = _split_list(text)
            if len(items) > 50:
                raise ApiError(400, "too many Reality scan candidates")
            out = []
            for item in items:
                host, sep, port = item.rpartition(":")
                if not sep:
                    host, port = item, "443"
                out.append("%s:%d" % (
                    _valid_hostname(host, key),
                    _int(port, key, minimum=1, maximum=65535)))
            return ",".join(out)
        if key == "notify_events":
            events = [e for e in _split_list(text)
                      if e in NOTIFY_EVENT_KEYS]
            if len(events) != len(_split_list(text)):
                raise ApiError(400, "unknown notification event")
            return ",".join(events)
        if key in ("webhook_url", "discord_webhook", "discord_avatar_url",
                   "external_traffic_url", "sub_support_url",
                   "tunnel_health_url", "geoip_url", "geosite_url"):
            return _valid_url(text, key)
        if key in ("panel_cert_path", "panel_key_path", "access_log",
                   "error_log"):
            if any(c in text for c in "\r\n\x00"):
                raise ApiError(400, "%s contains invalid characters" % key)
            return text
        if key == "acme_email" or key in ("smtp_from", "smtp_to"):
            if text and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", text):
                raise ApiError(400, "%s must be an email address" % key)
            return text
        if key == "panel_tls_min_version":
            if text not in ("1.2", "1.3"):
                raise ApiError(400, "panel_tls_min_version must be 1.2 or 1.3")
            return text
        if key == "smtp_tls":
            if text not in ("none", "starttls", "ssl"):
                raise ApiError(400, "invalid smtp_tls")
            return text
        if key == "panel_timezone":
            return _valid_timezone(text)
        if key == "date_format":
            if text not in ("YYYY/MM/DD", "DD/MM/YYYY", "MM/DD/YYYY",
                            "YYYY-MM-DD"):
                raise ApiError(400, "invalid date_format")
            return text
        if key == "time_format":
            if text not in ("24h", "12h"):
                raise ApiError(400, "invalid time_format")
            return text
        if key == "week_start":
            if text not in ("saturday", "sunday", "monday"):
                raise ApiError(400, "invalid week_start")
            return text
        if key == "ldap_security":
            if text not in ("none", "starttls", "ldaps"):
                raise ApiError(400, "invalid ldap_security")
            return text
        if key == "ldap_user_filter":
            if not text or "{username}" not in text or \
                    not (text.startswith("(") and text.endswith(")")):
                raise ApiError(
                    400, "ldap_user_filter must contain {username}")
            return text
        if key in ("ldap_username_attribute",
                   "ldap_group_member_attribute"):
            if not re.match(r"^[A-Za-z][A-Za-z0-9-]*$", text):
                raise ApiError(400, "%s is invalid" % key)
            return text
        if key == "public_host" and text and not re.match(
                r"^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?$", text):
            raise ApiError(400, "public_host is invalid")
        if key == "xray_template_json" and text:
            _json_obj(text, key)
        if len(text) > 100000:
            raise ApiError(400, "%s is too long" % key)
        return text

    def update_panel_settings(self, body):
        body = dict(body or {})
        allowed = set(SETTING_DEFAULTS) | {"public_host"}
        # Blank secret fields mean "keep the saved secret"; an explicit
        # <key>_clear=true removes it.
        for key in SETTING_SECRET_KEYS:
            if _bool(body.pop(key + "_clear", False), False):
                body[key] = ""
            elif key in body and not _str(body.get(key)):
                body.pop(key, None)
        validated = {}
        for key, value in body.items():
            if key in allowed:
                validated[key] = self._validate_setting(key, value)
        # Cross-field checks use the merged result and happen before writes.
        merged = self.panel_settings()
        for key in SETTING_SECRET_KEYS:
            merged[key] = self.get_setting(key)
        merged.update(validated)
        if merged.get("panel_ssl_enabled") in ("1", "true"):
            cert = _str(merged.get("panel_cert_path"))
            key = _str(merged.get("panel_key_path"))
            if not cert or not key:
                raise ApiError(
                    400, "panel SSL needs certificate and key paths")
            if not os.path.isfile(cert) or not os.path.isfile(key):
                raise ApiError(
                    400, "panel SSL certificate/key files were not found")
        if merged.get("ldap_enabled") in ("1", "true"):
            if not merged.get("ldap_host") or \
                    not merged.get("ldap_base_dn"):
                raise ApiError(400, "LDAP host and base DN are required")
        if merged.get("external_traffic_enabled") in ("1", "true") \
                and not merged.get("external_traffic_url"):
            raise ApiError(400, "external traffic URL is required")
        if "session_duration_minutes" in validated:
            validated["session_ttl_hours"] = str(max(
                1, int(validated["session_duration_minutes"]) // 60))
        elif "session_ttl_hours" in validated:
            validated["session_duration_minutes"] = str(
                int(validated["session_ttl_hours"]) * 60)
        for key, text in validated.items():
            self.set_setting(key, text)
        return {k: ("" if k in SETTING_SECRET_KEYS else v)
                for k, v in validated.items()}

    def session_ttl_seconds(self):
        try:
            minutes = int(self.panel_settings().get(
                "session_duration_minutes") or 10080)
        except ValueError:
            minutes = 10080
        return max(300, min(43200, minutes)) * 60

    def panel_now(self, timezone_name=None, ts=None):
        if timezone_name is None:
            timezone_name = self.panel_settings().get("panel_timezone")
        moment = datetime_mod.datetime.fromtimestamp(
            time.time() if ts is None else ts,
            tz=datetime_mod.timezone.utc)
        return moment.astimezone(_timezone_info(timezone_name))

    def log(self, message, level="info"):
        try:
            conn = self.connect()
            try:
                conn.execute(
                    "INSERT INTO panel_logs(ts,level,message) VALUES(?,?,?)",
                    (int(time.time()), level, str(message)[:2000]))
                conn.execute(
                    "DELETE FROM panel_logs WHERE id NOT IN "
                    "(SELECT id FROM panel_logs ORDER BY id DESC LIMIT 1000)")
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass
        sys.stderr.write("TizroPanel %s: %s\n" % (level, message))

    def panel_logs(self, limit=200):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM panel_logs ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit or 200), 1000)),)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def notify(self, text, event="system"):
        """Configured notification channels. Never raises."""
        results = {}
        settings = self.panel_settings()
        if settings.get("notify_enabled") in ("0", "false"):
            return {"skipped": "notifications disabled"}
        events = _split_list(settings.get("notify_events"))
        if events and event not in events and event != "test":
            return {"skipped": "event disabled: %s" % event}
        token = self.get_setting("tg_bot_token")
        chat = settings.get("tg_chat_id") or ""
        if settings.get("tg_notify") in ("1", "true", True) and token and chat:
            try:
                payload = {"chat_id": chat, "text": text}
                if settings.get("notify_parse_mode"):
                    payload["parse_mode"] = settings["notify_parse_mode"]
                data = json.dumps(payload).encode()
                req = urllib.request.Request(
                    "https://api.telegram.org/bot%s/sendMessage" % token,
                    data=data, headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    results["telegram"] = resp.status
            except Exception as exc:
                results["telegram_error"] = str(exc)
        webhook = self.get_setting("webhook_url")
        if webhook:
            try:
                data = json.dumps({"source": "tizropanel", "text": text,
                                   "ts": int(time.time())}).encode()
                headers = {"Content-Type": "application/json"}
                secret = self.get_setting("webhook_secret")
                if secret:
                    headers["X-Tizro-Signature"] = hmac.new(
                        secret.encode(), data, hashlib.sha256).hexdigest()
                req = urllib.request.Request(
                    webhook, data=data, headers=headers)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    results["webhook"] = resp.status
            except Exception as exc:
                results["webhook_error"] = str(exc)
        hook = self.get_setting("discord_webhook")
        if hook:
            try:
                payload = {"content": text[:1900]}
                if settings.get("discord_username"):
                    payload["username"] = settings["discord_username"]
                if settings.get("discord_avatar_url"):
                    payload["avatar_url"] = settings["discord_avatar_url"]
                data = json.dumps(payload).encode()
                req = urllib.request.Request(
                    hook, data=data,
                    headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    results["discord"] = resp.status
            except Exception as exc:
                results["discord_error"] = str(exc)
        if settings.get("email_notify_enabled") in ("1", "true") \
                and settings.get("smtp_host") \
                and settings.get("smtp_from") \
                and settings.get("smtp_to"):
            try:
                message = EmailMessage()
                message["Subject"] = "TizroPanel notification"
                message["From"] = settings["smtp_from"]
                message["To"] = settings["smtp_to"]
                message.set_content(text)
                port = int(settings.get("smtp_port") or 587)
                if settings.get("smtp_tls") == "ssl":
                    server = smtplib.SMTP_SSL(
                        settings["smtp_host"], port, timeout=15)
                else:
                    server = smtplib.SMTP(
                        settings["smtp_host"], port, timeout=15)
                try:
                    if settings.get("smtp_tls") == "starttls":
                        server.starttls()
                    if settings.get("smtp_username"):
                        server.login(
                            settings["smtp_username"],
                            self.get_setting("smtp_password"))
                    server.send_message(message)
                    results["email"] = "sent"
                finally:
                    server.quit()
            except Exception as exc:
                results["email_error"] = str(exc)
        return results


    def refresh_public_ips(self, force=False):
        settings = self.panel_settings()
        try:
            interval = int(settings.get("public_ip_refresh_minutes") or 0)
            last = int(self.get_setting("public_ip_last_refresh") or 0)
        except ValueError:
            interval, last = 0, 0
        if not force and (interval <= 0
                          or int(time.time()) - last < interval * 60):
            return {"ipv4": settings.get("public_ipv4_override")
                    or settings.get("public_ipv4_detected"),
                    "ipv6": settings.get("public_ipv6_override")
                    or settings.get("public_ipv6_detected"),
                    "skipped": True}
        result = {"ipv4": "", "ipv6": "", "errors": {}}
        endpoints = [("ipv4", "https://api.ipify.org", 4)]
        if settings.get("detect_public_ipv6") in ("1", "true"):
            endpoints.append(("ipv6", "https://api6.ipify.org", 6))
        for name, url, version in endpoints:
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "TizroPanel"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    value = resp.read(256).decode(
                        "utf-8", "replace").strip()
                value = _valid_ip(value, name, version=version)
                self.set_setting("public_%s_detected" % name, value)
                result[name] = value
            except Exception as exc:
                result["errors"][name] = str(exc)
                result[name] = self.get_setting(
                    "public_%s_detected" % name)
        self.set_setting("public_ip_last_refresh", str(int(time.time())))
        result["ipv4"] = settings.get("public_ipv4_override") \
            or result["ipv4"]
        result["ipv6"] = settings.get("public_ipv6_override") \
            or result["ipv6"]
        return result

    def panel_certificate_info(self):
        settings = self.panel_settings()
        cert = _str(settings.get("panel_cert_path"))
        info = {"enabled": settings.get("panel_ssl_enabled")
                in ("1", "true"), "cert_path": cert,
                "key_path": _str(settings.get("panel_key_path")),
                "exists": bool(cert and os.path.isfile(cert)),
                "subject": "", "issuer": "", "not_after": "",
                "days_left": None, "san": []}
        if info["exists"]:
            try:
                decoded = ssl_mod._ssl._test_decode_cert(cert)
                info["subject"] = ", ".join(
                    "%s=%s" % pair for group in decoded.get("subject", ())
                    for pair in group)
                info["issuer"] = ", ".join(
                    "%s=%s" % pair for group in decoded.get("issuer", ())
                    for pair in group)
                info["not_after"] = decoded.get("notAfter", "")
                info["san"] = [v for k, v in decoded.get(
                    "subjectAltName", ()) if k == "DNS"]
                expiry = ssl_mod.cert_time_to_seconds(info["not_after"])
                info["days_left"] = int(
                    (expiry - time.time()) // 86400)
            except Exception as exc:
                info["error"] = str(exc)
        return info

    def issue_panel_certificate(self, domain="", email=""):
        settings = self.panel_settings()
        domain = _valid_hostname(
            domain or settings.get("panel_cert_domain")
            or settings.get("panel_listen_domain"), "panel_cert_domain")
        email = _str(email or settings.get("acme_email"))
        if not domain or not email:
            raise ApiError(400, "certificate domain and ACME email are required")
        certbot = shutil.which("certbot")
        if not certbot:
            raise ApiError(400, "certbot is not installed on this server")
        result = subprocess.run(
            [certbot, "certonly", "--standalone", "--non-interactive",
             "--agree-tos", "-m", email, "-d", domain],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        output = result.stdout.decode("utf-8", "replace")[-2000:]
        if result.returncode != 0:
            raise ApiError(502, "certbot failed: %s" % output.strip())
        base = "/etc/letsencrypt/live/%s" % domain
        self.update_panel_settings({
            "panel_ssl_enabled": "1",
            "panel_cert_path": base + "/fullchain.pem",
            "panel_key_path": base + "/privkey.pem",
            "panel_cert_domain": domain, "acme_email": email})
        return {"domain": domain, "cert_path": base + "/fullchain.pem",
                "key_path": base + "/privkey.pem",
                "restart_required": True, "output": output}

    def sync_external_traffic(self, force=False):
        settings = self.panel_settings()
        if settings.get("external_traffic_enabled") not in ("1", "true"):
            return {"enabled": False}
        try:
            interval = int(settings.get(
                "external_traffic_interval_minutes") or 60)
            last = int(self.get_setting(
                "external_traffic_last_sync") or 0)
        except ValueError:
            interval, last = 60, 0
        if not force and int(time.time()) - last < interval * 60:
            return {"enabled": True, "skipped": True,
                    "up": int(settings.get("external_traffic_up") or 0),
                    "down": int(settings.get(
                        "external_traffic_down") or 0)}
        url = _valid_url(settings.get("external_traffic_url"),
                         "external_traffic_url")
        parsed = urlparse(url)
        if settings.get("external_traffic_allow_private") not in (
                "1", "true"):
            self._guard_node_address({
                "address": parsed.hostname,
                "port": parsed.port or (443 if parsed.scheme == "https"
                                        else 80),
                "allow_private": 0})
        headers = {"User-Agent": "TizroPanel",
                   "Accept": "application/json"}
        token = self.get_setting("external_traffic_token")
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read(1024 * 1024).decode(
                    "utf-8", "replace"))
            if isinstance(data, dict) and isinstance(
                    data.get("data"), dict):
                data = data["data"]
            up = data.get("up", data.get("upload",
                                          data.get("tx", 0)))
            down = data.get("down", data.get("download",
                                              data.get("rx", 0)))
            up = _int(up, "external_traffic_up", minimum=0,
                      maximum=10 ** 18)
            down = _int(down, "external_traffic_down", minimum=0,
                        maximum=10 ** 18)
        except ApiError:
            raise
        except Exception as exc:
            self.set_setting("external_traffic_error", str(exc)[:500])
            raise ApiError(502, "external traffic sync failed: %s" % exc)
        self.set_setting("external_traffic_up", str(up))
        self.set_setting("external_traffic_down", str(down))
        self.set_setting("external_traffic_last_sync",
                         str(int(time.time())))
        self.set_setting("external_traffic_error", "")
        quota = int(settings.get("external_traffic_quota_gb") or 0) \
            * 1024 ** 3
        return {"enabled": True, "up": up, "down": down,
                "used": up + down, "quota_bytes": quota,
                "remaining": max(0, quota - up - down) if quota else None}

    def _ldap_connection(self, settings):
        host = _str(settings.get("ldap_host"))
        port = _int(settings.get("ldap_port"), "ldap_port", default=389,
                    minimum=1, maximum=65535)
        timeout = _int(settings.get("ldap_timeout_seconds"),
                       "ldap_timeout_seconds", default=8,
                       minimum=1, maximum=60)
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        security = settings.get("ldap_security") or "starttls"
        if security == "ldaps":
            sock = self._ldap_wrap_tls(sock, settings, host)
        elif security == "starttls":
            # ExtendedRequest: OID 1.3.6.1.4.1.1466.20037.
            request = _ldap_tlv(0x30, _ldap_int(1) + _ldap_tlv(
                0x77, _ldap_tlv(0x80, "1.3.6.1.4.1.1466.20037")))
            sock.sendall(request)
            tag, body = _ldap_read(sock)
            children = _ldap_children(body)
            result = children[1][1] if len(children) > 1 else b""
            code = int.from_bytes(result, "big") if result else 1
            if tag != 0x30 or code != 0:
                sock.close()
                raise ApiError(502, "LDAP StartTLS failed (%d)" % code)
            sock = self._ldap_wrap_tls(sock, settings, host)
        return sock

    @staticmethod
    def _ldap_wrap_tls(sock, settings, host):
        if settings.get("ldap_verify_tls") in ("1", "true"):
            context = ssl_mod.create_default_context()
        else:
            context = ssl_mod._create_unverified_context()
        return context.wrap_socket(sock, server_hostname=host)

    @staticmethod
    def _ldap_bind(sock, dn, password, message_id=2):
        request = _ldap_tlv(0x30, _ldap_int(message_id) + _ldap_tlv(
            0x60, _ldap_int(3) + _ldap_tlv(0x04, dn)
            + _ldap_tlv(0x80, password)))
        sock.sendall(request)
        tag, body = _ldap_read(sock)
        children = _ldap_children(body)
        if tag != 0x30 or len(children) < 2 or children[1][0] != 0x61:
            raise ApiError(502, "invalid LDAP bind response")
        result = _ldap_children(children[1][1])
        code = int.from_bytes(result[0][1], "big") if result else 1
        return code

    @staticmethod
    def _ldap_search(sock, base_dn, ldap_filter, attributes,
                     message_id=3):
        # Equality filters are the supported form, e.g. (uid=alice) or
        # (&(objectClass=person)(uid=alice)); the first equality is sent
        # and the full filter is also checked by the directory for the
        # common single-equality configuration.
        match = re.search(r"\(([A-Za-z][A-Za-z0-9-]*)=([^()]*)\)",
                          ldap_filter)
        if not match:
            raise ApiError(400, "unsupported LDAP user filter")
        attr, value = match.group(1), match.group(2)
        value = re.sub(r"\\([0-9a-fA-F]{2})",
                       lambda m: chr(int(m.group(1), 16)), value)
        filter_ber = _ldap_tlv(
            0xa3, _ldap_tlv(0x04, attr) + _ldap_tlv(0x04, value))
        attrs = b"".join(_ldap_tlv(0x04, a) for a in attributes if a)
        request = _ldap_tlv(0x30, _ldap_int(message_id) + _ldap_tlv(
            0x63, _ldap_tlv(0x04, base_dn) + _ldap_int(2, 0x0a)
            + _ldap_int(0, 0x0a) + _ldap_int(10) + _ldap_int(0)
            + _ldap_tlv(0x01, b"\x00") + filter_ber
            + _ldap_tlv(0x30, attrs)))
        sock.sendall(request)
        entries = []
        while True:
            tag, body = _ldap_read(sock)
            children = _ldap_children(body)
            if tag != 0x30 or len(children) < 2:
                raise ApiError(502, "invalid LDAP search response")
            op_tag, op_body = children[1]
            if op_tag == 0x65:  # SearchResultDone
                result = _ldap_children(op_body)
                code = int.from_bytes(result[0][1], "big") \
                    if result else 1
                if code != 0:
                    raise ApiError(502, "LDAP search failed (%d)" % code)
                return entries
            if op_tag != 0x64:  # SearchResultEntry
                continue
            parts = _ldap_children(op_body)
            dn = parts[0][1].decode("utf-8", "replace") if parts else ""
            values = {}
            if len(parts) > 1:
                for _tag, attr_body in _ldap_children(parts[1][1]):
                    fields = _ldap_children(attr_body)
                    if len(fields) < 2:
                        continue
                    name = fields[0][1].decode("utf-8", "replace")
                    values[name] = [
                        v.decode("utf-8", "replace")
                        for _t, v in _ldap_children(fields[1][1])]
            entries.append({"dn": dn, "attributes": values})

    def ldap_authenticate(self, username, password, settings=None):
        settings = settings or self.panel_settings()
        if settings.get("ldap_enabled") not in ("1", "true"):
            return None
        username = _str(username)
        if not username or not password:
            return None
        bind_dn = _str(settings.get("ldap_bind_dn"))
        bind_password = self.get_setting("ldap_bind_password")
        user_filter = (settings.get("ldap_user_filter")
                       or "(uid={username})").replace(
                           "{username}", _ldap_escape_filter(username))
        sock = self._ldap_connection(settings)
        try:
            if bind_dn:
                if self._ldap_bind(sock, bind_dn, bind_password) != 0:
                    raise ApiError(502, "LDAP service bind failed")
            entries = self._ldap_search(
                sock, settings.get("ldap_base_dn"), user_filter,
                [settings.get("ldap_username_attribute") or "uid",
                 "memberOf", "cn", "mail"])
            if len(entries) != 1:
                return None
            user_dn = entries[0]["dn"]
            group_dn = _str(settings.get("ldap_admin_group_dn"))
            if group_dn:
                member_of = entries[0]["attributes"].get("memberOf", [])
                if group_dn not in member_of:
                    group_entries = self._ldap_search(
                        sock, group_dn, "(objectClass=*)",
                        [settings.get("ldap_group_member_attribute")
                         or "member"], message_id=4)
                    members = []
                    if group_entries:
                        members = group_entries[0]["attributes"].get(
                            settings.get("ldap_group_member_attribute")
                            or "member", [])
                    if user_dn not in members:
                        return None
        finally:
            try:
                sock.close()
            except Exception:
                pass
        # A fresh connection proves the user's own password.
        sock = self._ldap_connection(settings)
        try:
            return username if self._ldap_bind(
                sock, user_dn, password) == 0 else None
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def test_ldap(self):
        settings = self.panel_settings()
        if not settings.get("ldap_host") or \
                not settings.get("ldap_base_dn"):
            raise ApiError(400, "LDAP host and base DN are required")
        sock = self._ldap_connection(settings)
        try:
            bind_dn = _str(settings.get("ldap_bind_dn"))
            if bind_dn and self._ldap_bind(
                    sock, bind_dn,
                    self.get_setting("ldap_bind_password")) != 0:
                raise ApiError(502, "LDAP service bind failed")
            entries = self._ldap_search(
                sock, settings.get("ldap_base_dn"), "(objectClass=*)",
                ["dn"])
            return {"ok": True, "host": settings.get("ldap_host"),
                    "base_dn": settings.get("ldap_base_dn"),
                    "entries_seen": len(entries)}
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def restart_panel(self):
        """Re-exec this process shortly after the HTTP response."""
        def _restart():
            time.sleep(0.6)
            os.execv(sys.executable,
                     [sys.executable, os.path.abspath(__file__)]
                     + sys.argv[1:])
        threading.Thread(target=_restart, daemon=True,
                         name="tizropanel-restart").start()
        return {"restarting": True,
                "restart_required": self.panel_restart_required()}

    def _init_defaults(self):
        if not self.get_setting("secret"):
            self.set_setting("secret",
                             self.config.secret or secrets.token_hex(32))
        if self.config.public_host and not self.get_setting("public_host"):
            self.set_setting("public_host", self.config.public_host)
        if self.config.api_token and not self.get_setting("api_token"):
            self.set_setting("api_token", self.config.api_token)
        # Initial admin from env (only before an admin exists).
        if not self.get_setting("admin_password_hash"):
            if self.config.admin_user and self.config.admin_password:
                self.set_admin(self.config.admin_user,
                               self.config.admin_password)

    def ensure_admin(self):
        """For `serve`: guarantee an admin; print a generated one once."""
        if self.get_setting("admin_password_hash"):
            return None
        user = self.config.admin_user or "admin"
        password = self.config.admin_password or secrets.token_urlsafe(12)
        self.set_admin(user, password)
        return (user, password)

    def set_admin(self, user, password):
        if not user or not password:
            raise ApiError(400, "username and password are required")
        self.set_setting("admin_user", user)
        self.set_setting("admin_password_hash", hash_password(password))

    @property
    def secret(self):
        return self.config.secret or self.get_setting("secret")

    def public_host(self):
        settings = {r: self.get_setting(r) for r in (
            "public_host", "public_ipv4_override",
            "public_ipv6_override", "public_ipv4_detected",
            "public_ipv6_detected", "detect_public_ipv6")}
        return (settings["public_host"] or self.config.public_host
                or settings["public_ipv4_override"]
                or settings["public_ipv4_detected"]
                or (settings["public_ipv6_override"]
                    if settings["detect_public_ipv6"] in ("1", "true")
                    else "")
                or (settings["public_ipv6_detected"]
                    if settings["detect_public_ipv6"] in ("1", "true")
                    else "") or "")

    def api_token(self):
        return self.config.api_token or self.get_setting("api_token")

    # ----- sessions --------------------------------------------------------
    def make_session(self, user):
        csrf = secrets.token_urlsafe(24)
        payload = {"u": user,
                   "exp": int(time.time()) + self.session_ttl_seconds(),
                   "csrf": csrf}
        raw = base64.urlsafe_b64encode(
            json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self.secret.encode("utf-8"), raw.encode("ascii"),
                       hashlib.sha256).hexdigest()
        return raw + "." + sig, csrf

    def parse_session(self, token):
        try:
            raw, sig = token.rsplit(".", 1)
            expected = hmac.new(self.secret.encode("utf-8"),
                                raw.encode("ascii"),
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            padded = raw + "=" * (-len(raw) % 4)
            payload = json.loads(base64.urlsafe_b64decode(padded))
            if payload.get("exp", 0) < int(time.time()):
                return None
            if payload.get("u") != self.get_setting("admin_user", "admin"):
                return None
            return payload
        except Exception:
            return None

    def check_login_rate(self, ip):
        now = time.time()
        fails = [t for t in self.login_failures.get(ip, [])
                 if now - t < 300]
        self.login_failures[ip] = fails
        return len(fails) < 10

    def record_login_failure(self, ip):
        self.login_failures.setdefault(ip, []).append(time.time())

    # ----- inbounds CRUD ---------------------------------------------------
    @staticmethod
    def _inbound_view(row):
        """Expose TLS form fields stored inside stream_json."""
        if not row:
            return row
        out = dict(row)
        try:
            extra = json.loads(out.get("stream_json") or "{}")
            if not isinstance(extra, dict):
                extra = {}
        except (TypeError, ValueError):
            extra = {}
        out["tls_sni"] = out.get("host") or ""
        alpn = extra.get("alpn", "h2,http/1.1")
        out["tls_alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
        out["tls_fingerprint"] = str(extra.get("fingerprint") or "chrome")
        out["tls_min_version"] = str(extra.get("minVersion") or "1.2")
        out["tls_max_version"] = str(extra.get("maxVersion") or "1.3")
        out["tls_reject_unknown_sni"] = 1 if extra.get(
            "rejectUnknownSni") else 0
        out["tls_ocsp_stapling"] = int(extra.get("ocspStapling") or 0)
        return out

    def list_inbounds(self):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM inbounds ORDER BY id").fetchall()
            return [self._inbound_view(dict(r)) for r in rows]
        finally:
            conn.close()

    def get_inbound(self, inbound_id):
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM inbounds WHERE id=?",
                               (inbound_id,)).fetchone()
            return self._inbound_view(dict(row)) if row else None
        finally:
            conn.close()

    def validate_inbound(self, data, existing=None):
        base = dict(existing) if existing else {}
        base.update({k: v for k, v in data.items() if v is not None})
        out = {}
        out["remark"] = _str(base.get("remark"))
        out["protocol"] = _str(base.get("protocol"), "vless").lower()
        if out["protocol"] == "hysteria2":
            out["protocol"] = "hysteria"
        if out["protocol"] not in PROTOCOLS:
            raise ApiError(400, "protocol must be one of %s"
                           % ", ".join(PROTOCOLS))
        if base.get("port") is None and out["protocol"] != "tun":
            raise ApiError(400, "port is required")
        out["port"] = _int(base.get("port") or 0, "port",
                           minimum=0 if out["protocol"] == "tun" else 1,
                           maximum=65535)
        if out["port"] == API_PORT:
            raise ApiError(400, "port %d is reserved for the Xray API"
                           % API_PORT)
        out["listen"] = _str(base.get("listen"), "0.0.0.0") or "0.0.0.0"
        out["network"] = _str(base.get("network"), "tcp").lower() \
            .replace("httpupgrade", "httpupgrade")
        if out["network"] == "raw":
            out["network"] = "tcp"
        if out["network"] == "kcp":
            out["network"] = "mkcp"
        if out["protocol"] == "hysteria":
            out["network"] = "hysteria"
        if out["protocol"] in ("wireguard", "amneziawg", "tuic", "tun",
                               "dokodemo-door", "tunnel", "socks",
                               "mixed", "http", "mtproto", "shadowsocks"):
            # These carry no selectable transport in Xray.
            if out["protocol"] != "shadowsocks":
                out["network"] = "tcp"
        if out["network"] not in NETWORKS:
            raise ApiError(400, "network must be one of %s"
                           % ", ".join(NETWORKS))
        out["security"] = _str(base.get("security"), "none").lower()
        if out["security"] == "xtls":
            out["security"] = "tls"
        if out["security"] not in SECURITIES:
            raise ApiError(400, "security must be one of %s"
                           % ", ".join(SECURITIES))
        if out["security"] == "reality" and not (
                out["protocol"] == "vless"
                and out["network"] in ("tcp", "grpc", "xhttp")):
            raise ApiError(400, "reality is only supported for "
                                "vless over tcp/grpc/xhttp")
        if out["network"] == "mkcp" and out["security"] != "none":
            raise ApiError(400, "mkcp cannot carry tls/reality")
        if out["protocol"] in ("hysteria", "tuic") and \
                out["security"] == "none":
            out["security"] = "tls"
        if out["protocol"] == "amneziawg":
            out["security"] = "none"
        out["path"] = _str(base.get("path"))
        if out["network"] in ("ws", "httpupgrade", "xhttp") \
                and not out["path"]:
            out["path"] = "/"
        if out["path"] and not out["path"].startswith("/"):
            out["path"] = "/" + out["path"]
        # The TLS form calls this SNI; it is the same host/serverName value.
        out["host"] = _str(base.get("tls_sni") or base.get("sni")
                           or base.get("host"))
        out["service_name"] = _str(base.get("service_name"))
        if out["network"] == "grpc" and not out["service_name"]:
            out["service_name"] = "grpc"
        out["tls_cert"] = _str(base.get("tls_cert")
                               or base.get("certificateFile")
                               or base.get("cert_path"))
        out["tls_key"] = _str(base.get("tls_key")
                              or base.get("keyFile")
                              or base.get("key_path"))
        tls_cert_pem = str(data.get("tls_cert_pem") or "").strip()
        tls_key_pem = str(data.get("tls_key_pem") or "").strip()
        if bool(tls_cert_pem) != bool(tls_key_pem):
            raise ApiError(400, "paste both TLS certificate and key PEM, "
                                "or neither")
        if tls_cert_pem:
            if len(tls_cert_pem) > 65536 or len(tls_key_pem) > 65536:
                raise ApiError(400, "TLS PEM is too large")
            if "-----BEGIN CERTIFICATE-----" not in tls_cert_pem or \
                    "-----END CERTIFICATE-----" not in tls_cert_pem:
                raise ApiError(400, "tls_cert_pem is not a PEM certificate")
            if "PRIVATE KEY-----" not in tls_key_pem or \
                    "-----END" not in tls_key_pem:
                raise ApiError(400, "tls_key_pem is not a PEM private key")
        if out["security"] == "tls" and not tls_cert_pem and not (
                out["tls_cert"] and out["tls_key"]):
            raise ApiError(400, "tls requires certificate/key paths "
                                "or pasted PEM")
        out["reality_dest"] = _str(base.get("reality_dest"))
        out["reality_server_names"] = ",".join(
            _split_list(base.get("reality_server_names")))
        out["reality_private_key"] = _str(base.get("reality_private_key"))
        out["reality_public_key"] = _str(base.get("reality_public_key"))
        out["reality_short_ids"] = ",".join(
            _split_list(base.get("reality_short_ids")))
        if out["security"] == "reality":
            if not out["reality_dest"]:
                out["reality_dest"] = "www.microsoft.com:443"
            if not out["reality_private_key"] or \
                    not out["reality_public_key"]:
                priv, pub = x25519_keypair()
                out["reality_private_key"] = \
                    out["reality_private_key"] or priv
                out["reality_public_key"] = \
                    out["reality_public_key"] or pub
            if not out["reality_short_ids"]:
                out["reality_short_ids"] = secrets.token_hex(4)
            if not out["reality_server_names"]:
                out["reality_server_names"] = \
                    out["reality_dest"].split(":")[0]
            if ":" not in out["reality_dest"]:
                out["reality_dest"] += ":443"
        out["method"] = _str(base.get("method"), "aes-128-gcm").lower() \
            or "aes-128-gcm"
        if out["method"] not in SS_METHODS:
            raise ApiError(400, "method must be one of %s"
                           % ", ".join(SS_METHODS))
        out["sniffing"] = 1 if _bool(base.get("sniffing"), True) else 0
        out["enable"] = 1 if _bool(base.get("enable"), True) else 0
        if data.get("total_bytes") is not None:
            out["total_bytes"] = _int(data.get("total_bytes"),
                                      "total_bytes", minimum=0)
        elif data.get("quota_gb") is not None or \
                data.get("total_gb") is not None:
            out["total_bytes"] = int(
                float(data.get("quota_gb", data.get("total_gb")))
                * 1024 ** 3)
        else:
            out["total_bytes"] = _int(base.get("total_bytes"),
                                      "total_bytes", minimum=0)
        if data.get("expiry_ts") is not None:
            out["expiry_ts"] = _int(data.get("expiry_ts"), "expiry_ts",
                                    minimum=0)
        elif data.get("days") is not None:
            days = _int(data.get("days"), "days", minimum=0)
            out["expiry_ts"] = int(time.time()) + days * 86400 if days else 0
        else:
            out["expiry_ts"] = _int(base.get("expiry_ts"), "expiry_ts",
                                    minimum=0)
        out["reset_day"] = _int(base.get("reset_day"), "reset_day",
                                minimum=0, maximum=31)
        out["password"] = _str(base.get("password"))
        if out["protocol"] == "shadowsocks" and \
                out["method"].startswith("2022-") and not out["password"]:
            # SS-2022 server key: base64 of 16/32 random bytes.
            size = 16 if "aes-128" in out["method"] else 32
            out["password"] = base64.b64encode(
                secrets.token_bytes(size)).decode("ascii")
        if out["protocol"] in ("wireguard", "amneziawg") and \
                not out["password"]:
            out["password"] = wireguard_keypair()[0]
        for field in ("settings_json", "stream_json", "sniffing_json"):
            value = base.get(field)
            out[field] = json.dumps(_json_obj(value, field),
                                    ensure_ascii=False) \
                if value not in (None, "") else ""
        for field in ("fallbacks_json", "external_proxy_json"):
            value = base.get(field)
            out[field] = json.dumps(_json_list(value, field),
                                    ensure_ascii=False) \
                if value not in (None, "") else ""
        tag = _str(base.get("tag"))
        if not tag:
            tag = "inbound-%d" % out["port"] if out["port"] else \
                "inbound-%s" % out["protocol"]
        if not re.match(r"^[A-Za-z0-9_.\-]+$", tag):
            raise ApiError(400, "tag may only contain letters, digits, _ . -")
        out["tag"] = tag
        # Dedicated TLS form fields live in stream_json, where the Xray
        # config builder already reads alpn/minVersion/etc.
        stream_extra = json.loads(out["stream_json"] or "{}")
        tls_options = {
            "tls_alpn": "alpn", "alpn": "alpn",
            "tls_fingerprint": "fingerprint", "fingerprint": "fingerprint",
            "tls_min_version": "minVersion",
            "tls_max_version": "maxVersion",
            "tls_reject_unknown_sni": "rejectUnknownSni",
            "tls_ocsp_stapling": "ocspStapling",
        }
        for field, key in tls_options.items():
            if field in data and data.get(field) not in (None, ""):
                value = data[field]
                if key in ("rejectUnknownSni",):
                    value = _bool(value, False)
                elif key == "ocspStapling":
                    value = _int(value, field, minimum=0)
                else:
                    value = _str(value)
                stream_extra[key] = value
        if stream_extra:
            out["stream_json"] = json.dumps(stream_extra,
                                            ensure_ascii=False)
        if tls_cert_pem:
            cert_dir = os.path.join(os.path.abspath(self.config.data_dir),
                                    "certs")
            os.makedirs(cert_dir, exist_ok=True)
            try:
                os.chmod(cert_dir, 0o700)
            except OSError:
                pass
            safe_tag = re.sub(r"[^A-Za-z0-9_.-]", "_", tag)
            for suffix, pem, attr in (("cert", tls_cert_pem, "tls_cert"),
                                      ("key", tls_key_pem, "tls_key")):
                path = os.path.join(cert_dir,
                                    "%s-%s.pem" % (safe_tag, suffix))
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                             0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(pem + "\n")
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                out[attr] = path
        return out

    def generate_self_signed_cert(self, domain="", days=3650):
        """Create a self-signed TLS cert with openssl; return its paths."""
        domain = _str(domain) or self.public_host() or "localhost"
        domain = domain.split(":")[0].strip().lower()
        if not re.match(r"^[A-Za-z0-9_.-]+$", domain) or ".." in domain:
            raise ApiError(400, "invalid domain for certificate")
        days = _int(days or 3650, "days", minimum=1, maximum=36500)
        openssl = shutil.which("openssl")
        if not openssl:
            raise ApiError(500, "openssl is not installed on the server")
        cert_dir = os.path.join(os.path.abspath(self.config.data_dir),
                                "certs")
        os.makedirs(cert_dir, exist_ok=True)
        try:
            os.chmod(cert_dir, 0o700)
        except OSError:
            pass
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", domain)
        cert_path = os.path.join(cert_dir, "auto-%s-cert.pem" % safe)
        key_path = os.path.join(cert_dir, "auto-%s-key.pem" % safe)
        is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain))
        san = ("IP:" if is_ip else "DNS:") + domain
        base_cmd = [openssl, "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-keyout", key_path, "-out", cert_path,
                    "-days", str(days), "-subj", "/CN=" + domain]
        result = subprocess.run(base_cmd + ["-addext",
                                            "subjectAltName=" + san],
                                capture_output=True, text=True, timeout=60)
        if result.returncode != 0:  # very old openssl without -addext
            result = subprocess.run(base_cmd, capture_output=True,
                                    text=True, timeout=60)
        if result.returncode != 0 or not os.path.isfile(cert_path):
            raise ApiError(500, "openssl failed: "
                           + (result.stderr or "")[-300:])
        for path in (cert_path, key_path):
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return {"tls_cert": cert_path, "tls_key": key_path,
                "sni": domain, "self_signed": True, "days": days}

    def create_inbound(self, data):
        values = self.validate_inbound(data)
        conn = self.connect()
        try:
            dup = conn.execute(
                "SELECT id FROM inbounds WHERE port=? AND listen=?",
                (values["port"], values["listen"])).fetchone() \
                if values["port"] else None
            if dup:
                raise ApiError(409, "an inbound already uses %s:%d"
                               % (values["listen"], values["port"]))
            cols = list(values.keys())
            try:
                cur = conn.execute(
                    "INSERT INTO inbounds(%s) VALUES(%s)"
                    % (",".join(cols), ",".join("?" * len(cols))),
                    [values[c] for c in cols])
            except sqlite3.IntegrityError as exc:
                raise ApiError(409, "tag already exists (%s)" % exc)
            conn.commit()
            inbound_id = cur.lastrowid
        finally:
            conn.close()
        result = self.apply_changes()
        return self.get_inbound(inbound_id), result

    def update_inbound(self, inbound_id, data):
        existing = self.get_inbound(inbound_id)
        if not existing:
            raise ApiError(404, "inbound not found")
        values = self.validate_inbound(data, existing)
        conn = self.connect()
        try:
            dup = conn.execute(
                "SELECT id FROM inbounds WHERE port=? AND listen=? AND id<>?",
                (values["port"], values["listen"], inbound_id)).fetchone() \
                if values["port"] else None
            if dup:
                raise ApiError(409, "an inbound already uses %s:%d"
                               % (values["listen"], values["port"]))
            cols = list(values.keys())
            try:
                conn.execute(
                    "UPDATE inbounds SET %s WHERE id=?"
                    % ",".join("%s=?" % c for c in cols),
                    [values[c] for c in cols] + [inbound_id])
            except sqlite3.IntegrityError as exc:
                raise ApiError(409, "tag already exists (%s)" % exc)
            conn.commit()
        finally:
            conn.close()
        result = self.apply_changes()
        return self.get_inbound(inbound_id), result

    def delete_inbound(self, inbound_id):
        if not self.get_inbound(inbound_id):
            raise ApiError(404, "inbound not found")
        conn = self.connect()
        try:
            # A multi-inbound client survives losing one attachment:
            # move its primary inbound to another attached inbound.
            for row in conn.execute(
                    "SELECT id FROM clients WHERE inbound_id=?",
                    (inbound_id,)).fetchall():
                other = conn.execute(
                    "SELECT inbound_id FROM client_inbounds "
                    "WHERE client_id=? AND inbound_id<>? "
                    "ORDER BY inbound_id LIMIT 1",
                    (row["id"], inbound_id)).fetchone()
                if other:
                    conn.execute(
                        "UPDATE clients SET inbound_id=? WHERE id=?",
                        (other["inbound_id"], row["id"]))
            conn.execute("DELETE FROM inbounds WHERE id=?", (inbound_id,))
            conn.commit()
        finally:
            conn.close()
        return self.apply_changes()

    # ----- clients CRUD ----------------------------------------------------
    def _client_view(self, row, conn=None):
        out = dict(row)
        own = conn is None
        conn = conn or self.connect()
        try:
            ids = [r[0] for r in conn.execute(
                "SELECT inbound_id FROM client_inbounds WHERE client_id=? "
                "ORDER BY inbound_id", (out["id"],)).fetchall()]
        finally:
            if own:
                conn.close()
        if out.get("inbound_id") and out["inbound_id"] not in ids:
            ids.insert(0, out["inbound_id"])
        out["inbound_ids"] = ids
        out["attached_inbound_ids"] = list(ids)
        out["attached_inbounds"] = list(ids)
        return out

    def list_clients(self, inbound_id=None):
        conn = self.connect()
        try:
            if inbound_id is not None:
                rows = conn.execute(
                    "SELECT DISTINCT c.* FROM clients c "
                    "LEFT JOIN client_inbounds ci ON ci.client_id=c.id "
                    "WHERE c.inbound_id=? OR ci.inbound_id=? ORDER BY c.id",
                    (inbound_id, inbound_id)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM clients ORDER BY id").fetchall()
            return [self._client_view(r, conn) for r in rows]
        finally:
            conn.close()

    def get_client(self, client_id):
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM clients WHERE id=?",
                               (client_id,)).fetchone()
            return self._client_view(row, conn) if row else None
        finally:
            conn.close()

    def validate_client(self, data, existing=None):
        base = dict(existing) if existing else {}
        base.update({k: v for k, v in data.items() if v is not None})
        out = {}
        raw_attached = None
        for key in ("inbound_ids", "attached_inbound_ids",
                    "attached_inbounds"):
            if data.get(key) is not None:
                raw_attached = data.get(key)
                break
        if raw_attached is not None:
            if isinstance(raw_attached, (int, str)):
                raw_attached = _split_list(str(raw_attached).replace(
                    ",", " "))
            attached = []
            for item in raw_attached or []:
                if isinstance(item, dict):
                    item = item.get("id")
                iid = _int(item, "inbound_ids", minimum=1)
                if iid not in attached:
                    attached.append(iid)
            if not attached:
                raise ApiError(400, "select at least one inbound "
                                    "(attached inbounds)")
            primary = data.get("inbound_id")
            out["inbound_id"] = int(primary) if primary is not None \
                and int(primary) in attached else attached[0]
        elif existing and data.get("inbound_id") is None:
            attached = list(existing.get("inbound_ids")
                            or [existing["inbound_id"]])
            out["inbound_id"] = existing["inbound_id"]
            if out["inbound_id"] not in attached:
                attached.insert(0, out["inbound_id"])
        else:
            if base.get("inbound_id") is None:
                raise ApiError(400, "inbound_id is required")
            out["inbound_id"] = _int(base.get("inbound_id"), "inbound_id",
                                     minimum=1)
            attached = [out["inbound_id"]]
        for iid in attached:
            if not self.get_inbound(iid):
                raise ApiError(400, "inbound_id %d does not exist" % iid)
        out["_inbound_ids"] = attached
        name = _str(base.get("name") or base.get("email"))
        if not name:
            raise ApiError(400, "name is required")
        if len(name) > 128 or any(c in name for c in ">>> \t\r\n"):
            raise ApiError(400, "name must be <=128 chars, no spaces or >>>")
        out["name"] = name
        out["email"] = _str(base.get("email")) or name
        uid = _str(base.get("uuid"))
        if uid:
            try:
                uid = str(uuid_mod.UUID(uid))
            except ValueError:
                raise ApiError(400, "uuid is not a valid UUID")
        else:
            uid = str(uuid_mod.uuid4())
        out["uuid"] = uid
        out["password"] = _str(base.get("password")) \
            or secrets.token_urlsafe(18)
        out["sub_id"] = _str(base.get("sub_id")) or secrets.token_hex(8)
        if not re.match(r"^[A-Za-z0-9_.\-]+$", out["sub_id"]):
            raise ApiError(400, "sub_id may only contain letters, digits, _ . -")
        # Quota: total_bytes wins; quota_gb/total_gb is a convenience.
        if data.get("total_bytes") is not None:
            out["total_bytes"] = _int(data.get("total_bytes"), "total_bytes",
                                      minimum=0)
        elif data.get("quota_gb") is not None or \
                data.get("total_gb") is not None:
            gb = data.get("quota_gb", data.get("total_gb"))
            try:
                gb = float(gb)
            except (TypeError, ValueError):
                raise ApiError(400, "quota_gb must be a number")
            if gb < 0:
                raise ApiError(400, "quota_gb must be >= 0")
            out["total_bytes"] = int(gb * 1024 ** 3)
        else:
            out["total_bytes"] = _int(base.get("total_bytes"), "total_bytes",
                                      minimum=0)
        # Expiry: expiry_ts wins; days/expire_days convenience (from now).
        if data.get("expiry_ts") is not None:
            out["expiry_ts"] = _int(data.get("expiry_ts"), "expiry_ts")
        elif data.get("days") is not None or \
                data.get("expire_days") is not None:
            days = _int(data.get("days", data.get("expire_days")), "days")
            if days > 0:
                out["expiry_ts"] = int(time.time()) + days * 86400
            elif days < 0:
                # convention: negative = starts after first use.
                out["expiry_ts"] = days * 86400
            else:
                out["expiry_ts"] = 0
        else:
            out["expiry_ts"] = _int(base.get("expiry_ts"), "expiry_ts")
        out["enable"] = 1 if _bool(base.get("enable"), True) else 0
        out["limit_ip"] = _int(base.get("limit_ip"), "limit_ip", minimum=0)
        out["comment"] = _str(base.get("comment"))
        out["tg_id"] = _str(base.get("tg_id") or base.get("tgId"))
        gid = base.get("group_id")
        out["group_id"] = _int(gid, "group_id", minimum=1) \
            if gid not in (None, "", 0) else None
        if "group" in data:
            gname = _str(data.get("group")).strip()
            if not gname:
                out["group_id"] = None
            else:
                match = [g for g in self.list_groups()
                         if g["name"] == gname]
                out["group_id"] = match[0]["id"] if match else \
                    self.create_group({"name": gname})["id"]
        out["auto_renewal"] = _str(base.get("auto_renewal")).lower()
        if out["auto_renewal"] == "disabled":
            out["auto_renewal"] = ""
        if out["auto_renewal"] not in ("", "daily", "weekly", "monthly"):
            raise ApiError(400, "auto_renewal must be disabled, daily, "
                                "weekly or monthly")
        out["host_rule_override"] = _str(base.get("host_rule_override"))
        out["flow"] = _str(base.get("flow"))
        if out["flow"] not in FLOWS:
            raise ApiError(400, "flow must be one of %s"
                           % ", ".join(f or "(none)" for f in FLOWS))
        attached_inbounds = [self.get_inbound(i)
                             for i in out["_inbound_ids"]]
        inbound = attached_inbounds[0] if attached_inbounds else None
        if out["flow"] and not any(
                ib and ib["protocol"] in ("vless", "trojan")
                for ib in attached_inbounds):
            out["flow"] = ""
        out["reset_days"] = _int(base.get("reset_days")
                                 or base.get("reset"), "reset_days",
                                 minimum=0)
        out["hwid_limit"] = _int(base.get("hwid_limit"), "hwid_limit",
                                 minimum=0)
        out["trusted_ips"] = ",".join(
            _split_list(base.get("trusted_ips")))
        out["private_key"] = _str(base.get("private_key"))
        out["public_key"] = _str(base.get("public_key"))
        out["allowed_ips"] = _str(base.get("allowed_ips"))
        if any(ib and ib["protocol"] in ("wireguard", "amneziawg")
               for ib in attached_inbounds):
            if not out["private_key"] or not out["public_key"]:
                priv, pub = wireguard_keypair()
                out["private_key"] = out["private_key"] or priv
                out["public_key"] = out["public_key"] or pub
            if not out["allowed_ips"]:
                count = len(self.list_clients(out["inbound_id"]))
                out["allowed_ips"] = "10.0.0.%d/32" % (count + 2)
        ss2022 = next((ib for ib in attached_inbounds if ib and
                       ib["protocol"] == "shadowsocks" and
                       (ib.get("method") or "").startswith("2022-")), None)
        if ss2022:
            inbound = ss2022
            # SS-2022 per-user key must be base64 of the right length.
            size = 16 if "aes-128" in inbound["method"] else 32
            try:
                ok = len(base64.b64decode(out["password"],
                                          validate=True)) == size
            except Exception:
                ok = False
            if not ok:
                out["password"] = base64.b64encode(
                    secrets.token_bytes(size)).decode("ascii")
        mt_ib = next((ib for ib in attached_inbounds
                      if ib and ib["protocol"] == "mtproto"), None)
        if mt_ib:
            inbound = mt_ib
            pw = out["password"]
            if pw.startswith(("ee", "dd")) and len(pw) >= 34:
                pass  # FakeTLS (ee) / padded (dd) secret kept as-is
            elif re.fullmatch(r"[0-9a-fA-F]{32}", pw or ""):
                domain = (inbound.get("host") or "www.google.com")
                out["password"] = "ee" + pw.lower() + \
                    domain.encode("utf-8").hex()
            else:
                domain = (inbound.get("host") or "www.google.com")
                out["password"] = "ee" + secrets.token_hex(16) + \
                    domain.encode("utf-8").hex()
        return out

    def create_client(self, data):
        values = self.validate_client(data)
        attached = values.pop("_inbound_ids")
        values["created"] = int(time.time())
        conn = self.connect()
        try:
            cols = list(values.keys())
            try:
                cur = conn.execute(
                    "INSERT INTO clients(%s) VALUES(%s)"
                    % (",".join(cols), ",".join("?" * len(cols))),
                    [values[c] for c in cols])
            except sqlite3.IntegrityError:
                raise ApiError(409, "client name/email already exists "
                                    "(names are globally unique)")
            client_id = cur.lastrowid
            conn.executemany(
                "INSERT OR IGNORE INTO client_inbounds"
                "(client_id,inbound_id) VALUES(?,?)",
                [(client_id, iid) for iid in attached])
            conn.commit()
        finally:
            conn.close()
        result = self.apply_changes()
        created = self.get_client(client_id)
        result["node_sync"] = self.sync_client_to_nodes(created)
        return created, result

    def update_client(self, client_id, data):
        existing = self.get_client(client_id)
        if not existing:
            raise ApiError(404, "client not found")
        values = self.validate_client(data, existing)
        attached = values.pop("_inbound_ids")
        conn = self.connect()
        try:
            cols = list(values.keys())
            try:
                conn.execute(
                    "UPDATE clients SET %s WHERE id=?"
                    % ",".join("%s=?" % c for c in cols),
                    [values[c] for c in cols] + [client_id])
                conn.execute("DELETE FROM client_inbounds "
                             "WHERE client_id=?", (client_id,))
                conn.executemany(
                    "INSERT OR IGNORE INTO client_inbounds"
                    "(client_id,inbound_id) VALUES(?,?)",
                    [(client_id, iid) for iid in attached])
            except sqlite3.IntegrityError:
                raise ApiError(409, "client name/email already exists "
                                    "(names are globally unique)")
            conn.commit()
        finally:
            conn.close()
        result = self.apply_changes()
        updated = self.get_client(client_id)
        result["node_sync"] = self.sync_client_to_nodes(updated)
        return updated, result

    def delete_client(self, client_id):
        existing = self.get_client(client_id)
        if not existing:
            raise ApiError(404, "client not found")
        conn = self.connect()
        try:
            conn.execute("DELETE FROM clients WHERE id=?", (client_id,))
            conn.commit()
        finally:
            conn.close()
        result = self.apply_changes()
        result["node_sync"] = self.sync_client_to_nodes(
            existing, "delete")
        return result

    def reset_traffic(self, client_id):
        if not self.get_client(client_id):
            raise ApiError(404, "client not found")
        conn = self.connect()
        try:
            conn.execute("UPDATE clients SET up=0, down=0 WHERE id=?",
                         (client_id,))
            conn.commit()
        finally:
            conn.close()
        result = self.apply_changes()
        return self.get_client(client_id), result

    # ----- bulk / clone / groups / search ----------------------------------
    def clone_inbound(self, inbound_id, data=None):
        data = data or {}
        src = self.get_inbound(inbound_id)
        if not src:
            raise ApiError(404, "inbound not found")
        payload = dict(src)
        payload.pop("id", None)
        payload.pop("up", None)
        payload.pop("down", None)
        payload["port"] = data.get("port") or (src["port"] + 1
                                               if src["port"] else 0)
        payload["remark"] = data.get("remark") or \
            ((src["remark"] or src["tag"]) + " copy")
        payload["tag"] = data.get("tag") or ""
        inbound, result = self.create_inbound(payload)
        copied = 0
        if _bool(data.get("copy_clients"), False):
            for c in self.list_clients(inbound_id):
                item = dict(c)
                item.pop("id", None)
                item["inbound_id"] = inbound["id"]
                item["name"] = c["name"] + "-copy"
                item["email"] = item["name"]
                item["uuid"] = ""
                item["sub_id"] = ""
                try:
                    self.create_client(item)
                    copied += 1
                except ApiError:
                    pass
        return inbound, {"xray": result, "clients_copied": copied}

    def reset_inbound_traffic(self, inbound_id):
        if not self.get_inbound(inbound_id):
            raise ApiError(404, "inbound not found")
        conn = self.connect()
        try:
            conn.execute("UPDATE inbounds SET up=0, down=0 WHERE id=?",
                         (inbound_id,))
            conn.execute("UPDATE clients SET up=0, down=0 "
                         "WHERE inbound_id=?", (inbound_id,))
            conn.commit()
        finally:
            conn.close()
        return self.apply_changes()

    def bulk_create_clients(self, data):
        count = _int(data.get("count"), "count", minimum=1, maximum=500)
        prefix = _str(data.get("prefix") or data.get("name") or "user")
        start = _int(data.get("start"), "start", default=1, minimum=0)
        created, errors = [], []
        for i in range(count):
            item = dict(data)
            item.pop("count", None)
            item.pop("prefix", None)
            item.pop("start", None)
            item["name"] = "%s%d" % (prefix, start + i)
            item["email"] = item["name"]
            item["uuid"] = ""
            item["password"] = ""
            item["sub_id"] = _str(data.get("sub_id")) or ""
            try:
                client, _ = self.create_client(item)
                created.append(client)
            except ApiError as exc:
                errors.append({"name": item["name"], "error": exc.message})
        return created, errors

    def bulk_clients(self, action, ids=None):
        ids = [int(i) for i in (ids or [])]
        now = int(time.time())
        conn = self.connect()
        try:
            if action == "delete-depleted":
                rows = conn.execute("SELECT * FROM clients").fetchall()
                ids = [r["id"] for r in rows
                       if (r["total_bytes"] and
                           r["up"] + r["down"] >= r["total_bytes"])
                       or (0 < r["expiry_ts"] <= now)]
            if not ids:
                return 0
            marks = ",".join("?" * len(ids))
            if action == "delete" or action == "delete-depleted":
                cur = conn.execute(
                    "DELETE FROM clients WHERE id IN (%s)" % marks, ids)
            elif action == "enable":
                cur = conn.execute(
                    "UPDATE clients SET enable=1 WHERE id IN (%s)" % marks,
                    ids)
            elif action == "disable":
                cur = conn.execute(
                    "UPDATE clients SET enable=0 WHERE id IN (%s)" % marks,
                    ids)
            elif action == "reset-traffic":
                cur = conn.execute(
                    "UPDATE clients SET up=0, down=0 WHERE id IN (%s)"
                    % marks, ids)
            else:
                raise ApiError(400, "unknown bulk action %s" % action)
            conn.commit()
            changed = cur.rowcount
        finally:
            conn.close()
        self.apply_changes()
        return changed

    def list_groups(self):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT g.*, COUNT(c.id) AS client_count "
                "FROM client_groups g LEFT JOIN clients c "
                "ON c.group_id=g.id GROUP BY g.id ORDER BY g.id").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def create_group(self, data):
        name = _str(data.get("name"))
        if not name:
            raise ApiError(400, "group name is required")
        conn = self.connect()
        try:
            try:
                cur = conn.execute(
                    "INSERT INTO client_groups(name,comment) VALUES(?,?)",
                    (name, _str(data.get("comment"))))
            except sqlite3.IntegrityError:
                raise ApiError(409, "group already exists")
            conn.commit()
            gid = cur.lastrowid
        finally:
            conn.close()
        return [g for g in self.list_groups() if g["id"] == gid][0]

    def delete_group(self, group_id):
        conn = self.connect()
        try:
            conn.execute("UPDATE clients SET group_id=NULL "
                         "WHERE group_id=?", (group_id,))
            cur = conn.execute("DELETE FROM client_groups WHERE id=?",
                               (group_id,))
            conn.commit()
            if not cur.rowcount:
                raise ApiError(404, "group not found")
        finally:
            conn.close()
        return True

    def search(self, query):
        q = "%" + _str(query).lower() + "%"
        conn = self.connect()
        try:
            inbounds = [dict(r) for r in conn.execute(
                "SELECT * FROM inbounds WHERE lower(remark) LIKE ? "
                "OR lower(tag) LIKE ? OR lower(protocol) LIKE ?",
                (q, q, q)).fetchall()]
            clients = [dict(r) for r in conn.execute(
                "SELECT * FROM clients WHERE lower(name) LIKE ? "
                "OR lower(email) LIKE ? OR lower(comment) LIKE ? "
                "OR lower(sub_id) LIKE ?", (q, q, q, q)).fetchall()]
        finally:
            conn.close()
        return {"inbounds": inbounds, "clients": clients}

    def online_clients(self):
        now = int(time.time())
        window = max(120, (self.config.stats_interval or 60) * 2)
        return [c for c in self.list_clients()
                if c.get("last_online")
                and now - c["last_online"] <= window]

    # ----- Xray config generation ------------------------------------------
    def _inbound_settings(self, ib, clients):
        proto = ib["protocol"]
        extra = _json_obj(ib.get("settings_json") or "", "settings_json") \
            if ib.get("settings_json") else {}
        fallbacks = _json_list(ib.get("fallbacks_json") or "",
                               "fallbacks_json") \
            if ib.get("fallbacks_json") else []
        if proto == "vless":
            settings = {
                "clients": [{"id": c["uuid"], "email": c["name"],
                             "flow": c.get("flow") or ""}
                            for c in clients],
                "decryption": extra.pop("decryption", "none"),
            }
            if fallbacks:
                settings["fallbacks"] = fallbacks
        elif proto == "vmess":
            settings = {
                "clients": [{"id": c["uuid"],
                             "alterId": int(extra.pop("alterId", 0) or 0),
                             "email": c["name"],
                             "security": extra.pop("security", "auto")}
                            for c in clients],
            }
        elif proto == "trojan":
            settings = {
                "clients": [{"password": c["password"],
                             "email": c["name"],
                             "flow": c.get("flow") or ""}
                            for c in clients],
            }
            if fallbacks:
                settings["fallbacks"] = fallbacks
        elif proto == "shadowsocks":
            method = ib.get("method") or "aes-128-gcm"
            if method.startswith("2022-"):
                settings = {
                    "method": method,
                    "password": ib.get("password") or "",
                    "network": extra.pop("network", "tcp,udp"),
                    "clients": [{"password": c["password"],
                                 "email": c["name"]} for c in clients],
                }
            else:
                if not clients:
                    return None
                settings = {
                    "method": method,
                    "password": clients[0]["password"],
                    "network": extra.pop("network", "tcp,udp"),
                }
        elif proto == "wireguard":
            settings = {
                "secretKey": ib.get("password") or "",
                "peers": [{"publicKey": c.get("public_key") or "",
                           "allowedIPs": _split_list(
                               c.get("allowed_ips"))
                           or ["10.0.0.2/32"],
                           "email": c["name"]} for c in clients],
                "mtu": int(extra.pop("mtu", 1420) or 1420),
            }
        elif proto == "hysteria":
            settings = {
                "version": 2,
                "clients": [{"auth": c["password"], "email": c["name"]}
                            for c in clients],
            }
        elif proto in ("socks", "mixed"):
            settings = {
                "auth": "password" if clients else "noauth",
                "accounts": [{"user": c["name"], "pass": c["password"]}
                             for c in clients],
                "udp": bool(extra.pop("udp", True)),
                "ip": extra.pop("ip", "127.0.0.1"),
            }
        elif proto == "http":
            settings = {
                "accounts": [{"user": c["name"], "pass": c["password"]}
                             for c in clients],
                "allowTransparent": bool(
                    extra.pop("allowTransparent", False)),
            }
        elif proto in ("dokodemo-door", "tunnel"):
            settings = {
                "address": extra.pop("address", "127.0.0.1"),
                "port": int(extra.pop("port", 80) or 80),
                "network": extra.pop("network", "tcp,udp"),
                "followRedirect": bool(extra.pop("followRedirect", False)),
                "userLevel": int(extra.pop("userLevel", 0) or 0),
            }
        elif proto == "tun":
            settings = {
                "name": extra.pop("name", "xray0"),
                "mtu": int(extra.pop("mtu", 1500) or 1500),
                "gateway": extra.pop("gateway", ["172.19.0.1/30"]),
                "dns": extra.pop("dns", ["1.1.1.1"]),
                "autoSystemRoutingTable": extra.pop(
                    "autoSystemRoutingTable", ["0.0.0.0/0"]),
                "autoOutboundsInterface": extra.pop(
                    "autoOutboundsInterface", ""),
            }
        elif proto == "mtproto":
            adtag = extra.pop("adtag", "") or \
                self.panel_settings().get("mtproto_adtag") or ""
            settings = {
                "users": [{"secret": c["password"], "email": c["name"]}
                          for c in clients],
            }
            if adtag:
                settings["adtag"] = adtag
        elif proto in SIDECAR_PROTOCOLS:
            return None  # served by sidecar config, not Xray core
        else:
            settings = {}
        return _deep_merge(settings, extra)

    def build_xray_config(self, now=None):
        now = int(time.time()) if now is None else now
        settings = self.panel_settings()
        template = {}
        if settings.get("xray_template_json"):
            try:
                template = _json_obj(settings["xray_template_json"],
                                     "xray_template_json")
            except ApiError:
                template = {}
        inbounds = [{
            "tag": "api", "listen": "127.0.0.1", "port": API_PORT,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        }]
        for ib in self.list_inbounds():
            if not ib["enable"]:
                continue
            if ib.get("expiry_ts") and ib["expiry_ts"] <= now:
                continue
            if ib.get("total_bytes") and \
                    (ib.get("up", 0) + ib.get("down", 0)) \
                    >= ib["total_bytes"]:
                continue
            clients = [c for c in self.list_clients(ib["id"])
                       if client_active(c, now)]
            ib_settings = self._inbound_settings(ib, clients)
            if ib_settings is None:
                continue
            proto = ib["protocol"]
            xray_proto = {"mixed": "socks", "tunnel": "dokodemo-door",
                          "hysteria2": "hysteria"}.get(proto, proto)
            entry = {
                "tag": ib["tag"], "listen": ib["listen"],
                "port": ib["port"], "protocol": xray_proto,
                "settings": ib_settings,
            }
            if proto not in ("wireguard", "tun", "dokodemo-door",
                             "tunnel", "mtproto"):
                entry["streamSettings"] = self._stream_settings(ib)
            if ib["sniffing"]:
                sniff = {"enabled": True,
                         "destOverride": ["http", "tls", "quic"],
                         "metadataOnly": False, "routeOnly": False}
                if ib.get("sniffing_json"):
                    try:
                        sniff = _deep_merge(sniff, _json_obj(
                            ib["sniffing_json"], "sniffing_json"))
                    except ApiError:
                        pass
                entry["sniffing"] = sniff
            inbounds.append(entry)
        config = {
            "log": {"loglevel": settings.get("log_level") or "warning",
                    "access": settings.get("access_log") or "",
                    "error": settings.get("error_log") or ""},
            "api": {"tag": "api",
                    "services": ["HandlerService", "StatsService",
                                 "LoggerService"]},
            "stats": {},
            "policy": {
                "levels": {"0": {"statsUserUplink": True,
                                 "statsUserDownlink": True,
                                 "statsUserOnline": True}},
                "system": {"statsInboundUplink": True,
                           "statsInboundDownlink": True,
                           "statsOutboundUplink": True,
                           "statsOutboundDownlink": True},
            },
            "inbounds": inbounds,
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [{"type": "field", "inboundTag": ["api"],
                           "outboundTag": "api"}],
            },
        }
        # Xray template (full template): log/dns/routing/outbounds/policy/
        # observatory/reverse/fakedns etc. override/merge, but generated
        # inbounds and the api inbound always stay authoritative.
        for key, value in template.items():
            if key in ("inbounds", "api", "stats"):
                continue
            if key == "routing" and isinstance(value, dict):
                routing = _deep_merge(config["routing"], value)
                rules = list(value.get("rules") or [])
                api_rule = {"type": "field", "inboundTag": ["api"],
                            "outboundTag": "api"}
                if api_rule not in rules:
                    rules.insert(0, api_rule)
                routing["rules"] = rules
                config["routing"] = routing
            elif isinstance(value, dict) and \
                    isinstance(config.get(key), dict):
                config[key] = _deep_merge(config[key], value)
            else:
                config[key] = value
        return config

    def _stream_settings(self, ib):
        extra = {}
        if ib.get("stream_json"):
            try:
                extra = _json_obj(ib["stream_json"], "stream_json")
            except ApiError:
                extra = {}
        network = ib["network"]
        stream = {"network": network, "security": ib["security"]}
        if network == "tcp":
            stream["tcpSettings"] = extra.pop(
                "tcpSettings", {"header": {"type": "none"}})
        elif network == "ws":
            ws = {"path": ib["path"] or "/",
                  "acceptProxyProtocol": bool(
                      extra.pop("acceptProxyProtocol", False))}
            if ib["host"]:
                ws["headers"] = {"Host": ib["host"]}
            if extra.get("heartbeatPeriod"):
                ws["heartbeatPeriod"] = extra.pop("heartbeatPeriod")
            stream["wsSettings"] = _deep_merge(
                ws, extra.pop("wsSettings", {}))
        elif network == "grpc":
            grpc = {"serviceName": ib["service_name"] or "grpc",
                    "multiMode": bool(extra.pop("multiMode", False)),
                    "idle_timeout": int(extra.pop("idle_timeout", 60)
                                        or 60),
                    "health_check_timeout": int(
                        extra.pop("health_check_timeout", 20) or 20),
                    "permit_without_stream": bool(
                        extra.pop("permit_without_stream", False)),
                    "initial_windows_size": int(
                        extra.pop("initial_windows_size", 0) or 0)}
            if ib["host"]:
                grpc["authority"] = ib["host"]
            stream["grpcSettings"] = _deep_merge(
                grpc, extra.pop("grpcSettings", {}))
        elif network == "httpupgrade":
            hu = {"path": ib["path"] or "/",
                  "acceptProxyProtocol": bool(
                      extra.pop("acceptProxyProtocol", False))}
            if ib["host"]:
                hu["host"] = ib["host"]
            stream["httpupgradeSettings"] = _deep_merge(
                hu, extra.pop("httpupgradeSettings", {}))
        elif network == "xhttp":
            xh = {"path": ib["path"] or "/",
                  "mode": extra.pop("mode", "auto")}
            if ib["host"]:
                xh["host"] = ib["host"]
            stream["xhttpSettings"] = _deep_merge(
                xh, extra.pop("xhttpSettings", {}))
        elif network == "mkcp":
            kcp = {"mtu": int(extra.pop("mtu", 1350) or 1350),
                   "tti": int(extra.pop("tti", 50) or 50),
                   "uplinkCapacity": int(
                       extra.pop("uplinkCapacity", 5) or 5),
                   "downlinkCapacity": int(
                       extra.pop("downlinkCapacity", 20) or 20),
                   "congestion": bool(extra.pop("congestion", False)),
                   "readBufferSize": int(
                       extra.pop("readBufferSize", 2) or 2),
                   "writeBufferSize": int(
                       extra.pop("writeBufferSize", 2) or 2),
                   "header": {"type": extra.pop("headerType", "none")}}
            if extra.get("seed"):
                kcp["seed"] = extra.pop("seed")
            stream["kcpSettings"] = _deep_merge(
                kcp, extra.pop("kcpSettings", {}))
        elif network == "hysteria":
            stream["hysteriaSettings"] = _deep_merge(
                {"version": 2,
                 "udpIdleTimeout": int(
                     extra.pop("udpIdleTimeout", 60) or 60)},
                extra.pop("hysteriaSettings", {}))
        if ib["security"] == "tls":
            tls = {"certificates": [{
                "certificateFile": ib["tls_cert"],
                "keyFile": ib["tls_key"],
                "ocspStapling": int(extra.pop("ocspStapling", 0) or 0)}],
                "alpn": _split_list(extra.pop("alpn", "h2,http/1.1")),
                "minVersion": extra.pop("minVersion", "1.2"),
                "maxVersion": extra.pop("maxVersion", "1.3"),
                "rejectUnknownSni": bool(
                    extra.pop("rejectUnknownSni", False)),
                "enableSessionResumption": bool(
                    extra.pop("enableSessionResumption", False))}
            if ib["host"]:
                tls["serverName"] = ib["host"]
            if extra.get("cipherSuites"):
                tls["cipherSuites"] = extra.pop("cipherSuites")
            stream["tlsSettings"] = _deep_merge(
                tls, extra.pop("tlsSettings", {}))
        elif ib["security"] == "reality":
            reality = {
                "show": False, "dest": ib["reality_dest"], "xver": 0,
                "serverNames": _split_list(ib["reality_server_names"]),
                "privateKey": ib["reality_private_key"],
                "shortIds": _split_list(ib["reality_short_ids"]) or [""],
                "maxTimeDiff": int(extra.pop("maxTimeDiff", 0) or 0),
            }
            extra.pop("spiderX", None)  # client-side only, kept in DB
            if extra.get("mldsa65Seed"):
                reality["mldsa65Seed"] = extra.pop("mldsa65Seed")
            stream["realitySettings"] = _deep_merge(
                reality, extra.pop("realitySettings", {}))
        # sockopt / finalmask / xmux and any other stream keys pass through.
        for key in ("sockopt", "finalmask", "xmux"):
            if key in extra:
                stream[key] = extra.pop(key)
        return _deep_merge(stream, extra)

    def write_xray_config(self):
        cfg = self.build_xray_config()
        path = self.config.xray_config
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
        return cfg

    def xray_binary(self):
        """Resolved path of xray binary, or None (dev mode)."""
        found = shutil.which(self.config.xray_bin)
        if found:
            return found
        if os.path.isfile(self.config.xray_bin) and \
                os.access(self.config.xray_bin, os.X_OK):
            return self.config.xray_bin
        return None

    def validate_xray_config(self):
        binary = self.xray_binary()
        if not binary:
            return None  # dev mode: nothing to validate with
        try:
            proc = subprocess.run(
                [binary, "run", "-test", "-config",
                 self.config.xray_config],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=15)
            if proc.returncode != 0:
                out = proc.stdout.decode("utf-8", "replace").strip()
                return "xray config test failed: %s" % (out[-500:] or
                                                        proc.returncode)
        except Exception as exc:
            return "xray config test error: %s" % exc
        return None

    def restart_xray(self):
        """Returns error string or None. Never raises."""
        if not self.config.restart_enabled:
            return None
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return "systemctl not found; cannot restart %s" \
                % self.config.xray_service
        try:
            proc = subprocess.run(
                [systemctl, "restart", self.config.xray_service],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=30)
            if proc.returncode != 0:
                out = proc.stdout.decode("utf-8", "replace").strip()
                return "systemctl restart %s failed: %s" % (
                    self.config.xray_service, out[-500:] or proc.returncode)
        except Exception as exc:
            return "systemctl restart error: %s" % exc
        return None

    def apply_changes(self, restart=True):
        """Regenerate config, validate, restart. DB change is kept even
        if xray steps fail; the failure is recorded for /api/status."""
        with self.lock:
            error = None
            try:
                self.write_xray_config()
            except Exception as exc:
                error = "config generation failed: %s" % exc
            sidecars = []
            try:
                sidecars = self.write_sidecar_configs()
            except Exception as exc:
                if error is None:
                    error = "sidecar config failed: %s" % exc
            if error is None:
                error = self.validate_xray_config()
            if error is None and restart:
                error = self.restart_xray()
            self.set_setting("last_xray_error", error or "")
            self.set_setting("last_apply_ts", str(int(time.time())))
            return {"ok": error is None, "error": error,
                    "sidecars": sidecars,
                    "xray_present": self.xray_binary() is not None}

    def xray_status(self):
        binary = self.xray_binary()
        status = {"binary": self.config.xray_bin,
                  "binary_present": binary is not None,
                  "config_path": self.config.xray_config,
                  "service": self.config.xray_service,
                  "restart_enabled": self.config.restart_enabled,
                  "last_error": self.get_setting("last_xray_error"),
                  "state": "unknown"}
        if not binary:
            status["state"] = "absent (dev mode)"
        elif not self.config.restart_enabled:
            status["state"] = "restart disabled"
        else:
            systemctl = shutil.which("systemctl")
            if systemctl:
                try:
                    proc = subprocess.run(
                        [systemctl, "is-active",
                         self.config.xray_service],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        timeout=5)
                    status["state"] = proc.stdout.decode(
                        "utf-8", "replace").strip() or "unknown"
                except Exception:
                    status["state"] = "unknown"
        return status

    def system_status(self):
        info = {"platform": platform.platform(),
                "python": platform.python_version(),
                "cpu_count": os.cpu_count() or 0}
        try:
            info["load"] = list(os.getloadavg())
        except Exception:
            info["load"] = []
        try:
            with open("/proc/uptime") as fh:
                info["uptime"] = int(float(fh.read().split()[0]))
        except Exception:
            info["uptime"] = 0
        try:
            mem = {}
            with open("/proc/meminfo") as fh:
                for line in fh:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        mem[k.strip()] = int(v.strip().split()[0]) * 1024
            info["mem_total"] = mem.get("MemTotal", 0)
            info["mem_available"] = mem.get("MemAvailable", 0)
            info["mem_used"] = info["mem_total"] - info["mem_available"]
        except Exception:
            info["mem_total"] = info["mem_used"] = 0
        try:
            usage = shutil.disk_usage(self.config.data_dir)
            info["disk_total"] = usage.total
            info["disk_used"] = usage.used
            info["disk_free"] = usage.free
        except Exception:
            pass
        try:
            with open("/proc/stat") as fh:
                parts = [int(x) for x in fh.readline().split()[1:]]
            total = sum(parts)
            idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
            prev = getattr(self, "_cpu_prev", None)
            self._cpu_prev = (total, idle)
            if prev and total > prev[0]:
                info["cpu_percent"] = round(
                    100.0 * (1 - (idle - prev[1]) / (total - prev[0])), 1)
            else:
                info["cpu_percent"] = 0.0
        except Exception:
            info["cpu_percent"] = 0.0
        binary = self.xray_binary()
        info["xray_version"] = ""
        if binary:
            try:
                proc = subprocess.run([binary, "version"],
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=5)
                info["xray_version"] = proc.stdout.decode(
                    "utf-8", "replace").strip().splitlines()[0]
            except Exception:
                pass
        return info

    def status(self):
        inbounds = self.list_inbounds()
        clients = self.list_clients()
        now = int(time.time())
        return {
            "inbounds": len(inbounds),
            "inbounds_enabled": sum(1 for i in inbounds if i["enable"]),
            "clients": len(clients),
            "clients_active": sum(1 for c in clients
                                  if client_active(c, now)),
            "traffic_up": sum(c["up"] for c in clients),
            "traffic_down": sum(c["down"] for c in clients),
            "xray": self.xray_status(),
            "public_host": self.public_host(),
            "admin_user": self.get_setting("admin_user", "admin"),
            "time": now,
            "online_clients": len(self.online_clients()),
            "system": self.system_status(),
            "panel_title": self.panel_settings().get("panel_title"),
        }

    # ----- share links / subscription ---------------------------------------
    def resolve_public_host(self, host_header=""):
        host = self.public_host()
        if not host and host_header:
            host = host_header
        host = _str(host)
        host = re.sub(r"^https?://", "", host)
        host = host.split("/")[0]
        # strip :port (but keep bare IPv6-ish values untouched if bracketed)
        if host.startswith("["):
            end = host.find("]")
            host = host[1:end] if end > 0 else host
        elif host.count(":") == 1:
            host = host.split(":")[0]
        return host or "127.0.0.1"

    def share_link(self, client, inbound, public_host):
        host = public_host
        port = inbound["port"]
        name = quote("%s-%s" % (inbound["remark"] or inbound["tag"],
                                client["name"]), safe="")
        proto = inbound["protocol"]
        network = inbound["network"]
        security = inbound["security"]
        sni = inbound.get("_sni") or inbound["host"] or ""
        if security == "reality":
            names = _split_list(inbound["reality_server_names"])
            sni = sni or (names[0] if names else host)
        elif security == "tls":
            sni = sni or host
        extra_stream = {}
        if inbound.get("stream_json"):
            try:
                extra_stream = _json_obj(inbound["stream_json"],
                                         "stream_json")
            except ApiError:
                extra_stream = {}
        if proto in ("socks", "mixed", "http"):
            scheme = "socks" if proto in ("socks", "mixed") else "http"
            return "%s://%s:%s@%s:%d#%s" % (
                scheme, quote(client["name"], safe=""),
                quote(client["password"], safe=""), host, port, name)
        if proto == "hysteria":
            params = []
            if sni or host:
                params.append(("sni", sni or host))
            params.append(("insecure",
                           "1" if inbound.get("_allow_insecure")
                           or extra_stream.get("allowInsecure")
                           else "0"))
            if inbound.get("_alpn") or extra_stream.get("alpn"):
                params.append(("alpn", inbound.get("_alpn")
                               or extra_stream["alpn"]))
            query = "&".join("%s=%s" % (k, quote(str(v), safe=""))
                             for k, v in params)
            return "hysteria2://%s@%s:%d?%s#%s" % (
                quote(client["password"], safe=""), host, port,
                query, name)
        if proto == "tuic":
            extra = {}
            if inbound.get("settings_json"):
                try:
                    extra = _json_obj(inbound["settings_json"],
                                      "settings_json")
                except ApiError:
                    extra = {}
            params = [("congestion_control",
                       extra.get("congestion_control", "bbr")),
                      ("udp_relay_mode",
                       extra.get("udp_relay_mode", "native")),
                      ("alpn", inbound.get("_alpn")
                       or extra.get("alpn", "h3"))]
            if sni or host:
                params.append(("sni", sni or host))
            if inbound.get("_allow_insecure") or \
                    extra.get("allow_insecure"):
                params.append(("allow_insecure", "1"))
            query = "&".join("%s=%s" % (k, quote(str(v), safe=""))
                             for k, v in params)
            return "tuic://%s:%s@%s:%d?%s#%s" % (
                client["uuid"], quote(client["password"], safe=""),
                host, port, query, name)
        if proto in ("wireguard", "amneziawg"):
            scheme = "amneziawg" if proto == "amneziawg" else "wireguard"
            awg = ""
            if proto == "amneziawg":
                extra = {}
                if inbound.get("settings_json"):
                    try:
                        extra = _json_obj(inbound["settings_json"],
                                          "settings_json")
                    except ApiError:
                        extra = {}
                awg = "".join("&%s=%s" % (k, quote(str(
                    extra.get(k, d)), safe="")) for k, d in (
                    ("Jc", 4), ("Jmin", 40), ("Jmax", 70), ("S1", 0),
                    ("S2", 0), ("H1", 1), ("H2", 2), ("H3", 3),
                    ("H4", 4)))
            return (scheme + "://%s@%s:%d?publickey=%s&address=%s"
                    "&mtu=1420" + awg + "#%s") % (
                        quote(client.get("private_key") or "", safe=""),
                        host, port,
                        quote(self._wg_server_public(inbound), safe=""),
                        quote(client.get("allowed_ips") or "10.0.0.2/32",
                              safe=""), name)
        if proto == "mtproto":
            secret = client["password"]
            if sni:
                secret = "ee" + secret + sni.encode().hex()
            return "tg://proxy?server=%s&port=%d&secret=%s" % (
                host, port, secret)
        if proto in ("dokodemo-door", "tunnel", "tun"):
            return ""
        if proto == "vmess":
            payload = {
                "v": "2", "ps": "%s-%s" % (inbound["remark"]
                                           or inbound["tag"],
                                           client["name"]),
                "add": host, "port": str(port), "id": client["uuid"],
                "aid": "0", "scy": "auto",
                "net": {"httpupgrade": "httpupgrade",
                        "mkcp": "kcp"}.get(network, network),
                "type": extra_stream.get("headerType", "none")
                        if network == "mkcp" else "none",
                "host": inbound["host"] or "",
                "path": (inbound["service_name"] if network == "grpc"
                         else inbound["path"] or ""),
                "tls": "tls" if security == "tls" else "",
                "sni": sni,
                "alpn": inbound.get("_alpn") or "",
                "fp": inbound.get("_fingerprint") or "",
            }
            encoded = base64.b64encode(json.dumps(payload).encode("utf-8"))
            return "vmess://" + encoded.decode("ascii")
        if proto == "shadowsocks":
            userinfo = base64.urlsafe_b64encode(
                ("%s:%s" % (inbound.get("method") or "aes-128-gcm",
                            client["password"])).encode("utf-8")
            ).decode("ascii").rstrip("=")
            return "ss://%s@%s:%d#%s" % (userinfo, host, port, name)
        # vless / trojan query params
        params = []
        if proto == "vless":
            params.append(("encryption", "none"))
        params.append(("security", security))
        params.append(("type", network))
        flow = inbound.get("_flow_override") or client.get("flow")
        if flow:
            params.append(("flow", flow))
        if network in ("ws", "httpupgrade", "xhttp"):
            params.append(("path", inbound["path"] or "/"))
            if inbound["host"]:
                params.append(("host", inbound["host"]))
            if network == "xhttp":
                params.append(("mode",
                               extra_stream.get("mode", "auto")))
        elif network == "grpc":
            params.append(("serviceName",
                           inbound["service_name"] or "grpc"))
            params.append(("mode", "multi" if extra_stream.get(
                "multiMode") else "gun"))
            if inbound["host"]:
                params.append(("authority", inbound["host"]))
        elif network == "mkcp":
            params.append(("headerType",
                           extra_stream.get("headerType", "none")))
            if extra_stream.get("seed"):
                params.append(("seed", extra_stream["seed"]))
        if security in ("tls", "reality"):
            if sni:
                params.append(("sni", sni))
            params.append(("fp", inbound.get("_fingerprint")
                           or extra_stream.get("fingerprint",
                                               "chrome")))
            if inbound.get("_alpn") or extra_stream.get("alpn"):
                params.append(("alpn", inbound.get("_alpn")
                               or extra_stream["alpn"]))
            if inbound.get("_allow_insecure") or \
                    extra_stream.get("allowInsecure"):
                params.append(("allowInsecure", "1"))
        if security == "reality":
            params.append(("pbk", inbound["reality_public_key"]))
            short_ids = _split_list(inbound["reality_short_ids"])
            if short_ids:
                params.append(("sid", short_ids[0]))
            if extra_stream.get("spiderX"):
                params.append(("spx", extra_stream["spiderX"]))
        query = "&".join("%s=%s" % (k, quote(str(v), safe=""))
                         for k, v in params)
        credential = client["uuid"] if proto == "vless" \
            else quote(client["password"], safe="")
        return "%s://%s@%s:%d?%s#%s" % (proto, credential, host, port,
                                        query, name)

    def _wg_server_public(self, inbound):
        # Derive public key from stored private key via X25519 ladder
        # by reusing keypair math on the private scalar.
        try:
            raw = base64.b64decode(inbound.get("password") or "")
            priv, _ = x25519_keypair()  # placeholder to keep imports warm
            # Recompute with the actual scalar:
            p_ = 2 ** 255 - 19
            b = bytearray(raw)
            b[0] &= 248
            b[31] &= 127
            b[31] |= 64
            scalar = int.from_bytes(bytes(b), "little")
            x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
            for t in range(254, -1, -1):
                bit = (scalar >> t) & 1
                swap ^= bit
                if swap:
                    x2, x3 = x3, x2
                    z2, z3 = z3, z2
                swap = bit
                a = (x2 + z2) % p_
                aa = a * a % p_
                bb = (x2 - z2) ** 2 % p_
                e = (aa - bb) % p_
                c = (x3 + z3) % p_
                d = (x3 - z3) % p_
                da = d * a % p_
                cb = c * b_ if False else c * ((x2 - z2) % p_) % p_
                x3 = (da + cb) ** 2 % p_
                z3 = x1 * (da - cb) ** 2 % p_
                x2 = aa * bb % p_
                z2 = e * (aa + 121665 * e) % p_
            if swap:
                x2, x3 = x3, x2
                z2, z3 = z3, z2
            pub = (x2 * pow(z2, p_ - 2, p_)) % p_
            return base64.b64encode(
                pub.to_bytes(32, "little")).decode("ascii")
        except Exception:
            return ""

    def subscription_entries(self, sub_id, host_header=""):
        """[(client, inbound, link)] for active matches."""
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM clients WHERE sub_id=? ORDER BY id",
                (sub_id,)).fetchall()
            clients = [dict(r) for r in rows]
        finally:
            conn.close()
        now = int(time.time())
        host = self.resolve_public_host(host_header)
        entries = []
        seen_links = set()
        for raw_client in clients:
            client = self._client_view(raw_client)
            if not client_active(client, now):
                continue
            for iid in client["inbound_ids"]:
              inbound = self.get_inbound(iid)
              if not inbound or not inbound["enable"]:
                continue
              base = dict(inbound)
              base["_server_address"] = host
              link = self.share_link(client, base, host)
              if link and link not in seen_links:
                seen_links.add(link)
                entries.append((client, base, link))
              for h in self.list_hosts(inbound["id"]):
                if not h.get("enable"):
                    continue
                for address, address_port in \
                        self._host_endpoints(h, host):
                    fake = dict(inbound)
                    fake["_server_address"] = address
                    fake["_host"] = h
                    if address_port or h.get("port"):
                        fake["port"] = address_port or h["port"]
                    if h.get("path"):
                        fake["path"] = h["path"]
                    if h.get("host"):
                        fake["host"] = h["host"]
                    if h.get("security"):
                        fake["security"] = h["security"]
                    if h.get("network"):
                        fake["network"] = h["network"]
                    if h.get("service_name"):
                        fake["service_name"] = h["service_name"]
                    if h.get("remark"):
                        fake["remark"] = h["remark"]
                    fake["_sni"] = h.get("sni") or ""
                    fake["_alpn"] = h.get("alpn") or ""
                    fake["_fingerprint"] = \
                        h.get("fingerprint") or ""
                    fake["_allow_insecure"] = bool(
                        h.get("allow_insecure"))
                    fake["_flow_override"] = h.get("flow") or ""
                    hlink = self.share_link(client, fake, address)
                    if hlink and hlink not in seen_links:
                        seen_links.add(hlink)
                        entries.append((client, fake, hlink))
        return entries

    def subscription(self, sub_id, host_header=""):
        """Returns (links, userinfo_dict) or (None, None)."""
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM clients WHERE sub_id=? ORDER BY id",
                (sub_id,)).fetchall()
            clients = [dict(r) for r in rows]
        finally:
            conn.close()
        entries = self.subscription_entries(sub_id, host_header)
        matched = list({c["id"]: c for c, _, _ in entries}.values())
        links = [link for _, _, link in entries]
        if not links:
            return None, None
        if self.panel_settings().get("sub_dummy_info") in ("1", "true"):
            used = sum(c["up"] + c["down"] for c in matched)
            total_all = sum(c["total_bytes"] for c in matched)
            label = quote("📊 مصرف %s از %s" % (
                used, total_all or "∞"), safe="")
            links.insert(0, "vless://00000000-0000-0000-0000-"
                            "000000000000@127.0.0.1:1?encryption=none"
                            "&security=none&type=tcp#" + label)
        total = 0
        if all(c["total_bytes"] for c in matched):
            total = sum(c["total_bytes"] for c in matched)
        expiries = [c["expiry_ts"] for c in matched if c["expiry_ts"]]
        info = {
            "upload": sum(c["up"] for c in matched),
            "download": sum(c["down"] for c in matched),
            "total": total,
            "expire": min(expiries) if expiries else 0,
        }
        return links, info

    def subscription_json(self, sub_id, host_header=""):
        entries = self.subscription_entries(sub_id, host_header)
        if not entries:
            return None
        host = self.resolve_public_host(host_header)
        outbounds = []
        for client, ib, link in entries:
            server = ib.get("_server_address") or host
            proto = ib["protocol"]
            tag = "%s-%s" % (ib["remark"] or ib["tag"], client["name"])
            if proto == "vless":
                ob = {"tag": tag, "protocol": "vless",
                      "settings": {"vnext": [{
                          "address": server, "port": ib["port"],
                          "users": [{"id": client["uuid"],
                                     "encryption": "none",
                                     "flow": ib.get("_flow_override") or client.get("flow") or ""}]}]},
                      "streamSettings": self._client_stream(ib)}
            elif proto == "vmess":
                ob = {"tag": tag, "protocol": "vmess",
                      "settings": {"vnext": [{
                          "address": server, "port": ib["port"],
                          "users": [{"id": client["uuid"], "alterId": 0,
                                     "security": "auto"}]}]},
                      "streamSettings": self._client_stream(ib)}
            elif proto == "trojan":
                ob = {"tag": tag, "protocol": "trojan",
                      "settings": {"servers": [{
                          "address": server, "port": ib["port"],
                          "password": client["password"],
                          "flow": ib.get("_flow_override") or client.get("flow") or ""}]},
                      "streamSettings": self._client_stream(ib)}
            elif proto == "shadowsocks":
                password = client["password"]
                if (ib.get("method") or "").startswith("2022-"):
                    password = "%s:%s" % (ib.get("password") or "",
                                          client["password"])
                ob = {"tag": tag, "protocol": "shadowsocks",
                      "settings": {"servers": [{
                          "address": server, "port": ib["port"],
                          "method": ib["method"],
                          "password": password}]}}
            elif proto in ("socks", "mixed", "http"):
                ob = {"tag": tag,
                      "protocol": "socks" if proto != "http" else "http",
                      "settings": {"servers": [{
                          "address": server, "port": ib["port"],
                          "users": [{"user": client["name"],
                                     "pass": client["password"]}]}]}}
            elif proto == "wireguard":
                ob = {"tag": tag, "protocol": "wireguard",
                      "settings": {
                          "secretKey": client.get("private_key") or "",
                          "address": [client.get("allowed_ips")
                                      or "10.0.0.2/32"],
                          "peers": [{"publicKey":
                                     self._wg_server_public(ib),
                                     "endpoint": "%s:%d" % (server,
                                                            ib["port"]),
                                     "allowedIPs": ["0.0.0.0/0",
                                                    "::/0"]}],
                          "mtu": 1420}}
            else:
                continue
            outbounds.append(ob)
        if not outbounds:
            return None
        settings = self.panel_settings()
        dns_servers = _split_list(settings.get("sub_dns")) or ["1.1.1.1"]
        preset = settings.get("sub_routing_preset") or ""
        rules = []
        if preset == "block-ads":
            rules.append({"type": "field",
                          "domain": ["geosite:category-ads-all"],
                          "outboundTag": "block"})
        elif preset == "iran":
            rules += [{"type": "field", "domain": ["geosite:category-ir"],
                       "outboundTag": "direct"},
                      {"type": "field", "ip": ["geoip:ir", "geoip:private"],
                       "outboundTag": "direct"}]
        elif preset == "china":
            rules += [{"type": "field", "domain": ["geosite:cn"],
                       "outboundTag": "direct"},
                      {"type": "field", "ip": ["geoip:cn", "geoip:private"],
                       "outboundTag": "direct"}]
        return {"log": {"loglevel": "warning"},
                "dns": {"servers": dns_servers},
                "inbounds": [{"tag": "socks", "port": 10808,
                              "listen": "127.0.0.1", "protocol": "socks",
                              "settings": {"udp": True}}],
                "outbounds": outbounds + [
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "block", "protocol": "blackhole"}],
                "routing": {"domainStrategy": "IPIfNonMatch",
                            "rules": rules}}

    def _client_stream(self, ib):
        stream = self._stream_settings(ib)
        # Strip server-only secrets from client stream settings.
        if "realitySettings" in stream:
            r = stream["realitySettings"]
            names = r.get("serverNames") or [""]
            stream["realitySettings"] = {
                "serverName": ib.get("_sni") or names[0],
                "publicKey": ib.get("reality_public_key") or "",
                "shortId": (_split_list(ib.get("reality_short_ids"))
                            or [""])[0],
                "fingerprint": ib.get("_fingerprint") or "chrome",
                "spiderX": "/"}
        if "tlsSettings" in stream:
            tls = stream["tlsSettings"]
            stream["tlsSettings"] = {
                "serverName": ib.get("_sni")
                or tls.get("serverName") or ib["host"] or "",
                "allowInsecure": bool(ib.get("_allow_insecure")),
                "alpn": _split_list(ib.get("_alpn"))
                or tls.get("alpn") or ["h2", "http/1.1"],
                "fingerprint": ib.get("_fingerprint") or "chrome"}
        return stream

    def subscription_clash(self, sub_id, host_header=""):
        entries = self.subscription_entries(sub_id, host_header)
        if not entries:
            return None
        host = self.resolve_public_host(host_header)
        lines = ["mixed-port: 7890", "allow-lan: false",
                 "mode: rule", "log-level: info", "proxies:"]
        names = []
        for client, ib, link in entries:
            server = ib.get("_server_address") or host
            host_rule = ib.get("_host") or {}
            udp = "true" if host_rule.get("clash_udp", 1) else "false"
            proto = ib["protocol"]
            name = "%s-%s" % (ib["remark"] or ib["tag"], client["name"])
            names.append(name)
            q = lambda v: json.dumps(str(v), ensure_ascii=False)
            if proto == "vless":
                lines += ["  - name: %s" % q(name), "    type: vless",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    uuid: %s" % q(client["uuid"]),
                          "    network: %s" % ib["network"],
                          "    tls: %s" % ("true" if ib["security"]
                                           in ("tls", "reality")
                                           else "false"),
                          "    udp: %s" % udp]
                flow = ib.get("_flow_override") or client.get("flow")
                if flow:
                    lines.append("    flow: %s" % flow)
                if ib["security"] == "reality":
                    lines += ["    servername: %s" % q(
                        ib.get("_sni") or
                        (_split_list(ib["reality_server_names"])
                         or [server])[0]),
                        "    reality-opts:",
                        "      public-key: %s" % q(
                            ib["reality_public_key"]),
                        "      short-id: %s" % q(
                            (_split_list(ib["reality_short_ids"])
                             or [""])[0]),
                        "    client-fingerprint: %s" % (
                            host_rule.get("clash_fingerprint")
                            or ib.get("_fingerprint") or "chrome")]
                elif ib["security"] == "tls":
                    lines.append("    servername: %s"
                                 % q(ib.get("_sni") or ib["host"] or server))
                if ib["network"] == "ws":
                    lines += ["    ws-opts:",
                              "      path: %s" % q(ib["path"] or "/")]
                    if ib["host"]:
                        lines += ["      headers:",
                                  "        Host: %s" % q(ib["host"])]
                elif ib["network"] == "grpc":
                    lines += ["    grpc-opts:",
                              "      grpc-service-name: %s"
                              % q(ib["service_name"] or "grpc")]
                elif ib["network"] == "xhttp":
                    lines += ["    xhttp-opts:",
                              "      path: %s" % q(ib["path"] or "/")]
                    if ib["host"]:
                        lines.append("      host: %s" % q(ib["host"]))
            elif proto == "vmess":
                lines += ["  - name: %s" % q(name), "    type: vmess",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    uuid: %s" % q(client["uuid"]),
                          "    alterId: 0", "    cipher: auto",
                          "    network: %s" % ib["network"],
                          "    tls: %s" % ("true" if ib["security"]
                                           == "tls" else "false"),
                          "    udp: %s" % udp]
                if ib["network"] == "ws":
                    lines += ["    ws-opts:",
                              "      path: %s" % q(ib["path"] or "/")]
            elif proto == "trojan":
                lines += ["  - name: %s" % q(name), "    type: trojan",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    password: %s" % q(client["password"]),
                          "    sni: %s" % q(ib.get("_sni") or ib["host"] or server),
                          "    udp: %s" % udp]
            elif proto == "shadowsocks":
                lines += ["  - name: %s" % q(name), "    type: ss",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    cipher: %s" % ib["method"],
                          "    password: %s" % q(client["password"]),
                          "    udp: %s" % udp]
            elif proto in ("socks", "mixed", "http"):
                lines += ["  - name: %s" % q(name),
                          "    type: %s" % ("socks5" if proto != "http"
                                            else "http"),
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    username: %s" % q(client["name"]),
                          "    password: %s" % q(client["password"])]
            elif proto == "hysteria":
                lines += ["  - name: %s" % q(name),
                          "    type: hysteria2",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    password: %s" % q(client["password"]),
                          "    sni: %s" % q(ib.get("_sni") or ib["host"] or server)]
            elif proto == "tuic":
                lines += ["  - name: %s" % q(name),
                          "    type: tuic",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    uuid: %s" % q(client["uuid"]),
                          "    password: %s" % q(client["password"]),
                          "    sni: %s" % q(ib.get("_sni") or ib["host"] or server),
                          "    congestion-controller: bbr",
                          "    udp-relay-mode: native",
                          "    alpn: [h3]"]
            elif proto in ("wireguard", "amneziawg"):
                lines += ["  - name: %s" % q(name),
                          "    type: wireguard",
                          "    server: %s" % q(server),
                          "    port: %d" % ib["port"],
                          "    private-key: %s" % q(
                              client.get("private_key") or ""),
                          "    public-key: %s" % q(
                              self._wg_server_public(ib)),
                          "    ip: %s" % q(
                              (client.get("allowed_ips")
                               or "10.0.0.2/32").split("/")[0]),
                          "    udp: %s" % udp]
                if proto == "amneziawg":
                    lines += ["    amnezia-wg-option:",
                              "      jc: 4", "      jmin: 40",
                              "      jmax: 70"]
            if proto in ("vless", "vmess", "trojan", "hysteria",
                         "tuic") and ib["security"] in ("tls",
                                                        "reality"):
                if host_rule.get("clash_skip_cert_verify") or \
                        ib.get("_allow_insecure"):
                    lines.append("    skip-cert-verify: true")
                if ib.get("_alpn"):
                    lines.append("    alpn: %s" % json.dumps(
                        _split_list(ib["_alpn"])))
                if host_rule.get("clash_fingerprint") and \
                        ib["security"] != "reality":
                    lines.append("    client-fingerprint: %s"
                                 % host_rule["clash_fingerprint"])
            extra = {}
            if host_rule.get("clash_extra_json"):
                try:
                    extra = _json_obj(
                        host_rule["clash_extra_json"],
                        "clash_extra_json")
                except ApiError:
                    extra = {}
            for key in sorted(extra):
                if key in ("name", "type", "server", "port", "uuid",
                           "password", "username"):
                    continue
                if re.match(r"^[A-Za-z0-9_-]+$", key):
                    lines.append("    %s: %s" % (
                        key, json.dumps(extra[key],
                                        ensure_ascii=False)))
            if proto not in ("vless", "vmess", "trojan",
                             "shadowsocks", "socks", "mixed", "http",
                             "hysteria", "tuic", "wireguard",
                             "amneziawg"):
                names.pop()
        if not names:
            return None
        lines += ["proxy-groups:", "  - name: PROXY", "    type: select",
                  "    proxies:"]
        for name in names:
            lines.append("      - %s" % json.dumps(name,
                                                   ensure_ascii=False))
        lines.append("      - DIRECT")
        lines += ["rules:", "  - MATCH,PROXY", ""]
        return "\n".join(lines)

    # ----- feature set: sidecars / hosts / hwid / fail2ban -------------
    def write_sidecar_configs(self):
        """AmneziaWG + TUIC v5 are not Xray-core protocols (other panels run
        them in-process/sidecar). TizroPanel generates their native config
        files under <data>/sidecars and restarts their systemd units
        when present; without the binaries the files are still ready
        for awg-quick / tuic-server and Doctor reports it."""
        out = []
        directory = os.path.join(self.config.data_dir, "sidecars")
        for ib in self.list_inbounds():
            if ib["protocol"] not in SIDECAR_PROTOCOLS or not ib["enable"]:
                continue
            clients = [c for c in self.list_clients(ib["id"])
                       if client_active(c)]
            extra = {}
            if ib.get("settings_json"):
                try:
                    extra = _json_obj(ib["settings_json"], "settings_json")
                except ApiError:
                    extra = {}
            os.makedirs(directory, exist_ok=True)
            if ib["protocol"] == "amneziawg":
                lines = ["[Interface]",
                         "PrivateKey = %s" % (ib.get("password") or ""),
                         "ListenPort = %d" % ib["port"],
                         "Address = %s" % extra.get("address",
                                                    "10.0.0.1/24"),
                         "MTU = %s" % extra.get("mtu", 1280)]
                for key, default in (("Jc", 4), ("Jmin", 40),
                                     ("Jmax", 70), ("S1", 0),
                                     ("S2", 0), ("H1", 1), ("H2", 2),
                                     ("H3", 3), ("H4", 4)):
                    lines.append("%s = %s" % (key, extra.get(key,
                                                              default)))
                for c in clients:
                    lines += ["", "[Peer]",
                              "# %s" % c["name"],
                              "PublicKey = %s" % (c.get("public_key")
                                                  or ""),
                              "AllowedIPs = %s" % (
                                  c.get("allowed_ips") or "10.0.0.2/32")]
                path = os.path.join(directory,
                                    "amneziawg-%s.conf" % ib["tag"])
                body = "\n".join(lines) + "\n"
                binary = shutil.which("awg-quick") or shutil.which("wg-quick")
            else:  # tuic v5 (tuic-server config format)
                cfg = {
                    "server": "%s:%d" % (ib["listen"], ib["port"]),
                    "users": {c["uuid"]: c["password"] for c in clients},
                    "certificate": ib.get("tls_cert") or "",
                    "private_key": ib.get("tls_key") or "",
                    "congestion_control": extra.get(
                        "congestion_control", "bbr"),
                    "alpn": _split_list(extra.get("alpn", "h3")),
                    "udp_relay_ipv6": bool(extra.get("udp_relay_ipv6",
                                                     True)),
                    "zero_rtt_handshake": bool(extra.get(
                        "zero_rtt_handshake", False)),
                    "dual_stack": True,
                    "auth_timeout": "%ss" % extra.get("auth_timeout", 3),
                    "task_negotiation_timeout": "%ss" % extra.get(
                        "task_negotiation_timeout", 3),
                    "max_idle_time": "%ss" % extra.get("max_idle_time",
                                                       10),
                    "max_external_packet_size": int(extra.get(
                        "max_external_packet_size", 1500) or 1500),
                    "gc_interval": "%ss" % extra.get("gc_interval", 3),
                    "gc_lifetime": "%ss" % extra.get("gc_lifetime", 15),
                    "log_level": "warn",
                }
                path = os.path.join(directory, "tuic-%s.json" % ib["tag"])
                body = json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"
                binary = shutil.which("tuic-server") or shutil.which("tuic")
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(body)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
            unit = "tizropanel-%s@%s" % (ib["protocol"], ib["tag"])
            restarted = False
            systemctl = shutil.which("systemctl")
            if binary and systemctl and self.config.restart_enabled:
                try:
                    proc = subprocess.run(
                        [systemctl, "restart", unit],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        timeout=20)
                    restarted = proc.returncode == 0
                except Exception:
                    restarted = False
            out.append({"protocol": ib["protocol"], "tag": ib["tag"],
                        "config": path, "binary_present": bool(binary),
                        "unit": unit, "restarted": restarted})
        return out

    def _host_view(self, row):
        out = dict(row)
        for key in ("inbound_ids", "tags", "node_ids"):
            try:
                value = json.loads(out.get(key) or "[]")
            except (TypeError, ValueError):
                value = []
            out[key] = value if isinstance(value, list) else []
        if not out["inbound_ids"] and out.get("inbound_id"):
            out["inbound_ids"] = [out["inbound_id"]]
        out["addresses"] = [part.strip() for part in
                            str(out.get("address") or "").split(",")
                            if part.strip()]
        return out

    def list_hosts(self, inbound_id=None):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM hosts ORDER BY id").fetchall()
        finally:
            conn.close()
        hosts = [self._host_view(r) for r in rows]
        if inbound_id is not None:
            hosts = [h for h in hosts
                     if int(inbound_id) in h["inbound_ids"]]
        return hosts

    def get_host(self, host_id):
        for host in self.list_hosts():
            if host["id"] == int(host_id):
                return host
        return None

    def _host_values(self, data, existing=None):
        data = dict(data or {})
        base = dict(existing or {})

        def pick(key, default=""):
            return data[key] if key in data else base.get(key, default)

        raw_inbounds = data.get("inbound_ids", data.get("inbounds"))
        if raw_inbounds is None:
            raw_inbounds = base.get("inbound_ids")
        if raw_inbounds is None and data.get("inbound_id") is not None:
            raw_inbounds = [data.get("inbound_id")]
        if isinstance(raw_inbounds, (int, str)):
            raw_inbounds = _split_list(raw_inbounds)
        inbound_ids = []
        for value in raw_inbounds or []:
            iid = _int(value, "inbound_ids", minimum=1)
            if iid not in inbound_ids:
                inbound_ids.append(iid)
        if not inbound_ids:
            raise ApiError(400, "at least one inbound is required")
        for iid in inbound_ids:
            if not self.get_inbound(iid):
                raise ApiError(400, "inbound_id does not exist")

        raw_nodes = data.get("node_ids", data.get("nodes"))
        if raw_nodes is None:
            raw_nodes = base.get("node_ids") or []
        if isinstance(raw_nodes, (int, str)):
            raw_nodes = _split_list(raw_nodes)
        node_ids = []
        known_nodes = {n["id"] for n in self.list_nodes()}
        for value in raw_nodes or []:
            nid = _int(value, "node_ids", minimum=1)
            if nid not in known_nodes:
                raise ApiError(400, "node_id does not exist")
            if nid not in node_ids:
                node_ids.append(nid)

        raw_tags = data.get("tags", base.get("tags") or [])
        tags = _split_list(raw_tags)
        tags = list(dict.fromkeys(tags))[:30]
        address = _str(pick("address"))
        addresses = [part.strip() for part in address.split(",")
                     if part.strip()]
        if not addresses and not node_ids:
            raise ApiError(
                400, "address or at least one node is required")
        for item in addresses:
            self._parse_host_endpoint(item)
        security = _str(pick("security")).lower()
        if security not in ("",) + SECURITIES:
            raise ApiError(400, "security must be one of %s"
                           % ", ".join(SECURITIES))
        network = _str(pick("network")).lower()
        if network and network not in NETWORKS:
            raise ApiError(400, "network must be one of %s"
                           % ", ".join(NETWORKS))
        clash_extra = pick("clash_extra_json")
        if isinstance(clash_extra, dict):
            clash_extra = json.dumps(clash_extra,
                                     ensure_ascii=False)
        clash_extra = _str(clash_extra)
        if clash_extra:
            _json_obj(clash_extra, "clash_extra_json")
        remark = _str(pick("remark"))
        if not remark:
            raise ApiError(400, "remark is required")
        return {
            "inbound_id": inbound_ids[0],
            "inbound_ids": json.dumps(inbound_ids),
            "remark": remark,
            "description": _str(pick("description")),
            "address": ", ".join(addresses),
            "port": _int(pick("port", 0), "port", minimum=0,
                         maximum=65535),
            "tags": json.dumps(tags, ensure_ascii=False),
            "node_ids": json.dumps(node_ids),
            "enable": 1 if _bool(pick("enable", True), True) else 0,
            "security": security,
            "sni": _str(pick("sni")),
            "alpn": ",".join(_split_list(pick("alpn"))),
            "fingerprint": _str(pick("fingerprint")).lower(),
            "allow_insecure": 1 if _bool(
                pick("allow_insecure", False), False) else 0,
            "path": _str(pick("path")),
            "host": _str(pick("host")),
            "service_name": _str(pick("service_name")),
            "network": network,
            "flow": _str(pick("flow")),
            "clash_udp": 1 if _bool(pick("clash_udp", True),
                                   True) else 0,
            "clash_skip_cert_verify": 1 if _bool(
                pick("clash_skip_cert_verify", False), False) else 0,
            "clash_fingerprint": _str(
                pick("clash_fingerprint")).lower(),
            "clash_extra_json": clash_extra,
        }

    def create_host(self, data):
        values = self._host_values(data)
        conn = self.connect()
        try:
            cols = list(values.keys())
            cur = conn.execute(
                "INSERT INTO hosts(%s) VALUES(%s)"
                % (",".join(cols), ",".join("?" * len(cols))),
                [values[c] for c in cols])
            conn.commit()
            host_id = cur.lastrowid
        finally:
            conn.close()
        return self.get_host(host_id)

    def update_host(self, host_id, data):
        existing = self.get_host(host_id)
        if not existing:
            raise ApiError(404, "host not found")
        values = self._host_values(data, existing)
        conn = self.connect()
        try:
            conn.execute(
                "UPDATE hosts SET %s WHERE id=?"
                % ",".join("%s=?" % c for c in values),
                list(values.values()) + [int(host_id)])
            conn.commit()
        finally:
            conn.close()
        return self.get_host(host_id)

    def delete_host(self, host_id):
        conn = self.connect()
        try:
            cur = conn.execute("DELETE FROM hosts WHERE id=?",
                               (host_id,))
            conn.commit()
            if not cur.rowcount:
                raise ApiError(404, "host not found")
        finally:
            conn.close()
        return {"deleted": host_id}

    @staticmethod
    def _parse_host_endpoint(value):
        text = _str(value)
        text = re.sub(r"^https?://", "", text).split("/")[0]
        if text.startswith("["):
            end = text.find("]")
            if end < 0:
                raise ApiError(400, "invalid host address")
            address = text[1:end]
            rest = text[end + 1:]
            port = 0
            if rest:
                if not rest.startswith(":"):
                    raise ApiError(400, "invalid host address")
                port = _int(rest[1:], "address port", minimum=1,
                            maximum=65535)
            return address, port
        if text.count(":") == 1:
            address, raw_port = text.rsplit(":", 1)
            port = _int(raw_port, "address port", minimum=1,
                        maximum=65535)
        else:
            address, port = text, 0
        if not address or not re.match(
                r"^[A-Za-z0-9._-]+$", address):
            raise ApiError(400, "invalid host address")
        return address, port

    def _host_endpoints(self, host, fallback):
        endpoints = []
        for item in host.get("addresses") or []:
            try:
                endpoints.append(self._parse_host_endpoint(item))
            except ApiError:
                continue
        if not endpoints and host.get("node_ids"):
            nodes = {n["id"]: n for n in self.list_nodes()}
            for nid in host["node_ids"]:
                node = nodes.get(nid)
                if node and node.get("address"):
                    endpoints.append((node["address"], 0))
        return endpoints or [(fallback, 0)]

    def check_hwid(self, sub_id, hwid, user_agent=""):
        """Register HWID device for a subscription; returns
        (allowed, used_slots, limit). No header = no enforcement
        (many clients do not send HWID)."""
        hwid = (hwid or "")[:200]
        settings = self.panel_settings()
        if settings.get("hwid_enabled") in ("0", "false"):
            return True, 0, 0
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM clients WHERE sub_id=?",
                (sub_id,)).fetchall()
            clients = [dict(r) for r in rows]
            limit = max([c.get("hwid_limit") or 0 for c in clients]
                        or [0])
            devices = conn.execute(
                "SELECT * FROM hwid_devices WHERE sub_id=?",
                (sub_id,)).fetchall()
            used = len(devices)
            if not hwid or not limit:
                return True, used, limit
            known = [d for d in devices if d["hwid"] == hwid]
            now = int(time.time())
            if known:
                conn.execute(
                    "UPDATE hwid_devices SET last_seen=?, user_agent=? "
                    "WHERE sub_id=? AND hwid=?",
                    (now, user_agent[:300], sub_id, hwid))
                conn.commit()
                return True, used, limit
            if used >= limit:
                return False, used, limit
            conn.execute(
                "INSERT INTO hwid_devices(sub_id,hwid,user_agent,"
                "first_seen,last_seen) VALUES(?,?,?,?,?)",
                (sub_id, hwid[:200], user_agent[:300], now, now))
            conn.commit()
            return True, used + 1, limit
        finally:
            conn.close()

    def hwid_status(self, sub_id):
        conn = self.connect()
        try:
            devices = [dict(r) for r in conn.execute(
                "SELECT * FROM hwid_devices WHERE sub_id=? ORDER BY id",
                (sub_id,)).fetchall()]
            rows = conn.execute(
                "SELECT hwid_limit FROM clients WHERE sub_id=?",
                (sub_id,)).fetchall()
            limit = max([r["hwid_limit"] or 0 for r in rows] or [0])
            return {"sub_id": sub_id, "limit": limit,
                    "used": len(devices), "devices": devices}
        finally:
            conn.close()

    def reset_hwid(self, client_id):
        client = self.get_client(client_id)
        if not client:
            raise ApiError(404, "client not found")
        conn = self.connect()
        try:
            cur = conn.execute(
                "DELETE FROM hwid_devices WHERE sub_id=?",
                (client["sub_id"],))
            conn.commit()
            return {"client_id": client_id, "removed": cur.rowcount}
        finally:
            conn.close()

    def fail2ban_ban(self, ip, client_name=""):
        """Write a fail2ban-readable log line and, when fail2ban-client
        is present, ban immediately in the tizropanel jail."""
        result = {"ip": ip, "logged": False, "banned": False}
        try:
            os.makedirs(self.config.data_dir, exist_ok=True)
            path = os.environ.get("TIZROPANEL_FAIL2BAN_LOG") or \
                os.path.join(self.config.data_dir, "fail2ban.log")
            with open(path, "a", encoding="utf-8") as fh:
                fh.write("%s IP_LIMIT client=%s ip=%s\n" % (
                    time.strftime("%Y-%m-%d %H:%M:%S"),
                    client_name, ip))
            result["logged"] = True
            result["log"] = path
        except OSError:
            pass
        client_bin = shutil.which("fail2ban-client")
        if client_bin:
            try:
                proc = subprocess.run(
                    [client_bin, "set", "tizropanel", "banip", ip],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=10)
                result["banned"] = proc.returncode == 0
            except Exception:
                pass
        self.log("fail2ban ip-limit client=%s ip=%s banned=%s" % (
            client_name, ip, result["banned"]), "warning")
        return result

    def fail2ban_files(self):
        """Jail + filter text the installer/admin can drop into
        /etc/fail2ban (panel itself runs unprivileged)."""
        log = os.environ.get("TIZROPANEL_FAIL2BAN_LOG") or os.path.join(
            os.path.abspath(self.config.data_dir), "fail2ban.log")
        return {
            "log_path": log,
            "filter": ("[Definition]\n"
                       "failregex = ^.*\\bIP_LIMIT\\b.*\\bip=<HOST>\\b.*$\n"
                       "ignoreregex =\n"),
            "jail": ("[tizropanel]\n"
                     "enabled = true\n"
                     "filter = tizropanel\n"
                     "logpath = %s\n"
                     "maxretry = 1\n"
                     "findtime = 600\n"
                     "bantime = 3600\n" % log),
            "client_present": bool(shutil.which("fail2ban-client")),
        }

    def renew_client(self, client_id, days=0, quota_gb=0,
                     reset_traffic=False):
        client = self.get_client(client_id)
        if not client:
            raise ApiError(404, "client not found")
        now = int(time.time())
        expiry = client["expiry_ts"]
        if days:
            base = expiry if expiry and expiry > now else now
            expiry = base + int(days) * 86400
        total = client["total_bytes"]
        if quota_gb:
            total = (total or 0) + int(float(quota_gb) * 1024 ** 3)
        conn = self.connect()
        try:
            if reset_traffic:
                conn.execute(
                    "UPDATE clients SET expiry_ts=?, total_bytes=?, "
                    "enable=1, up=0, down=0 WHERE id=?",
                    (expiry, total, client_id))
            else:
                conn.execute(
                    "UPDATE clients SET expiry_ts=?, total_bytes=?, "
                    "enable=1 WHERE id=?", (expiry, total, client_id))
            conn.commit()
        finally:
            conn.close()
        result = self.apply_changes()
        return self.get_client(client_id), result

    # ----- outbound presets / geo / tools --------------------------------
    def _template_dict(self):
        raw = self.panel_settings().get("xray_template_json") or ""
        if not raw:
            return {}
        try:
            return _json_obj(raw, "xray_template_json")
        except ApiError:
            return {}

    # ----- structured outbounds (Basics/JSON form) -------------------------
    OUTBOUND_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks",
                          "socks", "http", "wireguard", "freedom",
                          "blackhole", "dns", "loopback")

    def list_outbounds(self):
        template = self._template_dict()
        outbounds = template.get("outbounds")
        if not isinstance(outbounds, list) or not outbounds:
            return [{"tag": "direct", "protocol": "freedom"},
                    {"tag": "block", "protocol": "blackhole"}]
        return outbounds

    def _store_outbounds(self, outbounds):
        template = self._template_dict()
        template["outbounds"] = outbounds
        self.set_setting("xray_template_json",
                         json.dumps(template, ensure_ascii=False))
        return self.apply_changes()

    # ----- routing: basic compass / custom rules / route test ----------
    # Original TizroPanel flow: three tabs (basic, rules, test) compile
    # into ordinary Xray routing rules tagged "tizropanel-*". Custom rules
    # keep their place between the block rules and the direct/default
    # rules, and raw Routing JSON stays available for advanced users.
    ROUTING_BASIC_DEFAULTS = {
        "default_outbound": "direct",
        "block_bittorrent": True,
        "block_ips": ["geoip:private"],
        "block_domains": [],
        "direct_ips": [],
        "direct_domains": [],
        "ipv4_outbound": "",
        "domain_strategy": "IPIfNonMatch",
    }

    def routing_basic(self):
        basic = dict(self.ROUTING_BASIC_DEFAULTS)
        raw = self.get_setting("routing_basic_json")
        if raw:
            try:
                saved = _json_obj(raw, "routing_basic_json")
            except ApiError:
                saved = {}
            for key in basic:
                if key in saved:
                    basic[key] = saved[key]
        return basic

    @staticmethod
    def _routing_targets(template):
        outbounds = template.get("outbounds")
        if not isinstance(outbounds, list) or not outbounds:
            outbounds = [{"tag": "direct"}, {"tag": "block"}]
        routing = template.get("routing") or {}
        balancers = routing.get("balancers") or []
        return ([_str(o.get("tag")) for o in outbounds
                 if isinstance(o, dict) and _str(o.get("tag"))],
                [_str(b.get("tag")) for b in balancers
                 if isinstance(b, dict) and _str(b.get("tag"))])

    @staticmethod
    def _route_target_key(tag, balancer_tags, outbound_tags):
        if tag in balancer_tags and tag not in outbound_tags:
            return "balancerTag"
        return "outboundTag"

    @classmethod
    def _validate_route_ips(cls, value, field):
        out = []
        for entry in _split_list(value):
            low = entry.lower()
            if low in ("private", "private-ips", "private_ips"):
                entry = "geoip:private"
            elif low.startswith("geoip:"):
                if not re.fullmatch(r"geoip:!?[a-z0-9_-]+", low):
                    raise ApiError(400, "%s: bad geoip entry %s"
                                   % (field, entry))
                entry = low
            else:
                try:
                    entry = str(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    raise ApiError(400, "%s: bad IP/CIDR %s"
                                   % (field, entry))
            if entry not in out:
                out.append(entry)
        if len(out) > 200:
            raise ApiError(400, "%s: too many entries" % field)
        return out

    @classmethod
    def _validate_route_domains(cls, value, field):
        out = []
        for entry in _split_list(value):
            low = entry.lower()
            if low.startswith("geosite:"):
                if not re.fullmatch(r"geosite:!?[a-z0-9_@!-]+", low):
                    raise ApiError(400, "%s: bad geosite entry %s"
                                   % (field, entry))
                entry = low
            elif low.startswith(("domain:", "full:", "keyword:")):
                kind, _, rest = low.partition(":")
                if not rest or not re.fullmatch(
                        r"[a-z0-9_.\-]+", rest):
                    raise ApiError(400, "%s: bad domain entry %s"
                                   % (field, entry))
                entry = low
            elif low.startswith("regexp:"):
                try:
                    re.compile(entry[7:])
                except re.error:
                    raise ApiError(400, "%s: bad regexp %s"
                                   % (field, entry))
            elif re.fullmatch(r"[a-z0-9_.\-]+", low) and "." in low:
                # A bare host means that host and its subdomains.
                entry = "domain:" + low
            else:
                raise ApiError(400, "%s: bad domain entry %s"
                               % (field, entry))
            if entry not in out:
                out.append(entry)
        if len(out) > 200:
            raise ApiError(400, "%s: too many entries" % field)
        return out

    def _normalize_routing_basic(self, data, template):
        if not isinstance(data, dict):
            raise ApiError(400, "routing basic must be an object")
        outbound_tags, balancer_tags = self._routing_targets(template)
        targets = outbound_tags + balancer_tags
        basic = {
            "default_outbound": _str(data.get("default_outbound"),
                                     "direct") or "direct",
            "block_bittorrent": _bool(data.get("block_bittorrent"),
                                      True),
            "block_ips": self._validate_route_ips(
                data.get("block_ips"), "block_ips"),
            "block_domains": self._validate_route_domains(
                data.get("block_domains"), "block_domains"),
            "direct_ips": self._validate_route_ips(
                data.get("direct_ips"), "direct_ips"),
            "direct_domains": self._validate_route_domains(
                data.get("direct_domains"), "direct_domains"),
            "ipv4_outbound": _str(data.get("ipv4_outbound")),
            "domain_strategy": _str(data.get("domain_strategy"),
                                    "IPIfNonMatch") or "IPIfNonMatch",
        }
        if basic["default_outbound"] not in targets:
            raise ApiError(400, "default outbound not found: %s"
                           % basic["default_outbound"])
        if basic["ipv4_outbound"] and \
                basic["ipv4_outbound"] not in targets:
            raise ApiError(400, "IPv4 outbound not found: %s"
                           % basic["ipv4_outbound"])
        if basic["domain_strategy"] not in ("AsIs", "IPIfNonMatch",
                                            "IPOnDemand"):
            raise ApiError(400, "bad domain_strategy")
        return basic

    def _basic_routing_rules(self, basic, template):
        outbound_tags, balancer_tags = self._routing_targets(template)

        def rule(tag, target, **match):
            entry = {"type": "field", "ruleTag": tag}
            entry.update({k: v for k, v in match.items() if v})
            entry[self._route_target_key(target, balancer_tags,
                                         outbound_tags)] = target
            return entry

        pre, post = [], []
        if basic["block_bittorrent"]:
            pre.append(rule("tizropanel-block-bittorrent", "block",
                            protocol=["bittorrent"]))
        if basic["block_ips"]:
            pre.append(rule("tizropanel-block-ips", "block",
                            ip=basic["block_ips"]))
        if basic["block_domains"]:
            pre.append(rule("tizropanel-block-domains", "block",
                            domain=basic["block_domains"]))
        if basic["direct_ips"]:
            post.append(rule("tizropanel-direct-ips", "direct",
                             ip=basic["direct_ips"]))
        if basic["direct_domains"]:
            post.append(rule("tizropanel-direct-domains", "direct",
                             domain=basic["direct_domains"]))
        if basic["ipv4_outbound"]:
            post.append(rule("tizropanel-ipv4", basic["ipv4_outbound"],
                             ip=["0.0.0.0/0"]))
        post.append(rule("tizropanel-default", basic["default_outbound"]))
        return pre, post

    @staticmethod
    def _custom_routing_rules(template):
        routing = template.get("routing") or {}
        rules = routing.get("rules") or []
        out = []
        for entry in rules:
            if not isinstance(entry, dict):
                continue
            if _str(entry.get("ruleTag")).startswith("tizropanel-"):
                continue
            if entry.get("inboundTag") == ["api"] and \
                    entry.get("outboundTag") == "api":
                continue
            out.append(entry)
        return out

    def _compose_routing(self, template, basic, custom_rules):
        routing = dict(template.get("routing") or {})
        if basic is None:
            routing["rules"] = custom_rules
            return routing
        pre, post = self._basic_routing_rules(basic, template)
        routing["domainStrategy"] = basic["domain_strategy"]
        routing["rules"] = pre + custom_rules + post
        return routing

    def _ensure_route_outbounds(self, template, basic):
        outbounds = template.get("outbounds")
        if not isinstance(outbounds, list) or not outbounds:
            outbounds = [{"tag": "direct", "protocol": "freedom"},
                         {"tag": "block", "protocol": "blackhole"}]
        tags = [_str(o.get("tag")) for o in outbounds
                if isinstance(o, dict)]
        need_block = bool(basic["block_bittorrent"]
                          or basic["block_ips"]
                          or basic["block_domains"])
        need_direct = bool(basic["direct_ips"]
                           or basic["direct_domains"]
                           or basic["default_outbound"] == "direct"
                           or basic["ipv4_outbound"] == "direct")
        if need_direct and "direct" not in tags:
            outbounds.append({"tag": "direct", "protocol": "freedom"})
        if need_block and "block" not in tags:
            outbounds.append({"tag": "block", "protocol": "blackhole"})
        template["outbounds"] = outbounds

    def routing_state(self):
        template = self._template_dict()
        outbound_tags, balancer_tags = self._routing_targets(template)
        return {
            "basic": self.routing_basic(),
            "basic_saved": bool(self.get_setting("routing_basic_json")),
            "rules": self._custom_routing_rules(template),
            "outbounds": outbound_tags,
            "balancers": balancer_tags,
            "balancer_details": self._balancers(template),
            "routing": template.get("routing") or {
                "domainStrategy": "AsIs", "rules": []},
        }

    def save_routing_basic(self, data):
        template = self._template_dict()
        basic = self._normalize_routing_basic(data or {}, template)
        self._ensure_route_outbounds(template, basic)
        custom = self._custom_routing_rules(template)
        template["routing"] = self._compose_routing(
            template, basic, custom)
        self.set_setting("xray_template_json",
                         json.dumps(template, ensure_ascii=False))
        self.set_setting("routing_basic_json",
                         json.dumps(basic, ensure_ascii=False))
        warnings = []
        if basic["block_bittorrent"]:
            warnings.append("مسدودسازی BitTorrent نیازمند روشن بودن "
                            "Sniffing روی اینباند است.")
        if basic["ipv4_outbound"] and \
                basic["domain_strategy"] == "AsIs":
            warnings.append("برای هدایت دامنه‌ها از مسیر IPv4، "
                            "Domain Strategy را IPIfNonMatch کنید.")
        return {"basic": basic, "rules": custom,
                "routing": template["routing"], "warnings": warnings,
                "xray": self.apply_changes()}

    @classmethod
    def _validate_port_spec(cls, value, field):
        text = _str(value)
        if not text:
            return ""
        for part in text.split(","):
            part = part.strip()
            m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
            if not m or not (0 < int(m.group(1)) <= 65535) or \
                    (m.group(2) and not (int(m.group(1))
                                         <= int(m.group(2)) <= 65535)):
                raise ApiError(400, "%s: bad port spec %s"
                               % (field, text))
        return text

    def _validate_custom_rule(self, entry, template):
        if not isinstance(entry, dict):
            raise ApiError(400, "routing rule must be an object")
        outbound_tags, balancer_tags = self._routing_targets(template)
        rule = dict(entry)
        rule["type"] = "field"
        tag = _str(rule.get("ruleTag") or rule.get("tag"))
        if tag:
            if tag.startswith("tizropanel-") or not re.fullmatch(
                    r"[A-Za-z0-9_.\-]{1,64}", tag):
                raise ApiError(400, "bad rule tag: %s" % tag)
            rule["ruleTag"] = tag
        rule.pop("tag", None)
        target = _str(rule.get("outboundTag")
                      or rule.get("balancerTag")
                      or rule.get("outbound"))
        if not target:
            raise ApiError(400, "routing rule needs an outbound")
        if target not in outbound_tags + balancer_tags:
            raise ApiError(400, "rule outbound not found: %s" % target)
        rule.pop("outbound", None)
        rule.pop("outboundTag", None)
        rule.pop("balancerTag", None)
        rule[self._route_target_key(target, balancer_tags,
                                    outbound_tags)] = target
        if "domain" in rule:
            rule["domain"] = self._validate_route_domains(
                rule["domain"], "domain")
        if "ip" in rule:
            rule["ip"] = self._validate_route_ips(rule["ip"], "ip")
        if "source" in rule:
            rule["source"] = self._validate_route_ips(
                rule["source"], "source")
        for key in ("port", "sourcePort"):
            if key in rule:
                rule[key] = self._validate_port_spec(rule[key], key)
                if not rule[key]:
                    rule.pop(key)
        for key in ("network", "protocol", "inboundTag", "user"):
            if key in rule:
                values = _split_list(rule[key])
                if values:
                    rule[key] = values
                else:
                    rule.pop(key)
        for key in list(rule):
            if rule[key] in ("", [], None):
                rule.pop(key)
        return rule

    def save_routing_rules(self, rules_in):
        if not isinstance(rules_in, list):
            raise ApiError(400, "rules must be a list")
        if len(rules_in) > 200:
            raise ApiError(400, "too many routing rules")
        template = self._template_dict()
        custom = [self._validate_custom_rule(r, template)
                  for r in rules_in]
        basic = self.routing_basic() if self.get_setting(
            "routing_basic_json") else None
        if basic is not None:
            self._ensure_route_outbounds(template, basic)
        template["routing"] = self._compose_routing(
            template, basic, custom)
        self.set_setting("xray_template_json",
                         json.dumps(template, ensure_ascii=False))
        return {"rules": custom, "routing": template["routing"],
                "xray": self.apply_changes()}


    # ----- balancers: load distribution over outbound prefixes -------
    BALANCER_STRATEGIES = ("random", "roundRobin", "leastPing",
                           "leastLoad")

    @staticmethod
    def _balancers(template):
        routing = template.get("routing") or {}
        out = []
        for entry in routing.get("balancers") or []:
            if isinstance(entry, dict) and _str(entry.get("tag")):
                out.append(entry)
        return out

    def _normalize_balancer(self, data, template, original_tag=""):
        if not isinstance(data, dict):
            raise ApiError(400, "balancer must be an object")
        data = data.get("balancer", data)
        if not isinstance(data, dict):
            raise ApiError(400, "balancer must be an object")
        tag = _str(data.get("tag"))
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", tag):
            raise ApiError(400, "bad balancer tag: %s" % tag)
        outbound_tags, balancer_tags = self._routing_targets(template)
        if tag in outbound_tags:
            raise ApiError(409, "balancer tag already used by an "
                                "outbound: %s" % tag)
        if tag in balancer_tags and tag != original_tag:
            raise ApiError(409, "duplicate balancer tag: %s" % tag)
        strategy_in = data.get("strategy")
        if isinstance(strategy_in, dict):
            strategy_type = _str(strategy_in.get("type"), "random")
            settings = strategy_in.get("settings") or {}
        else:
            strategy_type = _str(strategy_in or data.get("strategy_type"),
                                 "random") or "random"
            settings = data.get("strategy_settings") or {}
        # Accept the capitalised labels shown in other panels too.
        strategy_type = {"Random": "random", "RoundRobin": "roundRobin",
                         "Round Robin": "roundRobin",
                         "LeastPing": "leastPing",
                         "Least Ping": "leastPing",
                         "LeastLoad": "leastLoad",
                         "Least Load": "leastLoad"}.get(
                             strategy_type, strategy_type)
        if strategy_type not in self.BALANCER_STRATEGIES:
            raise ApiError(400, "bad balancer strategy: %s"
                           % strategy_type)
        if not isinstance(settings, dict):
            raise ApiError(400, "balancer strategy settings must be "
                                "an object")
        selector = []
        for entry in _split_list(data.get("selector")):
            if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", entry):
                raise ApiError(400, "bad selector entry: %s" % entry)
            if not any(t.startswith(entry) for t in outbound_tags):
                raise ApiError(400, "selector matches no outbound: %s"
                               % entry)
            if entry not in selector:
                selector.append(entry)
        if not selector:
            raise ApiError(400, "balancer needs at least one selector")
        if len(selector) > 100:
            raise ApiError(400, "too many selector entries")
        fallback = _str(data.get("fallbackTag")
                        or data.get("fallback_tag")
                        or data.get("fallback"))
        if fallback:
            known = outbound_tags + [t for t in balancer_tags
                                     if t != original_tag] + [tag]
            if fallback == tag:
                raise ApiError(400, "balancer fallback cannot be itself")
            if fallback not in known:
                raise ApiError(400, "fallback not found: %s" % fallback)
        balancer = {"tag": tag, "selector": selector,
                    "strategy": {"type": strategy_type}}
        if settings:
            balancer["strategy"]["settings"] = settings
        if fallback:
            balancer["fallbackTag"] = fallback
        return balancer

    @staticmethod
    def _sync_observatory(template, balancers, old_balancers=()):
        """leastPing needs observatory, leastLoad burstObservatory;
        keep their subjectSelector covering the balancer selectors."""
        for key, types, defaults in (
                ("observatory", ("leastPing",),
                 {"probeUrl": "https://www.google.com/generate_204",
                  "probeInterval": "30s"}),
                ("burstObservatory", ("leastLoad",),
                 {"pingConfig": {
                     "destination": "https://www.google.com/generate_204",
                     "interval": "30s", "sampling": 2,
                     "timeout": "5s"}})):
            selectors = []
            for balancer in balancers:
                strategy = balancer.get("strategy") or {}
                if _str(strategy.get("type")) in types:
                    for entry in balancer.get("selector") or []:
                        if entry not in selectors:
                            selectors.append(entry)
            current = template.get(key)
            if selectors:
                merged = dict(defaults)
                if isinstance(current, dict):
                    merged.update(current)
                merged["subjectSelector"] = selectors
                template[key] = merged
            elif isinstance(current, dict):
                old = []
                for balancer in old_balancers:
                    strategy = balancer.get("strategy") or {}
                    if _str(strategy.get("type")) in types:
                        for entry in balancer.get("selector") or []:
                            if entry not in old:
                                old.append(entry)
                if old and current.get("subjectSelector") == old:
                    template.pop(key, None)

    def _store_balancers(self, template, balancers):
        old_balancers = self._balancers(template)
        routing = dict(template.get("routing") or {})
        if balancers:
            routing["balancers"] = balancers
        else:
            routing.pop("balancers", None)
        template["routing"] = routing
        self._sync_observatory(template, balancers, old_balancers)
        self.set_setting("xray_template_json",
                         json.dumps(template, ensure_ascii=False))
        return self.apply_changes()

    def save_balancer(self, data, original_tag=""):
        template = self._template_dict()
        balancer = self._normalize_balancer(data or {}, template,
                                            original_tag)
        balancers = self._balancers(template)
        if original_tag:
            index = next((i for i, b in enumerate(balancers)
                          if _str(b.get("tag")) == original_tag), None)
            if index is None:
                raise ApiError(404, "balancer not found: %s"
                               % original_tag)
            balancers[index] = balancer
            if balancer["tag"] != original_tag:
                # Keep every reference pointing at the renamed balancer.
                routing = template.get("routing") or {}
                for rule in routing.get("rules") or []:
                    if isinstance(rule, dict) and \
                            rule.get("balancerTag") == original_tag:
                        rule["balancerTag"] = balancer["tag"]
                for other in balancers:
                    if other is not balancer and \
                            other.get("fallbackTag") == original_tag:
                        other["fallbackTag"] = balancer["tag"]
                basic = self.routing_basic()
                changed = False
                for key in ("default_outbound", "ipv4_outbound"):
                    if basic.get(key) == original_tag:
                        basic[key] = balancer["tag"]
                        changed = True
                if changed and self.get_setting("routing_basic_json"):
                    self.set_setting(
                        "routing_basic_json",
                        json.dumps(basic, ensure_ascii=False))
                    template["routing"] = self._compose_routing(
                        template, basic,
                        self._custom_routing_rules(template))
        else:
            balancers.append(balancer)
        result = self._store_balancers(template, balancers)
        return balancer, result

    def delete_balancer(self, tag):
        template = self._template_dict()
        balancers = self._balancers(template)
        if tag not in [_str(b.get("tag")) for b in balancers]:
            raise ApiError(404, "balancer not found: %s" % tag)
        routing = template.get("routing") or {}
        used = [r for r in routing.get("rules") or []
                if isinstance(r, dict)
                and r.get("balancerTag") == tag]
        basic = self.routing_basic()
        if self.get_setting("routing_basic_json") and tag in (
                basic.get("default_outbound"),
                basic.get("ipv4_outbound")):
            used.append({"ruleTag": "tizropanel-basic"})
        fallbacks = [b for b in balancers
                     if _str(b.get("tag")) != tag
                     and b.get("fallbackTag") == tag]
        if used or fallbacks:
            raise ApiError(409, "balancer is still in use: %s" % tag)
        balancers = [b for b in balancers
                     if _str(b.get("tag")) != tag]
        return {"deleted": tag,
                "xray": self._store_balancers(template, balancers)}

    @staticmethod
    def _match_route_domain(entry, domain):
        """True/False, or None when the category cannot be checked
        offline (geosite/ext lists live in the geo files)."""
        low = entry.lower()
        if low.startswith(("geosite:", "ext:")):
            return None
        if low.startswith("full:"):
            return domain == low[5:]
        if low.startswith("domain:"):
            host = low[7:]
            return domain == host or domain.endswith("." + host)
        if low.startswith("keyword:"):
            return low[8:] in domain
        if low.startswith("regexp:"):
            try:
                return bool(re.search(entry[7:], domain))
            except re.error:
                return False
        return low in domain

    @staticmethod
    def _match_route_ip(entry, ip):
        low = entry.lower()
        if low == "geoip:private":
            return bool(ip.is_private or ip.is_loopback
                        or ip.is_link_local or ip.is_reserved)
        if low.startswith(("geoip:", "ext:")):
            return None
        try:
            return ip in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False

    @classmethod
    def _match_route_list(cls, entries, value, matcher):
        if value in ("", None):
            return False
        results = [matcher(e, value) for e in entries]
        if any(r is True for r in results):
            return True
        if any(r is None for r in results):
            return None
        return False

    @staticmethod
    def _match_port_spec(spec, port):
        if not port:
            return False
        for part in str(spec).split(","):
            part = part.strip()
            if "-" in part:
                lo, _, hi = part.partition("-")
                if lo.isdigit() and hi.isdigit() and \
                        int(lo) <= port <= int(hi):
                    return True
            elif part.isdigit() and int(part) == port:
                return True
        return False

    def test_routing(self, data):
        data = data or {}
        domain = _str(data.get("domain")).lower()
        domain = re.sub(r"^[a-z]+://", "", domain).split("/")[0]
        domain = domain.split(":")[0].strip(".")
        ip_text = _str(data.get("ip"))
        ip = None
        if ip_text:
            try:
                ip = ipaddress.ip_address(ip_text)
            except ValueError:
                raise ApiError(400, "bad test IP: %s" % ip_text)
        if not domain and ip is None:
            raise ApiError(400, "test needs a domain or an IP")
        port = _int(data.get("port"), "port", default=0,
                    minimum=0, maximum=65535)
        network = _str(data.get("network")).lower()
        protocol = _str(data.get("protocol")).lower()
        inbound = _str(data.get("inbound_tag")
                       or data.get("inboundTag"))
        user = _str(data.get("user"))
        template = self._template_dict()
        routing = template.get("routing") or {}
        rules = routing.get("rules") or []
        outbound_tags, _ = self._routing_targets(template)
        maybe = []
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            if rule.get("inboundTag") == ["api"] and \
                    rule.get("outboundTag") == "api":
                continue
            checks = []
            if rule.get("domain"):
                checks.append(self._match_route_list(
                    _split_list(rule["domain"]), domain,
                    self._match_route_domain))
            if rule.get("ip"):
                checks.append(self._match_route_list(
                    _split_list(rule["ip"]), ip,
                    self._match_route_ip) if ip is not None else None)
            if rule.get("port"):
                checks.append(self._match_port_spec(rule["port"], port))
            if rule.get("network"):
                nets = [n.lower() for n in _split_list(rule["network"])]
                checks.append(bool(network) and network in nets)
            if rule.get("protocol"):
                protos = [p.lower()
                          for p in _split_list(rule["protocol"])]
                checks.append(bool(protocol) and protocol in protos)
            if rule.get("inboundTag"):
                checks.append(bool(inbound) and inbound in _split_list(
                    rule["inboundTag"]))
            if rule.get("user"):
                checks.append(bool(user) and user in _split_list(
                    rule["user"]))
            if any(c is False for c in checks):
                continue
            target = _str(rule.get("outboundTag")
                          or rule.get("balancerTag"))
            if any(c is None for c in checks):
                maybe.append({"rule_index": index,
                              "rule_tag": _str(rule.get("ruleTag")),
                              "target": target,
                              "reason": "دسته Geo بدون فایل Geo "
                                        "قابل بررسی نیست"})
                continue
            return {"matched": True, "target": target,
                    "outbound_tag": _str(rule.get("outboundTag")),
                    "balancer_tag": _str(rule.get("balancerTag")),
                    "rule_index": index,
                    "rule_tag": _str(rule.get("ruleTag")),
                    "maybe": maybe,
                    "domain_strategy": routing.get(
                        "domainStrategy", "AsIs"),
                    "reason": "اولین قانون منطبق در ترتیب مسیریابی"}
        return {"matched": False,
                "target": outbound_tags[0] if outbound_tags else "",
                "outbound_tag": outbound_tags[0] if outbound_tags else "",
                "balancer_tag": "", "rule_index": -1, "rule_tag": "",
                "maybe": maybe,
                "domain_strategy": routing.get("domainStrategy", "AsIs"),
                "reason": "هیچ قانونی منطبق نشد؛ Xray از اولین خروجی "
                          "استفاده می‌کند"}

    @classmethod
    def validate_outbound(cls, outbound):
        if not isinstance(outbound, dict):
            raise ApiError(400, "outbound must be a JSON object")
        tag = _str(outbound.get("tag"))
        protocol = _str(outbound.get("protocol")).lower()
        if not tag:
            raise ApiError(400, "outbound tag is required")
        if protocol not in cls.OUTBOUND_PROTOCOLS:
            raise ApiError(400, "unknown outbound protocol: %s" % protocol)
        for key in ("settings", "streamSettings", "proxySettings", "mux"):
            if key in outbound and not isinstance(outbound[key], dict):
                raise ApiError(400, "outbound %s must be an object" % key)
        outbound = dict(outbound)
        outbound["tag"], outbound["protocol"] = tag, protocol
        return outbound

    @classmethod
    def build_outbound(cls, data):
        """Structured Basics form -> Xray outbound dict."""
        if not isinstance(data, dict):
            raise ApiError(400, "outbound data must be an object")
        def pick(*keys, default=""):
            for key in keys:
                if data.get(key) not in (None, ""):
                    return data[key]
            return default
        protocol = _str(pick("protocol")).lower()
        tag = _str(pick("tag"))
        if protocol not in cls.OUTBOUND_PROTOCOLS:
            raise ApiError(400, "unknown outbound protocol: %s" % protocol)
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", tag or ""):
            raise ApiError(400, "outbound tag: letters/digits/-_. only")
        address = _str(pick("address", "endpoint"))
        default_port = {"socks": 1080, "http": 1080, "dns": 53,
                        "wireguard": 51820}.get(protocol, 443)
        port = _int(pick("port", default=default_port), "port",
                    default=default_port, minimum=1, maximum=65535)
        needs_address = protocol in ("vless", "vmess", "trojan",
                                     "shadowsocks", "socks", "http",
                                     "wireguard")
        if needs_address and not address:
            raise ApiError(400, "outbound address is required")
        oid = _str(pick("id", "uuid", "user_id"))
        encryption = _str(pick("encryption", "method", "security_level")) or \
            ("none" if protocol == "vless" else "")
        password = _str(pick("password", "pass"))
        username = _str(pick("username", "user"))
        flow = _str(pick("flow"))
        target = _str(pick("target_strategy", "targetStrategy"))
        if target and target not in ("AsIs", "UseIP", "UseIPv4", "UseIPv6",
                                     "ForceIP", "ForceIPv4", "ForceIPv6"):
            raise ApiError(400, "unknown targetStrategy: %s" % target)
        settings = {}
        if protocol == "vless":
            if not oid:
                raise ApiError(400, "VLESS outbound ID is required")
            user = {"id": oid, "encryption": encryption or "none"}
            if flow:
                user["flow"] = flow
            settings = {"vnext": [{"address": address, "port": port,
                                   "users": [user]}]}
            reverse = _str(pick("reverse_tag", "reverseTag"))
            if reverse:
                settings["reverse"] = {"tag": reverse}
        elif protocol == "vmess":
            if not oid:
                raise ApiError(400, "VMess outbound ID is required")
            settings = {"vnext": [{"address": address, "port": port,
                                   "users": [{
                                       "id": oid,
                                       "alterId": _int(
                                           pick("alter_id", "alterId",
                                                default=0), "alterId",
                                           default=0, minimum=0),
                                       "security": encryption or "auto"}]}]}
        elif protocol == "trojan":
            if not password:
                raise ApiError(400, "Trojan outbound password is required")
            server = {"address": address, "port": port,
                      "password": password}
            if flow:
                server["flow"] = flow
            settings = {"servers": [server]}
        elif protocol == "shadowsocks":
            if not password:
                raise ApiError(400,
                               "Shadowsocks outbound password is required")
            settings = {"servers": [{
                "address": address, "port": port,
                "method": encryption or "aes-128-gcm",
                "password": password,
                "uot": _bool(pick("uot", default=False), False)}]}
        elif protocol in ("socks", "http"):
            server = {"address": address, "port": port}
            if username or password:
                server["users"] = [{"user": username, "pass": password}]
            settings = {"servers": [server]}
        elif protocol == "wireguard":
            secret = _str(pick("secret_key", "secretKey")) or oid
            public = _str(pick("public_key", "publicKey"))
            if not secret or not public:
                raise ApiError(400, "WireGuard outbound needs secret and "
                                    "peer public keys")
            endpoint = address if ":" in address.rsplit("]", 1)[-1] \
                else "%s:%d" % (address, port)
            settings = {
                "secretKey": secret,
                "address": _split_list(pick("local_address",
                                            "localAddress")) or
                ["10.5.0.2/32"],
                "peers": [{"publicKey": public, "endpoint": endpoint,
                           "allowedIPs": ["0.0.0.0/0", "::/0"],
                           "keepAlive": 25}],
                "mtu": _int(pick("mtu", default=1420), "mtu",
                            default=1420, minimum=576, maximum=9000)}
            reserved = pick("reserved", default=None)
            if reserved:
                settings["reserved"] = _json_list(reserved, "reserved") \
                    if isinstance(reserved, str) else reserved
        elif protocol == "freedom":
            settings = {"domainStrategy": target or "AsIs"}
            if address:
                settings["redirect"] = "%s:%d" % (address, port)
        elif protocol == "blackhole":
            response = _str(pick("response_type", "responseType")) or "none"
            if response not in ("none", "http"):
                raise ApiError(400, "blackhole response must be none/http")
            settings = {"response": {"type": response}}
        elif protocol == "dns":
            settings = {"network": _str(pick("dns_network")) or "udp",
                        "address": address or "8.8.8.8", "port": port}
        elif protocol == "loopback":
            inbound_tag = _str(pick("inbound_tag", "inboundTag")) or address
            if not inbound_tag:
                raise ApiError(400, "loopback inboundTag is required")
            settings = {"inboundTag": inbound_tag}
        if target and protocol != "freedom":
            settings["targetStrategy"] = target
        outbound = {"tag": tag, "protocol": protocol,
                    "settings": settings}
        send_through = _str(pick("send_through", "sendThrough"))
        if send_through:
            outbound["sendThrough"] = send_through
        chain = _str(pick("chain_tag", "proxy_tag", "proxyTag"))
        if chain:
            if chain == tag:
                raise ApiError(400, "outbound cannot chain to itself")
            outbound["proxySettings"] = {
                "tag": chain,
                "transportLayer": _bool(
                    pick("transport_layer", default=False), False)}
        # streamSettings: transmission / obfuscation / security / sockopts
        transmission = (_str(pick("transmission", "network")) or "raw").lower()
        if transmission not in ("raw", "tcp", "ws", "grpc", "httpupgrade",
                                "xhttp", "mkcp", "kcp"):
            raise ApiError(400, "unknown transmission: %s" % transmission)
        security = (_str(pick("security")) or "none").lower()
        if security not in ("none", "tls", "reality"):
            raise ApiError(400, "unknown outbound security: %s" % security)
        if security == "reality" and protocol != "vless":
            raise ApiError(400, "Reality outbound is VLESS only")
        obfuscation = _bool(pick("http_obfuscation", "httpObfuscation",
                                 default=False), False)
        sockopts_on = _bool(pick("sockopts", default=False), False)
        masks = pick("tcp_masks", "tcpMasks", default=None)
        if isinstance(masks, str) and masks.strip():
            try:
                masks = json.loads(masks)
            except ValueError:
                raise ApiError(400, "tcp_masks must be a JSON list")
        if masks and not (isinstance(masks, list) and
                          all(isinstance(m, dict) and m.get("type")
                              for m in masks)):
            raise ApiError(400, "tcp_masks must be a list of {type,...}")
        stream_protocols = ("vless", "vmess", "trojan", "shadowsocks",
                            "socks", "http")
        if protocol in stream_protocols and (
                transmission != "raw" or security != "none" or
                obfuscation or sockopts_on or masks):
            network = {"raw": "tcp", "kcp": "mkcp"}.get(transmission,
                                                        transmission)
            stream = {"network": network, "security": security}
            path = _str(pick("path"), "/")
            host = _str(pick("host", "authority"))
            if network == "tcp":
                header = {"type": "http" if obfuscation else "none"}
                if obfuscation:
                    header["request"] = {
                        "path": [path or "/"],
                        "headers": {"Host": _split_list(host) or
                                    [address]}}
                stream["tcpSettings"] = {"header": header}
            elif network == "ws":
                stream["wsSettings"] = {"path": path or "/"}
                if host:
                    stream["wsSettings"]["headers"] = {"Host": host}
            elif network == "grpc":
                stream["grpcSettings"] = {
                    "serviceName": _str(pick("service_name",
                                             "serviceName")) or "grpc",
                    "multiMode": _bool(pick("multi_mode", default=False),
                                       False)}
            elif network == "httpupgrade":
                stream["httpupgradeSettings"] = {"path": path or "/",
                                                 "host": host}
            elif network == "xhttp":
                stream["xhttpSettings"] = {
                    "path": path or "/", "host": host,
                    "mode": _str(pick("xhttp_mode")) or "auto"}
            elif network == "mkcp":
                stream["kcpSettings"] = {
                    "header": {"type": _str(pick("kcp_header")) or "none"},
                    "seed": _str(pick("kcp_seed", "seed"))}
            if security == "tls":
                tls = {"serverName": _str(pick("sni", "server_name",
                                               "serverName")) or host or
                       address,
                       "allowInsecure": _bool(
                           pick("allow_insecure", "allowInsecure",
                                default=False), False),
                       "fingerprint": _str(pick("fingerprint")) or "chrome"}
                alpn = _split_list(pick("alpn"))
                if alpn:
                    tls["alpn"] = alpn
                stream["tlsSettings"] = tls
            elif security == "reality":
                public = _str(pick("reality_public_key", "public_key",
                                   "publicKey"))
                if not public:
                    raise ApiError(400, "Reality public key is required")
                stream["realitySettings"] = {
                    "serverName": _str(pick("sni", "server_name",
                                            "serverName")) or host,
                    "publicKey": public,
                    "shortId": _str(pick("reality_short_id", "short_id",
                                         "shortId")),
                    "fingerprint": _str(pick("fingerprint")) or "chrome",
                    "spiderX": _str(pick("spider_x", "spiderX")) or "/"}
            if sockopts_on:
                sockopt = {}
                mark = _int(pick("sockopt_mark", default=0), "sockopt_mark",
                            default=0, minimum=0)
                if mark:
                    sockopt["mark"] = mark
                tproxy = _str(pick("sockopt_tproxy"))
                if tproxy:
                    if tproxy not in ("redirect", "tproxy", "off"):
                        raise ApiError(400, "unknown sockopt tproxy")
                    sockopt["tproxy"] = tproxy
                if _bool(pick("sockopt_tcp_fast_open", default=False),
                         False):
                    sockopt["tcpFastOpen"] = True
                if _bool(pick("sockopt_tcp_mptcp", default=False), False):
                    sockopt["tcpMptcp"] = True
                interface = _str(pick("sockopt_interface"))
                if interface:
                    sockopt["interface"] = interface
                stream["sockopt"] = sockopt
            if masks:
                stream["finalmask"] = {"tcp": masks}
            outbound["streamSettings"] = stream
        if _bool(pick("mux", default=False), False):
            outbound["mux"] = {
                "enabled": True,
                "concurrency": _int(pick("mux_concurrency", default=8),
                                    "mux_concurrency", default=8,
                                    minimum=-1, maximum=1024),
                "xudpConcurrency": _int(
                    pick("mux_xudp_concurrency", default=16),
                    "mux_xudp_concurrency", default=16,
                    minimum=-1, maximum=1024),
                "xudpProxyUDP443": _str(
                    pick("mux_xudp_proxy_udp443")) or "reject"}
        return cls.validate_outbound(outbound)

    def save_outbound(self, data, original_tag=None):
        if isinstance(data, dict) and data.get("link"):
            outbound = self.validate_outbound(parse_share_link(data["link"]))
        elif isinstance(data, dict) and (
                "outbound" in data or "json" in data):
            raw = data.get("outbound", data.get("json"))
            outbound = self.validate_outbound(_json_obj(raw, "outbound"))
        elif isinstance(data, dict) and "settings" in data and \
                "protocol" in data and "address" not in data:
            outbound = self.validate_outbound(data)
        else:
            outbound = self.build_outbound(data or {})
        outbounds = self.list_outbounds()
        tags = [o.get("tag") for o in outbounds]
        if original_tag is None and outbound["tag"] in tags:
            raise ApiError(409, "outbound tag already exists: %s"
                           % outbound["tag"])
        if original_tag is not None:
            if original_tag not in tags:
                raise ApiError(404, "outbound not found: %s" % original_tag)
            if outbound["tag"] != original_tag and \
                    outbound["tag"] in tags:
                raise ApiError(409, "outbound tag already exists: %s"
                               % outbound["tag"])
            outbounds = [outbound if o.get("tag") == original_tag else o
                         for o in outbounds]
        else:
            outbounds.append(outbound)
        return outbound, self._store_outbounds(outbounds)

    def delete_outbound(self, tag):
        if tag in ("direct", "block"):
            raise ApiError(400, "direct/block outbounds cannot be deleted")
        outbounds = self.list_outbounds()
        kept = [o for o in outbounds if o.get("tag") != tag]
        if len(kept) == len(outbounds):
            raise ApiError(404, "outbound not found: %s" % tag)
        return {"deleted": tag, "xray": self._store_outbounds(kept)}

    def add_outbound_preset(self, key, data=None):
        data = data or {}
        key = _str(key).lower()
        tag = _str(data.get("tag")) or key
        if key == "warp":
            priv = _str(data.get("private_key")) or wireguard_keypair()[0]
            outbound = {
                "tag": tag, "protocol": "wireguard",
                "settings": {
                    "secretKey": priv,
                    "address": _split_list(data.get("address")) or
                    ["172.16.0.2/32"],
                    "peers": [{
                        "publicKey": _str(data.get("public_key")) or
                        "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                        "endpoint": _str(data.get("endpoint")) or
                        "engage.cloudflareclient.com:2408",
                        "allowedIPs": ["0.0.0.0/0", "::/0"],
                        "keepAlive": 25}],
                    "mtu": int(data.get("mtu") or 1280),
                    "reserved": data.get("reserved") or [0, 0, 0]}}
        elif key in ("nordvpn", "nord", "pia"):
            if data.get("private_key") or key == "nordvpn":
                outbound = {
                    "tag": tag, "protocol": "wireguard",
                    "settings": {
                        "secretKey": _str(data.get("private_key")),
                        "address": _split_list(data.get("address")) or
                        ["10.5.0.2/32"],
                        "peers": [{
                            "publicKey": _str(data.get("public_key")),
                            "endpoint": _str(data.get("endpoint")),
                            "allowedIPs": ["0.0.0.0/0", "::/0"],
                            "keepAlive": 25}],
                        "mtu": int(data.get("mtu") or 1420)}}
            else:
                outbound = {
                    "tag": tag, "protocol": "socks",
                    "settings": {"servers": [{
                        "address": _str(data.get("endpoint")) or
                        "proxy-nl.privateinternetaccess.com",
                        "port": int(data.get("port") or 1080),
                        "users": [{"user": _str(data.get("username")),
                                   "pass": _str(data.get("password"))}]}]}}
        elif key in ("socks", "http", "vless", "trojan", "shadowsocks",
                     "wireguard", "freedom", "blackhole", "dns",
                     "loopback"):
            outbound = {"tag": tag, "protocol": key,
                        "settings": data.get("settings") or {}}
        else:
            raise ApiError(400, "unknown outbound preset: %s" % key)
        if data.get("chain_tag") or data.get("proxy_tag"):
            outbound["proxySettings"] = {
                "tag": _str(data.get("chain_tag")
                            or data.get("proxy_tag")),
                "transportLayer": bool(data.get("transport_layer"))}
        if data.get("send_through"):
            outbound["sendThrough"] = _str(data.get("send_through"))
        template = self._template_dict()
        outbounds = template.get("outbounds") or [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}]
        outbounds = [o for o in outbounds if o.get("tag") != tag]
        outbounds.append(outbound)
        template["outbounds"] = outbounds
        self.set_setting("xray_template_json",
                         json.dumps(template, ensure_ascii=False))
        return outbound, self.apply_changes()

    def geo_categories(self):
        return {
            "geosite": ["category-ads-all", "category-ir", "cn",
                        "category-ru", "google", "youtube", "telegram",
                        "whatsapp", "instagram", "twitter", "facebook",
                        "netflix", "spotify", "openai", "github",
                        "microsoft", "apple", "amazon", "cloudflare",
                        "geolocation-!cn", "private"],
            "geoip": ["ir", "cn", "ru", "us", "de", "nl", "private",
                      "cloudflare", "google", "telegram", "facebook",
                      "twitter", "netflix"],
        }

    def update_geo_files(self):
        settings = self.panel_settings()
        targets = []
        for name, url in (("geoip.dat", settings.get("geoip_url")),
                          ("geosite.dat", settings.get("geosite_url"))):
            if not url:
                continue
            directory = "/usr/local/share/xray"
            if not os.path.isdir(directory) or \
                    not os.access(directory, os.W_OK):
                directory = os.path.join(self.config.data_dir, "geo")
            os.makedirs(directory, exist_ok=True)
            path = os.path.join(directory, name)
            req = urllib.request.Request(
                url, headers={"User-Agent": "TizroPanel"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read(64 * 1024 * 1024)
            if len(data) < 1024:
                raise ApiError(502, "geo file %s too small" % name)
            tmp = path + ".tmp"
            with open(tmp, "wb") as fh:
                fh.write(data)
            os.replace(tmp, path)
            targets.append({"file": path, "bytes": len(data)})
        return {"updated": targets}

    def reality_scan(self, host, port=443):
        if not _str(host):
            candidates = _split_list(self.panel_settings().get(
                "reality_scan_candidates"))
            results = []
            for candidate in candidates[:20]:
                name, _sep, candidate_port = candidate.rpartition(":")
                try:
                    results.append(self.reality_scan(
                        name, int(candidate_port or 443)))
                except Exception as exc:
                    results.append({"host": name,
                                    "port": int(candidate_port or 443),
                                    "ok": False, "error": str(exc)})
            return {"candidates": results}
        host = _str(host).split(":")[0].strip()
        if not host or not re.match(r"^[A-Za-z0-9_.\-]+$", host):
            raise ApiError(400, "invalid host")
        port = _int(port, "port", default=443, minimum=1, maximum=65535)
        started = time.time()
        ctx = ssl_mod.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl_mod.CERT_NONE
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert(binary_form=True) or b""
                return {"host": host, "port": port, "ok": True,
                        "tls_version": tls.version(),
                        "cipher": (tls.cipher() or [None])[0],
                        "alpn": tls.selected_alpn_protocol(),
                        "cert_bytes": len(cert),
                        "latency_ms": int((time.time() - started) * 1000)}

    def port_check(self, host, port):
        host = _str(host).strip()
        port = _int(port, "port", minimum=1, maximum=65535)
        started = time.time()
        try:
            with socket.create_connection((host, port), timeout=5):
                return {"host": host, "port": port, "open": True,
                        "latency_ms": int((time.time() - started) * 1000)}
        except OSError as exc:
            return {"host": host, "port": port, "open": False,
                    "error": str(exc)}

    def check_tunnel_health(self, force=False):
        settings = self.panel_settings()
        if not force and settings.get("tunnel_health_enabled") not in (
                "1", "true"):
            return {"enabled": False}
        url = settings.get("tunnel_health_url") or \
            "https://www.cloudflare.com/cdn-cgi/trace"
        proxy = settings.get("tunnel_health_proxy") or ""
        opener = urllib.request.build_opener()
        if proxy.startswith(("http://", "https://")):
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy,
                                             "https": proxy}))
        ok = False
        error = ""
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "TizroPanel-health"})
            with opener.open(req, timeout=10) as resp:
                ok = 200 <= resp.status < 400
                resp.read(4096)
        except Exception as exc:
            error = str(exc)
        failures = int(self.get_setting("tunnel_health_fail_count") or 0)
        failures = 0 if ok else failures + 1
        self.set_setting("tunnel_health_fail_count", str(failures))
        limit = int(settings.get("tunnel_health_failures") or 3)
        restarted = False
        if not ok and failures >= max(1, limit):
            last = int(self.get_setting("tunnel_health_last_restart") or 0)
            if int(time.time()) - last >= 300:
                self.apply_changes()
                self.set_setting("tunnel_health_last_restart",
                                 str(int(time.time())))
                self.set_setting("tunnel_health_fail_count", "0")
                restarted = True
                self.notify("TizroPanel tunnel health check failed %d "
                            "times; Xray restarted." % failures)
        return {"enabled": True, "ok": ok, "error": error,
                "failures": failures, "restarted": restarted,
                "url": url, "proxy": proxy}

    # ----- multi-node live sync -------------------------------------------
    def sync_client_to_nodes(self, client, action="upsert"):
        """Best-effort fan-out of a client change to enabled nodes
        (multi-node behaviour). Never raises."""
        if self.panel_settings().get("node_sync") not in ("1", "true"):
            return []
        results = []
        for node in self.list_nodes():
            if not node.get("enable"):
                continue
            try:
                if action == "delete":
                    remote = self._node_request(
                        node, "GET", "/api/clients")
                    rows = remote.get("data") or []
                    for row in rows:
                        if row.get("name") == client.get("name"):
                            self._node_request(
                                node, "DELETE",
                                "/api/clients/%d" % row["id"])
                    results.append({"node": node["name"], "ok": True})
                else:
                    inbounds = (self._node_request(
                        node, "GET", "/api/inbounds").get("data") or [])
                    local_ib = self.get_inbound(client["inbound_id"]) or {}
                    match = [i for i in inbounds
                             if i.get("tag") == local_ib.get("tag")]
                    if not match:
                        results.append({"node": node["name"], "ok": False,
                                        "error": "inbound tag not on node"})
                        continue
                    payload = {k: client.get(k) for k in (
                        "name", "email", "uuid", "password", "sub_id",
                        "total_bytes", "expiry_ts", "enable", "limit_ip",
                        "comment", "tg_id", "flow", "reset_days",
                        "hwid_limit", "trusted_ips", "private_key",
                        "public_key", "allowed_ips")}
                    payload["inbound_id"] = match[0]["id"]
                    remote = self._node_request(node, "GET", "/api/clients")
                    existing = [r for r in (remote.get("data") or [])
                                if r.get("name") == client.get("name")]
                    if existing:
                        self._node_request(
                            node, "PUT",
                            "/api/clients/%d" % existing[0]["id"], payload)
                    else:
                        self._node_request(node, "POST", "/api/clients",
                                           payload)
                    results.append({"node": node["name"], "ok": True})
            except Exception as exc:
                results.append({"node": node.get("name"), "ok": False,
                                "error": str(exc)})
        return results

    def pull_node_inbounds(self, node_id):
        node = [n for n in self.list_nodes() if n["id"] == node_id]
        if not node:
            raise ApiError(404, "node not found")
        if node[0].get("inbound_import") == "none":
            return {"imported": [], "skipped": "inbound_import=none"}
        remote = self._node_request(node[0], "GET", "/api/inbounds")
        imported = []
        for ib in remote.get("data") or []:
            if any(x["tag"] == ib.get("tag")
                   for x in self.list_inbounds()):
                continue
            payload = {k: ib.get(k) for k in (
                "remark", "protocol", "port", "listen", "network",
                "security", "path", "host", "service_name", "tls_cert",
                "tls_key", "reality_dest", "reality_server_names",
                "reality_private_key", "reality_public_key",
                "reality_short_ids", "method", "sniffing", "enable",
                "tag", "total_bytes", "expiry_ts", "reset_day",
                "password", "settings_json", "stream_json",
                "sniffing_json", "fallbacks_json",
                "external_proxy_json")}
            try:
                created, _ = self.create_inbound(payload)
                imported.append(created["tag"])
            except ApiError:
                continue
        return {"imported": imported}

    # ----- telegram bot commands -------------------------------------------
    def handle_tg_update(self, update):
        """Pure handler (testable): returns reply text or None.
        Admins: tg_chat_id / tg_admin_ids. A client whose tg_id
        matches may ask /usage for their own account."""
        message = (update or {}).get("message") or {}
        text = _str(message.get("text")).strip()
        chat_id = str((message.get("chat") or {}).get("id") or "")
        from_id = str((message.get("from") or {}).get("id") or chat_id)
        if not text.startswith("/"):
            return None
        settings = self.panel_settings()
        admins = set(_split_list(settings.get("tg_admin_ids")))
        if settings.get("tg_chat_id"):
            admins.add(str(settings["tg_chat_id"]))
        is_admin = from_id in admins or chat_id in admins
        cmd = text.split()[0].split("@")[0].lower()
        if cmd in ("/start", "/help"):
            return ("TizroPanel bot\n/status وضعیت\n/inbounds اینباندها\n"
                    "/clients کاربران\n/online آنلاین‌ها\n"
                    "/traffic ترافیک\n/usage مصرف من\n"
                    "/backup بکاپ (مدیر)\n/restart ری‌استارت Xray (مدیر)")
        if cmd == "/usage":
            mine = [c for c in self.list_clients()
                    if str(c.get("tg_id") or "") == from_id]
            if not mine:
                return "حسابی با این آیدی تلگرام پیدا نشد."
            lines = []
            for c in mine:
                lines.append("%s: مصرف %d بایت از %s، انقضا %s" % (
                    c["name"], c["up"] + c["down"],
                    c["total_bytes"] or "∞", c["expiry_ts"] or "∞"))
            return "\n".join(lines)
        if not is_admin:
            return "⛔ فقط مدیر پنل."
        if cmd == "/status":
            st = self.status()
            return ("اینباند: %d | کاربر: %d (%d فعال) | آنلاین: %d\n"
                    "ترافیک ↑%d ↓%d\nXray: %s" % (
                        st["inbounds"], st["clients"],
                        st["clients_active"], st["online_clients"],
                        st["traffic_up"], st["traffic_down"],
                        st["xray"]["state"]))
        if cmd == "/inbounds":
            return "\n".join(
                "%s %s:%d %s/%s کاربران=%d" % (
                    ib["remark"] or ib["tag"], ib["protocol"],
                    ib["port"], ib["network"], ib["security"],
                    len(self.list_clients(ib["id"])))
                for ib in self.list_inbounds()) or "اینباندی نیست."
        if cmd == "/clients":
            return "\n".join(
                "%s مصرف=%d/%s %s" % (
                    c["name"], c["up"] + c["down"],
                    c["total_bytes"] or "∞",
                    "فعال" if c["enable"] else "غیرفعال")
                for c in self.list_clients()[:50]) or "کاربری نیست."
        if cmd == "/online":
            online = self.online_clients()
            return "آنلاین: %d\n%s" % (
                len(online),
                "\n".join(c["name"] for c in online[:50]))
        if cmd == "/traffic":
            st = self.status()
            return "آپلود %d\nدانلود %d" % (st["traffic_up"],
                                            st["traffic_down"])
        if cmd == "/restart":
            result = self.apply_changes()
            return "ری‌استارت انجام شد." if result["ok"] else \
                "خطا: %s" % result["error"]
        if cmd == "/backup":
            return "__TIZROPANEL_BACKUP__"
        return "دستور ناشناخته. /help"

    def _tg_api(self, method, payload=None, timeout=35):
        token = self.get_setting("tg_bot_token")
        if not token:
            raise ApiError(400, "telegram bot token not configured")
        data = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(
            "https://api.telegram.org/bot%s/%s" % (token, method),
            data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def start_telegram_bot(self):
        settings = self.panel_settings()
        if settings.get("tg_bot_enabled") not in ("1", "true") or \
                not self.get_setting("tg_bot_token"):
            return None
        if getattr(self, "_tg_thread", None) is not None:
            return self._tg_thread

        def loop():
            offset = int(self.get_setting("tg_bot_offset") or 0)
            while not self._stop.is_set():
                try:
                    resp = self._tg_api(
                        "getUpdates",
                        {"offset": offset, "timeout": 25}, timeout=35)
                    for update in resp.get("result") or []:
                        offset = max(offset, int(update["update_id"]) + 1)
                        self.set_setting("tg_bot_offset", str(offset))
                        reply = self.handle_tg_update(update)
                        chat_id = ((update.get("message") or {})
                                   .get("chat") or {}).get("id")
                        if not reply or not chat_id:
                            continue
                        if reply == "__TIZROPANEL_BACKUP__":
                            boundary = "tizropanel-boundary"
                            body = (
                                "--%s\r\nContent-Disposition: form-data; "
                                "name=\"chat_id\"\r\n\r\n%s\r\n"
                                "--%s\r\nContent-Disposition: form-data; "
                                "name=\"document\"; "
                                "filename=\"tizropanel-backup.db\"\r\n"
                                "Content-Type: application/octet-stream"
                                "\r\n\r\n" % (boundary, chat_id,
                                              boundary)).encode() + \
                                self.backup_bytes() + \
                                ("\r\n--%s--\r\n" % boundary).encode()
                            token = self.get_setting("tg_bot_token")
                            req = urllib.request.Request(
                                "https://api.telegram.org/bot%s/"
                                "sendDocument" % token, data=body,
                                headers={"Content-Type":
                                         "multipart/form-data; boundary="
                                         + boundary})
                            urllib.request.urlopen(req, timeout=30).read()
                        else:
                            self._tg_api("sendMessage",
                                         {"chat_id": chat_id,
                                          "text": reply}, timeout=15)
                except Exception:
                    self._stop.wait(5)

        self._tg_thread = threading.Thread(
            target=loop, daemon=True, name="tizropanel-tg-bot")
        self._tg_thread.start()
        return self._tg_thread

    def api_reference(self):
        routes = [
            ("GET", "/api/status"), ("GET", "/api/server/status"),
            ("GET/POST", "/api/inbounds"),
            ("GET/PUT/DELETE", "/api/inbounds/<id>"),
            ("POST", "/api/inbounds/<id>/clone|reset-traffic|clone-to-node"),
            ("GET/POST", "/api/clients"),
            ("GET/PUT/DELETE", "/api/clients/<id>"),
            ("POST", "/api/clients/<id>/renew|reset-traffic"),
            ("GET/DELETE", "/api/clients/<id>/hwid"),
            ("GET/POST", "/api/hosts"),
            ("PUT/DELETE", "/api/hosts/<id>"),
            ("GET/POST", "/api/groups"), ("GET/POST", "/api/tokens"),
            ("GET/POST", "/api/nodes"),
            ("PUT", "/api/nodes/<id>"),
            ("POST", "/api/nodes/test"),
            ("POST", "/api/nodes/<id>/pull-inbounds"),
            ("GET/PUT", "/api/settings"),
            ("POST", "/api/settings/restart-panel"),
            ("POST", "/api/settings/public-ip/refresh"),
            ("POST", "/api/settings/external-traffic/sync"),
            ("POST", "/api/settings/ldap/test"),
            ("POST", "/api/settings/certificate/issue|self-signed"),
            ("GET/PUT", "/api/server/xray-template|outbounds|routing"),
            ("GET/PUT", "/api/server/routing/basic|rules"),
            ("GET/POST/PUT/DELETE",
             "/api/server/routing/balancers"),
            ("POST", "/api/server/routing/test"),
            ("POST", "/api/server/outbounds/preset"),
            ("PUT/DELETE", "/api/server/outbounds/<tag>"),
            ("GET", "/api/server/geo-categories"),
            ("POST", "/api/server/update-geo"),
            ("POST", "/api/server/reality-scan|port-check"),
            ("GET", "/api/server/doctor|analytics|audit|sub-access"),
            ("GET", "/api/server/fail2ban"),
            ("POST", "/api/server/tunnel-health"),
            ("GET", "/api/backup"), ("POST", "/api/server/restore"),
            ("GET", "/sub/<id>?format=plain|json|clash|singbox|html"),
            ("GET", "/clash/<id>"), ("GET", "/sub/<id>/hwid-status"),
        ]
        return [{"method": m, "path": p} for m, p in routes]


    # ----- traffic polling / enforcement ------------------------------------
    def enforce_limits(self):
        """Disable expired / over-quota clients; apply periodic traffic
        resets (client reset_days, inbound/global reset day)."""
        now = int(time.time())
        disabled = 0
        changed = False
        conn = self.connect()
        try:
            rows = conn.execute("SELECT * FROM clients").fetchall()
            for row in rows:
                c = dict(row)
                # Periodic reset (reset period in days).
                if c.get("reset_days") and c.get("last_reset") and \
                        now - c["last_reset"] >= c["reset_days"] * 86400:
                    conn.execute(
                        "UPDATE clients SET up=0, down=0, last_reset=? "
                        "WHERE id=?", (now, c["id"]))
                    c["up"] = c["down"] = 0
                    changed = True
                elif c.get("reset_days") and not c.get("last_reset"):
                    conn.execute(
                        "UPDATE clients SET last_reset=? WHERE id=?",
                        (now, c["id"]))
                if not c["enable"]:
                    continue
                expired = c["expiry_ts"] and 0 < c["expiry_ts"] <= now
                over = c["total_bytes"] and \
                    (c["up"] + c["down"]) >= c["total_bytes"]
                if (expired or over) and c.get("auto_renewal"):
                    period = {"daily": 1, "weekly": 7,
                              "monthly": 30}[c["auto_renewal"]] * 86400
                    conn.execute(
                        "UPDATE clients SET up=0, down=0, enable=1, "
                        "expiry_ts=? WHERE id=?",
                        (now + period, c["id"]))
                    changed = True
                    self.log("client %s auto-renewed (%s)" % (
                        c["name"], c["auto_renewal"]))
                elif expired or over:
                    conn.execute("UPDATE clients SET enable=0 WHERE id=?",
                                 (c["id"],))
                    disabled += 1
                    changed = True
                    self.log("client %s disabled (%s)" % (
                        c["name"], "expired" if expired else "quota"))
            # Monthly reset day (inbound reset_day or global setting).
            import datetime
            today = datetime.datetime.fromtimestamp(now)
            global_day = int(self.panel_settings().get(
                "traffic_reset_day") or 0)
            marker = "%04d-%02d" % (today.year, today.month)
            for ib in self.list_inbounds():
                day = ib.get("reset_day") or global_day
                if day and today.day == min(day, 28):
                    key = "reset_done_%d" % ib["id"]
                    if self.get_setting(key) != marker:
                        conn.execute(
                            "UPDATE inbounds SET up=0, down=0 WHERE id=?",
                            (ib["id"],))
                        conn.execute(
                            "UPDATE clients SET up=0, down=0 "
                            "WHERE inbound_id=?", (ib["id"],))
                        conn.commit()
                        self.set_setting(key, marker)
                        changed = True
            conn.commit()
        finally:
            conn.close()
        if changed and not disabled:
            # Signal caller via a truthy count only for disables; resets
            # still need a config refresh, handled by poll_once flag.
            self._limits_changed = True
        return disabled

    def apply_stats(self, stats, inbound_stats=None,
                    outbound_stats=None):
        """stats: {client_name: (uplink_delta, downlink_delta)}"""
        updated = 0
        now = int(time.time())
        conn = self.connect()
        try:
            for name, (up, down) in (stats or {}).items():
                row = conn.execute(
                    "SELECT * FROM clients WHERE name=? OR email=?",
                    (name, name)).fetchone()
                if not row:
                    continue
                c = dict(row)
                expiry = c["expiry_ts"]
                if expiry and expiry < 0 and (up or down):
                    # Start-after-first-use expiry begins now.
                    expiry = now + abs(expiry)
                conn.execute(
                    "UPDATE clients SET up=up+?, down=down+?, "
                    "last_online=?, expiry_ts=? WHERE id=?",
                    (int(up), int(down), now if (up or down)
                     else c.get("last_online") or 0, expiry, c["id"]))
                if up or down:
                    conn.execute(
                        "INSERT INTO traffic_history"
                        "(ts,client_id,inbound_id,up,down) "
                        "VALUES(?,?,?,?,?)",
                        (now, c["id"], c["inbound_id"], int(up),
                         int(down)))
                updated += 1
            for tag, (up, down) in (inbound_stats or {}).items():
                conn.execute(
                    "UPDATE inbounds SET up=up+?, down=down+? "
                    "WHERE tag=?", (int(up), int(down), tag))
            conn.execute(
                "DELETE FROM traffic_history WHERE ts < ?",
                (now - 90 * 86400,))
            conn.commit()
        finally:
            conn.close()
        if outbound_stats:
            try:
                current = json.loads(
                    self.get_setting("outbound_traffic") or "{}")
            except ValueError:
                current = {}
            for tag, (up, down) in outbound_stats.items():
                old = current.get(tag, [0, 0])
                current[tag] = [old[0] + int(up), old[1] + int(down)]
            self.set_setting("outbound_traffic", json.dumps(current))
        return updated

    def traffic_history(self, hours=24):
        since = int(time.time()) - int(hours or 24) * 3600
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT (ts/3600)*3600 AS bucket, SUM(up) AS up, "
                "SUM(down) AS down FROM traffic_history WHERE ts>=? "
                "GROUP BY bucket ORDER BY bucket", (since,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def outbound_traffic(self):
        try:
            return json.loads(self.get_setting("outbound_traffic")
                              or "{}")
        except ValueError:
            return {}

    def poll_once(self):
        """One stats+enforcement cycle. Never raises."""
        changed = False
        try:
            binary = self.xray_binary()
            if binary:
                # -reset makes each query return only the delta since the
                # previous query, so panel restarts cannot double-count.
                proc = subprocess.run(
                    [binary, "api", "statsquery",
                     "--server=127.0.0.1:%d" % API_PORT, "-reset=true"],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=15)
                if proc.returncode == 0:
                    parsed = parse_all_stats_output(
                        proc.stdout.decode("utf-8", "replace"))
                    if self.apply_stats(parsed["users"],
                                        parsed["inbounds"],
                                        parsed["outbounds"]):
                        changed = True
            self._scan_access_log()
            try:
                self.check_tunnel_health()
            except Exception:
                pass
            try:
                self.run_automation()
            except Exception:
                pass
            if self.enforce_limits() or \
                    getattr(self, "_limits_changed", False):
                changed = True
                self._limits_changed = False
            if changed:
                self.apply_changes()
        except Exception as exc:
            try:
                self.set_setting("last_xray_error",
                                 "stats polling error: %s" % exc)
            except Exception:
                pass
        return changed

    def start_polling(self):
        interval = self.config.stats_interval
        if interval <= 0 or self._poll_thread is not None:
            return None

        def loop():
            while not self._stop.wait(interval):
                self.poll_once()

        self._poll_thread = threading.Thread(target=loop, daemon=True,
                                             name="tizropanel-stats")
        self._poll_thread.start()
        return self._poll_thread

    def stop_polling(self):
        self._stop.set()

    def _scan_access_log(self):
        """Track client IPs from the Xray access log (limit_ip parity:
        record + optionally disable when exceeded; no fail2ban)."""
        path = self.panel_settings().get("access_log") or ""
        if not path or not os.path.isfile(path):
            return
        try:
            size = os.path.getsize(path)
            offset = int(self.get_setting("access_log_offset") or 0)
            if offset > size:
                offset = 0
            with open(path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read(1024 * 1024).decode("utf-8", "replace")
                self.set_setting("access_log_offset",
                                 str(offset + len(chunk.encode())))
        except Exception:
            return
        seen = {}
        for line in chunk.splitlines():
            m = re.search(r"from\s+(?:tcp:|udp:)?\[?([0-9a-fA-F.:]+)\]?"
                          r":\d+.*?email:\s*(\S+)", line)
            if m:
                seen.setdefault(m.group(2), set()).add(m.group(1))
        if not seen:
            return
        action = self.panel_settings().get("ip_limit_action") or "log"
        settings_now = self.panel_settings()
        global_trusted = set(_split_list(
            settings_now.get("trusted_ips")))
        allowlist = settings_now.get("ip_limit_allowlist") or ""
        conn = self.connect()
        try:
            for name, ips in seen.items():
                row = conn.execute(
                    "SELECT * FROM clients WHERE name=? OR email=?",
                    (name, name)).fetchone()
                if not row:
                    continue
                c = dict(row)
                trusted = global_trusted | set(
                    _split_list(c.get("trusted_ips")))
                ips = {ip for ip in ips if ip not in trusted
                       and not _ip_in_cidrs(ip, allowlist)}
                merged = sorted(
                    ip for ip in (set(_split_list(c.get("online_ips")))
                                  | ips) - trusted
                    if not _ip_in_cidrs(ip, allowlist))
                conn.execute(
                    "UPDATE clients SET online_ips=?, last_online=? "
                    "WHERE id=?",
                    (",".join(merged), int(time.time()), c["id"]))
                if c.get("limit_ip") and len(merged) > c["limit_ip"]:
                    self.log("client %s over IP limit (%d > %d)" % (
                        name, len(merged), c["limit_ip"]), "warning")
                    if action == "disable":
                        conn.execute(
                            "UPDATE clients SET enable=0 WHERE id=?",
                            (c["id"],))
                    elif action in ("fail2ban", "ban"):
                        for ip in sorted(ips):
                            self.fail2ban_ban(ip, name)
            conn.commit()
        finally:
            conn.close()

    def restore_db(self, raw):
        if not raw or not raw.startswith(b"SQLite format 3"):
            raise ApiError(400, "not a valid TizroPanel database backup")
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".db")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            probe = sqlite3.connect(path)
            try:
                tables = [r[0] for r in probe.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")]
            finally:
                probe.close()
            if "inbounds" not in tables or "clients" not in tables:
                raise ApiError(400, "backup has no inbounds/clients tables")
            backup = self.config.db_path + ".before-restore"
            if os.path.isfile(self.config.db_path):
                shutil.copyfile(self.config.db_path, backup)
            shutil.copyfile(path, self.config.db_path)
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        self._init_db()
        result = self.apply_changes()
        self.log("database restored from backup")
        return result

    def export_json(self, include_secrets=True):
        inbounds = self.list_inbounds()
        clients = self.list_clients()
        if not include_secrets:
            for ib in inbounds:
                for key in ("reality_private_key", "password",
                            "tls_key"):
                    ib[key] = ""
            for c in clients:
                c["password"] = ""
                c["private_key"] = ""
        return {"version": 2, "exported": int(time.time()),
                "inbounds": inbounds, "clients": clients,
                "groups": self.list_groups(),
                "hosts": self.list_hosts(),
                "settings": {k: v for k, v in
                             self.panel_settings().items()
                             if k not in SETTING_SECRET_KEYS}}

    def import_json(self, data):
        if not isinstance(data, dict):
            raise ApiError(400, "import data must be an object")
        id_map = {}
        created_ib = created_cl = 0
        errors = []
        for ib in data.get("inbounds") or []:
            old_id = ib.get("id")
            payload = {k: v for k, v in ib.items()
                       if k not in ("id", "up", "down", "client_count")}
            try:
                inbound, _ = self.create_inbound(payload)
                id_map[old_id] = inbound["id"]
                created_ib += 1
            except ApiError as exc:
                errors.append("inbound %s: %s" % (ib.get("tag"),
                                                  exc.message))
        for c in data.get("clients") or []:
            payload = {k: v for k, v in c.items()
                       if k not in ("id", "up", "down", "created",
                                    "last_online", "online_ips",
                                    "subscription_url")}
            if payload.get("inbound_id") in id_map:
                payload["inbound_id"] = id_map[payload["inbound_id"]]
            if payload.get("inbound_ids"):
                payload["inbound_ids"] = [
                    id_map[i] for i in payload["inbound_ids"]
                    if i in id_map]
            payload.pop("attached_inbound_ids", None)
            payload.pop("attached_inbounds", None)
            payload.pop("share_link", None)
            payload.pop("share_links", None)
            try:
                self.create_client(payload)
                created_cl += 1
            except ApiError as exc:
                errors.append("client %s: %s" % (c.get("name"),
                                                 exc.message))
        created_hosts = 0
        for host in data.get("hosts") or []:
            payload = {k: v for k, v in host.items()
                       if k not in ("id", "addresses")}
            payload["inbound_ids"] = [
                id_map[i] for i in payload.get("inbound_ids") or []
                if i in id_map]
            payload.pop("inbound_id", None)
            payload["node_ids"] = []
            if not payload["inbound_ids"]:
                continue
            try:
                self.create_host(payload)
                created_hosts += 1
            except ApiError as exc:
                errors.append("host %s: %s" % (host.get("remark"),
                                               exc.message))
        return {"inbounds": created_ib, "clients": created_cl,
                "hosts": created_hosts, "errors": errors}

    # ----- scoped API tokens -------------------------------------------------
    def create_api_token(self, name, scopes="read,write", days=0):
        scope_list = [x.lower() for x in _split_list(scopes)]
        if not scope_list or any(x not in ("read", "write", "admin")
                                 for x in scope_list):
            raise ApiError(400, "invalid token scopes")
        scopes = ",".join(dict.fromkeys(scope_list))
        token = secrets.token_urlsafe(32)
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT INTO api_tokens(name,token_hash,scopes,"
                "expires_ts,created) VALUES(?,?,?,?,?)",
                (_str(name), hashlib.sha256(token.encode()).hexdigest(),
                 scopes,
                 int(time.time()) + int(days) * 86400 if days else 0,
                 int(time.time())))
            conn.commit()
            token_id = cur.lastrowid
        finally:
            conn.close()
        return {"id": token_id, "name": _str(name), "token": token,
                "scopes": _str(scopes)}

    def list_api_tokens(self):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT id,name,scopes,expires_ts,created,last_used "
                "FROM api_tokens ORDER BY id").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def delete_api_token(self, token_id):
        conn = self.connect()
        try:
            cur = conn.execute("DELETE FROM api_tokens WHERE id=?",
                               (token_id,))
            conn.commit()
            if not cur.rowcount:
                raise ApiError(404, "token not found")
        finally:
            conn.close()
        return True

    def check_api_token(self, supplied):
        """Returns scopes list or None. Main token = full access."""
        main = self.api_token()
        if main and hmac.compare_digest(supplied, main):
            return ["read", "write", "admin"]
        digest = hashlib.sha256(supplied.encode()).hexdigest()
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT * FROM api_tokens WHERE token_hash=?",
                (digest,)).fetchone()
            if not row:
                return None
            row = dict(row)
            if row["expires_ts"] and row["expires_ts"] < int(time.time()):
                return None
            conn.execute("UPDATE api_tokens SET last_used=? WHERE id=?",
                         (int(time.time()), row["id"]))
            conn.commit()
            valid=[x for x in _split_list(row["scopes"]) if x in ("read","write","admin")]
            return valid or None
        finally:
            conn.close()

    # ----- nodes (multi-server registry + clone) ------------------------------
    @staticmethod
    def _node_url(node):
        host = _str(node.get("address")).strip("[]")
        if ":" in host and not host.startswith("["):
            host = "[%s]" % host
        base = "/" + _str(node.get("base_path") or "/").strip("/")
        if base == "/":
            base = ""
        return "%s://%s:%d%s" % (
            node.get("scheme") or "https", host,
            int(node.get("port") or 2087), base)

    def _normalize_node(self, data, existing=None):
        data = dict(data or {})
        old = dict(existing or {})
        # Legacy clients sent one URL; split it into the same fields the
        # node form edits, without forcing a migration on API callers.
        if data.get("url") and not data.get("address"):
            parsed = urlparse(_str(data.get("url")))
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ApiError(400, "node url must start with http(s)://")
            data.setdefault("scheme", parsed.scheme)
            data.setdefault("address", parsed.hostname)
            data.setdefault("port", parsed.port or
                            (443 if parsed.scheme == "https" else 80))
            data.setdefault("base_path", parsed.path or "/")
        elif old.get("url") and not old.get("address"):
            parsed = urlparse(_str(old.get("url")))
            if parsed.hostname:
                old.update(scheme=parsed.scheme or "https",
                           address=parsed.hostname,
                           port=parsed.port or 2087,
                           base_path=parsed.path or "/")
        def pick(key, default=""):
            return data[key] if key in data and data[key] is not None \
                else old.get(key, default)
        scheme = _str(pick("scheme", "https")).lower() or "https"
        if scheme not in ("http", "https"):
            raise ApiError(400, "node scheme must be http or https")
        address = _str(pick("address")).strip().strip("[]")
        if (not address or "/" in address or "@" in address or
                any(c.isspace() for c in address)):
            raise ApiError(400, "node address is required")
        try:
            ipaddress.ip_address(address)
            valid_host = True
        except ValueError:
            valid_host = bool(re.match(
                r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$", address))
        if not valid_host:
            raise ApiError(400, "node address is invalid")
        try:
            port = int(pick("port", 2087) or 2087)
        except (TypeError, ValueError):
            raise ApiError(400, "node port is invalid")
        if not 1 <= port <= 65535:
            raise ApiError(400, "node port is invalid")
        base_path = "/" + _str(pick("base_path", "/")).strip("/")
        if any(c in base_path for c in "?#\\") or ".." in base_path.split("/"):
            raise ApiError(400, "node base path is invalid")
        tls_verify = _str(pick("tls_verify", "verify")).lower() or "verify"
        if tls_verify in ("1", "true", "yes"):
            tls_verify = "verify"
        elif tls_verify in ("0", "false", "no", "skip", "insecure"):
            tls_verify = "skip"
        if tls_verify not in ("verify", "skip"):
            raise ApiError(400, "node tls_verify is invalid")
        inbound_import = _str(
            pick("inbound_import", "all")).lower() or "all"
        if inbound_import not in ("all", "none"):
            raise ApiError(400, "node inbound_import is invalid")
        node = {
            "name": _str(pick("name")) or address,
            "remark": _str(pick("remark")),
            "scheme": scheme, "address": address, "port": port,
            "base_path": base_path,
            "enable": 1 if _bool(pick("enable", True), True) else 0,
            "allow_private": 1 if _bool(
                pick("allow_private", False), False) else 0,
            "tls_verify": tls_verify,
            "connection_outbound": _str(
                pick("connection_outbound", "direct")) or "direct",
            "inbound_import": inbound_import,
            "token": _str(data.get("token")) if data.get("token")
                     else _str(old.get("token")),
        }
        node["url"] = self._node_url(node)
        return node

    def _node_public(self, row):
        item = dict(row)
        if not item.get("address") and item.get("url"):
            try:
                item.update({k: v for k, v in
                             self._normalize_node({}, item).items()
                             if k != "token"})
            except ApiError:
                pass
        item.pop("token", None)
        item["has_token"] = bool(row["token"]) if "token" in row.keys() \
            else bool(item.get("has_token"))
        for key, default in (("scheme", "https"), ("base_path", "/"),
                             ("tls_verify", "verify"),
                             ("connection_outbound", "direct"),
                             ("inbound_import", "all")):
            item[key] = item.get(key) or default
        item["port"] = int(item.get("port") or 2087)
        item["allow_private"] = int(bool(item.get("allow_private")))
        item["url"] = self._node_url(item) if item.get("address") \
            else item.get("url", "")
        return item

    def list_nodes(self):
        conn = self.connect()
        try:
            rows = conn.execute("SELECT * FROM nodes ORDER BY id").fetchall()
            return [self._node_public(r) for r in rows]
        finally:
            conn.close()

    def _get_node_row(self, node_id):
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM nodes WHERE id=?",
                               (node_id,)).fetchone()
        finally:
            conn.close()
        if not row:
            raise ApiError(404, "node not found")
        return dict(row)

    def create_node(self, data):
        node = self._normalize_node(data)
        conn = self.connect()
        try:
            cur = conn.execute(
                "INSERT INTO nodes(name,url,token,enable,remark,scheme,"
                "address,port,base_path,allow_private,tls_verify,"
                "connection_outbound,inbound_import) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (node["name"], node["url"], node["token"], node["enable"],
                 node["remark"], node["scheme"], node["address"],
                 node["port"], node["base_path"], node["allow_private"],
                 node["tls_verify"], node["connection_outbound"],
                 node["inbound_import"]))
            conn.commit()
            node_id = cur.lastrowid
        finally:
            conn.close()
        return [n for n in self.list_nodes() if n["id"] == node_id][0]

    def update_node(self, node_id, data):
        old = self._get_node_row(node_id)
        node = self._normalize_node(data, old)
        conn = self.connect()
        try:
            conn.execute(
                "UPDATE nodes SET name=?,url=?,token=?,enable=?,remark=?,"
                "scheme=?,address=?,port=?,base_path=?,allow_private=?,"
                "tls_verify=?,connection_outbound=?,inbound_import=? "
                "WHERE id=?",
                (node["name"], node["url"], node["token"], node["enable"],
                 node["remark"], node["scheme"], node["address"],
                 node["port"], node["base_path"], node["allow_private"],
                 node["tls_verify"], node["connection_outbound"],
                 node["inbound_import"], node_id))
            conn.commit()
        finally:
            conn.close()
        return [n for n in self.list_nodes() if n["id"] == node_id][0]

    def delete_node(self, node_id):
        conn = self.connect()
        try:
            cur = conn.execute("DELETE FROM nodes WHERE id=?", (node_id,))
            conn.commit()
            if not cur.rowcount:
                raise ApiError(404, "node not found")
        finally:
            conn.close()
        return True

    def _guard_node_address(self, node):
        if node.get("allow_private"):
            return
        host = _str(node.get("address")).strip("[]")
        addresses = []
        try:
            addresses = [ipaddress.ip_address(host)]
        except ValueError:
            if host.lower() in ("localhost",):
                raise ApiError(
                    400, "private node address is not allowed")
            try:
                infos = socket.getaddrinfo(
                    host, int(node.get("port") or 2087),
                    proto=socket.IPPROTO_TCP)
                addresses = [ipaddress.ip_address(info[4][0])
                             for info in infos]
            except (OSError, ValueError):
                return  # the request itself reports DNS/connect errors
        if any(ip.is_private or ip.is_loopback or ip.is_link_local or
               ip.is_multicast or ip.is_reserved or ip.is_unspecified
               for ip in addresses):
            raise ApiError(400, "private node address is not allowed")

    def _node_opener(self, node):
        outbound = _str(node.get("connection_outbound")) or "direct"
        proxy = ""
        if outbound not in ("direct", "freedom"):
            if outbound.startswith(("http://", "https://")):
                proxy = outbound
            else:
                template = self._template_dict()
                match = [o for o in template.get("outbounds") or []
                         if o.get("tag") == outbound]
                if not match:
                    raise ApiError(
                        400, "connection outbound not found: %s" % outbound)
                ob = match[0]
                if ob.get("protocol") == "freedom":
                    proxy = ""
                elif ob.get("protocol") in ("http", "socks"):
                    servers = (ob.get("settings") or {}).get("servers") or []
                    if not servers:
                        raise ApiError(
                            400, "connection outbound has no proxy server")
                    server = servers[0]
                    users = server.get("users") or []
                    auth = ""
                    if users:
                        auth = "%s:%s@" % (
                            quote(_str(users[0].get("user")), safe=""),
                            quote(_str(users[0].get("pass")), safe=""))
                    proxy = "%s://%s%s:%s" % (
                        ob["protocol"], auth, server.get("address"),
                        server.get("port") or 1080)
                    if ob["protocol"] == "socks":
                        raise ApiError(
                            400, "SOCKS connection outbound needs an "
                                 "HTTP proxy endpoint for panel API calls")
                else:
                    raise ApiError(
                        400, "connection outbound %s cannot carry panel "
                             "API calls; use direct or an HTTP proxy "
                             "outbound" % outbound)
        handlers = [urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy} if proxy else {})]
        if node.get("scheme") == "https" and \
                node.get("tls_verify") == "skip":
            handlers.append(urllib.request.HTTPSHandler(
                context=ssl_mod._create_unverified_context()))
        return urllib.request.build_opener(*handlers)

    def _node_request(self, node, method, path, body=None):
        node = self._normalize_node({}, node) \
            if not node.get("address") else dict(node)
        self._guard_node_address(node)
        base = self._node_url(node)
        req = urllib.request.Request(
            base + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + (node.get("token") or "")})
        with self._node_opener(node).open(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_node(self, data):
        node = self._normalize_node(data)
        started = time.time()
        try:
            result = self._node_request(node, "GET", "/api/status")
            return {"ok": True,
                    "latency_ms": int((time.time() - started) * 1000),
                    "url": node["url"],
                    "remote": result.get("data") or {}}
        except Exception as exc:
            return {"ok": False,
                    "latency_ms": int((time.time() - started) * 1000),
                    "url": node["url"], "error": str(exc)}

    def node_status(self, node_id):
        node = self._get_node_row(node_id)
        try:
            data = self._node_request(node, "GET", "/api/status")
            status = "online"
            result = data.get("data") or {}
        except Exception as exc:
            status = "offline: %s" % exc
            result = {}
        conn = self.connect()
        try:
            conn.execute("UPDATE nodes SET last_status=? WHERE id=?",
                         (status, node_id))
            conn.commit()
        finally:
            conn.close()
        return {"id": node_id, "status": status, "remote": result}

    def clone_inbound_to_node(self, inbound_id, node_id):
        ib = self.get_inbound(inbound_id)
        if not ib:
            raise ApiError(404, "inbound not found")
        node = self._get_node_row(node_id)
        payload = {k: v for k, v in ib.items()
                   if k not in ("id", "up", "down")}
        remote = self._node_request(node, "POST", "/api/inbounds", payload)
        remote_ib = (remote.get("data") or {})
        copied = 0
        for c in self.list_clients(inbound_id):
            item = {k: v for k, v in c.items()
                    if k not in ("id", "up", "down", "created",
                                 "last_online", "online_ips")}
            item["inbound_id"] = remote_ib.get("id")
            try:
                self._node_request(node, "POST", "/api/clients", item)
                copied += 1
            except Exception:
                pass
        return {"remote_inbound": remote_ib, "clients_copied": copied}

    # ----- advanced: audit / 2FA / doctor / analytics -----------------------
    def audit(self, action, detail="", actor="admin", ip=""):
        try:
            conn = self.connect()
            try:
                conn.execute(
                    "INSERT INTO audit_log(ts,actor,action,detail,ip) "
                    "VALUES(?,?,?,?,?)",
                    (int(time.time()), str(actor)[:80],
                     str(action)[:200], str(detail)[:500], str(ip)[:80]))
                conn.execute(
                    "DELETE FROM audit_log WHERE id NOT IN "
                    "(SELECT id FROM audit_log ORDER BY id DESC LIMIT 2000)")
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass

    def list_audit(self, limit=200):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit or 200), 1000)),)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def totp_status(self):
        return {"enabled": self.get_setting("totp_enabled") == "1"
                and bool(self.get_setting("totp_secret"))}

    def totp_setup(self):
        if self.totp_status()["enabled"]:
            raise ApiError(409, "two-factor is already enabled; "
                                "disable it first to rotate the secret")
        secret = totp_new_secret()
        self.set_setting("totp_pending_secret", secret)
        user = self.get_setting("admin_user", "admin")
        uri = ("otpauth://totp/TizroPanel:%s?secret=%s&issuer=TizroPanel"
               "&digits=6&period=30" % (quote(user), secret))
        return {"secret": secret, "uri": uri}

    def totp_enable(self, code):
        secret = self.get_setting("totp_pending_secret")
        if not secret:
            raise ApiError(400, "run totp setup first")
        if not verify_totp(secret, code):
            raise ApiError(400, "invalid totp code")
        self.set_setting("totp_secret", secret)
        self.set_setting("totp_pending_secret", "")
        self.set_setting("totp_enabled", "1")
        self.audit("totp.enable")
        return {"enabled": True}

    def totp_disable(self, password, code=""):
        stored = self.get_setting("admin_password_hash")
        if not verify_password(str(password or ""), stored):
            raise ApiError(403, "current password is incorrect")
        if self.totp_status()["enabled"] and not verify_totp(
                self.get_setting("totp_secret"), code):
            raise ApiError(400, "invalid totp code")
        self.set_setting("totp_secret", "")
        self.set_setting("totp_pending_secret", "")
        self.set_setting("totp_enabled", "0")
        self.audit("totp.disable")
        return {"enabled": False}

    def doctor(self):
        """Health / misconfiguration diagnostics with a 0-100 score."""
        now = int(time.time())
        settings = self.panel_settings()
        inbounds = self.list_inbounds()
        clients = self.list_clients()
        checks = []

        def add(level, code, message, fix=""):
            checks.append({"level": level, "code": code,
                           "message": message, "fix": fix})

        if self.public_host():
            add("ok", "public_host", "هاست عمومی تنظیم شده: %s"
                % self.public_host())
        else:
            add("warn", "public_host", "هاست عمومی تنظیم نشده؛ لینک‌ها "
                "با هاست درخواست ساخته می‌شوند",
                "در تنظیمات، دامنه یا IP عمومی را وارد کنید")
        if self.api_token():
            add("ok", "api_token", "توکن API تنظیم شده است")
        else:
            add("warn", "api_token", "توکن API اصلی تنظیم نشده است",
                "از تنظیمات یک توکن بسازید")
        if self.totp_status()["enabled"]:
            add("ok", "totp", "ورود دومرحله‌ای (2FA) فعال است")
        else:
            add("warn", "totp", "ورود دومرحله‌ای فعال نیست",
                "از تب پیشرفته، 2FA را فعال کنید")
        for ib in inbounds:
            if ib["protocol"] in SIDECAR_PROTOCOLS and ib["enable"]:
                binary_name = "awg-quick" if ib["protocol"] == \
                    "amneziawg" else "tuic-server"
                if shutil.which(binary_name) or \
                        shutil.which("wg-quick"):
                    add("ok", "sidecar_" + ib["tag"],
                        "سایدکار %s نصب است" % ib["protocol"])
                else:
                    add("warn", "sidecar_" + ib["tag"],
                        "اینباند %s کانفیگ سایدکار دارد ولی باینری "
                        "%s روی سرور نیست" % (ib["protocol"],
                                               binary_name),
                        "از منوی tizropanel سایدکار را نصب کنید یا "
                        "کانفیگ data/sidecars را دستی اجرا کنید")
        if settings.get("ip_limit_action") in ("fail2ban", "ban"):
            if shutil.which("fail2ban-client"):
                add("ok", "fail2ban", "Fail2ban برای محدودیت IP فعال است")
            else:
                add("warn", "fail2ban",
                    "محدودیت IP روی Fail2ban است ولی fail2ban-client "
                    "نیست؛ فقط لاگ نوشته می‌شود",
                    "fail2ban را نصب و jail ایکس‌پنل را فعال کنید")
        if self.config.base_path:
            add("ok", "base_path", "مسیر مخفی پنل فعال است")
        if self.config.ssl_cert:
            add("ok", "panel_ssl", "HTTPS مستقیم پنل فعال است")
        binary = self.xray_binary()
        if binary:
            add("ok", "xray_binary", "باینری Xray پیدا شد: %s" % binary)
            error = self.validate_xray_config()
            if error:
                add("error", "xray_config", error,
                    "کانفیگ تولیدشده و لاگ Xray را بررسی کنید")
            else:
                add("ok", "xray_config", "کانفیگ Xray معتبر است")
        else:
            add("warn", "xray_binary",
                "باینری Xray پیدا نشد (حالت توسعه یا نصب ناقص)",
                "نصب‌کننده Xray را نصب می‌کند؛ مسیر را بررسی کنید")
        last_error = self.get_setting("last_xray_error")
        if last_error:
            add("error", "last_xray_error",
                "آخرین خطای اعمال کانفیگ: %s" % last_error)
        enabled_ib = [i for i in inbounds if i["enable"]]
        if not inbounds:
            add("warn", "no_inbounds", "هیچ اینباندی ساخته نشده است",
                "از قالب‌های آماده تب پیشرفته شروع کنید")
        elif not enabled_ib:
            add("warn", "no_enabled_inbounds",
                "همه اینباندها غیرفعال‌اند")
        else:
            add("ok", "inbounds", "%d اینباند فعال از %d اینباند"
                % (len(enabled_ib), len(inbounds)))
        ports = {}
        for ib in enabled_ib:
            key = (ib["listen"], ib["port"])
            if key in ports and ib["port"]:
                add("error", "port_conflict",
                    "پورت %s:%d بین دو اینباند مشترک است" % key)
            ports[key] = ib["id"]
            if ib["security"] == "reality" and not (
                    ib.get("reality_public_key")
                    and ib.get("reality_server_names")):
                add("error", "reality_keys",
                    "اینباند Reality «%s» کلید عمومی یا Server Name "
                    "ندارد" % (ib["remark"] or ib["tag"]))
            if ib["security"] == "tls":
                for field in ("tls_cert", "tls_key"):
                    path = ib.get(field) or ""
                    if path and not os.path.isfile(path):
                        add("error", "tls_file",
                            "فایل %s اینباند «%s» وجود ندارد: %s"
                            % (field, ib["remark"] or ib["tag"], path))
            count = len([c for c in clients
                         if c["inbound_id"] == ib["id"]])
            if count == 0:
                add("warn", "empty_inbound",
                    "اینباند «%s» هیچ کاربری ندارد"
                    % (ib["remark"] or ib["tag"]))
        expiring = [c for c in clients if c["enable"]
                    and c["expiry_ts"] and now < c["expiry_ts"]
                    <= now + 3 * 86400]
        if expiring:
            add("warn", "expiring_clients",
                "%d کاربر ظرف ۳ روز منقضی می‌شوند: %s"
                % (len(expiring),
                   ", ".join(c["name"] for c in expiring[:10])))
        near_quota = [c for c in clients if c["enable"]
                      and c["total_bytes"]
                      and (c["up"] + c["down"]) >= 0.9 * c["total_bytes"]
                      and (c["up"] + c["down"]) < c["total_bytes"]]
        if near_quota:
            add("warn", "near_quota",
                "%d کاربر به ۹۰٪ حجم رسیده‌اند: %s"
                % (len(near_quota),
                   ", ".join(c["name"] for c in near_quota[:10])))
        stale = [c for c in clients if c["enable"]
                 and not client_active(c, now)]
        if stale:
            add("warn", "stale_clients",
                "%d کاربر منقضی/تمام‌شده هنوز فعال علامت خورده‌اند"
                % len(stale), "چرخه آمار بعدی آن‌ها را غیرفعال می‌کند")
        if settings.get("sub_enable") in ("0", "false"):
            add("warn", "sub_disabled", "اشتراک (Subscription) خاموش است")
        access_log = settings.get("access_log") or ""
        if access_log and not os.path.isfile(access_log):
            add("warn", "access_log",
                "مسیر Access Log وجود ندارد: %s" % access_log)
        try:
            usage = shutil.disk_usage(self.config.data_dir)
            pct = usage.used * 100.0 / max(1, usage.total)
            if pct >= 90:
                add("error", "disk", "دیسک %.1f٪ پر است" % pct,
                    "بکاپ‌ها و لاگ‌های قدیمی را پاک کنید")
            elif pct >= 80:
                add("warn", "disk", "دیسک %.1f٪ پر است" % pct)
            else:
                add("ok", "disk", "دیسک %.1f٪ پر است" % pct)
        except Exception:
            pass
        backups = self.list_backups()
        if backups:
            age_days = (now - backups[0]["ts"]) / 86400.0
            if age_days > 7:
                add("warn", "backup_age",
                    "آخرین بکاپ خودکار %.0f روز پیش بوده است" % age_days,
                    "بکاپ خودکار را در تنظیمات فعال کنید")
            else:
                add("ok", "backup_age", "بکاپ خودکار تازه وجود دارد")
        elif not int(settings.get("auto_backup_hours") or 0):
            add("warn", "auto_backup", "بکاپ خودکار خاموش است",
                "در تنظیمات، بازه بکاپ خودکار را تعیین کنید")
        expired_tokens = [t for t in self.list_api_tokens()
                          if t["expires_ts"] and t["expires_ts"] < now]
        if expired_tokens:
            add("warn", "expired_tokens",
                "%d توکن API منقضی شده است" % len(expired_tokens))
        score = 100
        for check in checks:
            if check["level"] == "error":
                score -= 15
            elif check["level"] == "warn":
                score -= 5
        return {"score": max(0, score), "checks": checks,
                "generated": now}

    def analytics(self, days=30):
        days = max(1, min(int(days or 30), 90))
        now = int(time.time())
        since = now - days * 86400
        clients = self.list_clients()
        inbounds = self.list_inbounds()
        conn = self.connect()
        try:
            daily = conn.execute(
                "SELECT (ts/86400)*86400 AS bucket, SUM(up) AS up, "
                "SUM(down) AS down FROM traffic_history WHERE ts>=? "
                "GROUP BY bucket ORDER BY bucket", (since,)).fetchall()
            per_client = conn.execute(
                "SELECT client_id, SUM(up+down) AS total, MIN(ts) AS "
                "first_ts FROM traffic_history WHERE ts>=? "
                "GROUP BY client_id", (now - 7 * 86400,)).fetchall()
        finally:
            conn.close()
        recent = {r["client_id"]: (r["total"] or 0, r["first_ts"])
                  for r in per_client}
        forecast = []
        for c in clients:
            used = c["up"] + c["down"]
            total_recent, first_ts = recent.get(c["id"], (0, None))
            if total_recent and first_ts:
                span_days = max(1.0, min(7.0,
                                         (now - first_ts) / 86400.0))
                avg_daily = total_recent / span_days
            elif used and c.get("created"):
                avg_daily = used / max(
                    1.0, (now - c["created"]) / 86400.0)
            else:
                avg_daily = 0
            remaining = (max(0, c["total_bytes"] - used)
                         if c["total_bytes"] else None)
            days_left = (remaining / avg_daily
                         if remaining is not None and avg_daily > 0
                         else None)
            risk = "low"
            if c["enable"] and days_left is not None:
                if days_left <= 3:
                    risk = "high"
                elif days_left <= 7:
                    risk = "medium"
            forecast.append({
                "id": c["id"], "name": c["name"],
                "inbound_id": c["inbound_id"], "used": used,
                "total_bytes": c["total_bytes"],
                "remaining": remaining,
                "avg_daily_bytes": int(avg_daily),
                "days_left_estimate": (round(days_left, 1)
                                       if days_left is not None
                                       else None),
                "predicted_exhaust_ts": (
                    int(now + days_left * 86400)
                    if days_left is not None else None),
                "expiry_ts": c["expiry_ts"], "enable": c["enable"],
                "risk": risk})
        forecast.sort(key=lambda f: (
            f["days_left_estimate"] is None,
            f["days_left_estimate"] or 0))
        groups = {g["id"]: g["name"] for g in self.list_groups()}
        group_totals = {}
        for c in clients:
            name = groups.get(c.get("group_id"), "بدون گروه")
            item = group_totals.setdefault(
                name, {"group": name, "clients": 0, "used": 0})
            item["clients"] += 1
            item["used"] += c["up"] + c["down"]
        return {
            "days": days, "generated": now,
            "daily": [dict(r) for r in daily],
            "top_clients": sorted(
                ({"id": c["id"], "name": c["name"],
                  "used": c["up"] + c["down"], "up": c["up"],
                  "down": c["down"]} for c in clients),
                key=lambda x: -x["used"])[:10],
            "top_inbounds": sorted(
                ({"id": i["id"],
                  "remark": i["remark"] or i["tag"],
                  "protocol": i["protocol"],
                  "used": (i.get("up") or 0) + (i.get("down") or 0)}
                 for i in inbounds), key=lambda x: -x["used"])[:10],
            "groups": sorted(group_totals.values(),
                             key=lambda x: -x["used"]),
            "forecast": forecast,
            "expiring_7d": [c["name"] for c in clients if c["enable"]
                            and c["expiry_ts"]
                            and now < c["expiry_ts"] <= now + 7 * 86400],
            "online": len(self.online_clients()),
            "active": sum(1 for c in clients
                          if client_active(c, now)),
        }

    # ----- advanced: client templates / inbound presets ---------------------
    def list_templates(self):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM client_templates ORDER BY id").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def create_template(self, data):
        name = _str(data.get("name"))
        if not name:
            raise ApiError(400, "template name is required")
        flow = _str(data.get("flow"))
        if flow not in FLOWS:
            raise ApiError(400, "invalid flow")
        try:
            quota_gb = float(data.get("quota_gb") or 0)
        except (TypeError, ValueError):
            raise ApiError(400, "quota_gb must be a number")
        gid = data.get("group_id")
        values = (name, max(0.0, quota_gb),
                  _int(data.get("days"), "days"),
                  _int(data.get("limit_ip"), "limit_ip", minimum=0),
                  flow,
                  _int(gid, "group_id", minimum=1)
                  if gid not in (None, "", 0) else None,
                  _int(data.get("reset_days"), "reset_days", minimum=0),
                  _str(data.get("comment")), int(time.time()))
        conn = self.connect()
        try:
            try:
                cur = conn.execute(
                    "INSERT INTO client_templates(name,quota_gb,days,"
                    "limit_ip,flow,group_id,reset_days,comment,created) "
                    "VALUES(?,?,?,?,?,?,?,?,?)", values)
            except sqlite3.IntegrityError:
                raise ApiError(409, "template name already exists")
            conn.commit()
            template_id = cur.lastrowid
        finally:
            conn.close()
        return [t for t in self.list_templates()
                if t["id"] == template_id][0]

    def delete_template(self, template_id):
        conn = self.connect()
        try:
            cur = conn.execute(
                "DELETE FROM client_templates WHERE id=?",
                (template_id,))
            conn.commit()
            if not cur.rowcount:
                raise ApiError(404, "template not found")
        finally:
            conn.close()
        return True

    def apply_template(self, template_id, data):
        template = None
        for item in self.list_templates():
            if item["id"] == template_id:
                template = item
        if not template:
            raise ApiError(404, "template not found")
        payload = {
            "inbound_id": data.get("inbound_id"),
            "name": data.get("name"),
            "quota_gb": template["quota_gb"], "days": template["days"],
            "limit_ip": template["limit_ip"], "flow": template["flow"],
            "group_id": template["group_id"],
            "reset_days": template["reset_days"],
            "comment": template["comment"],
        }
        for key in ("sub_id", "tg_id", "uuid", "password"):
            if data.get(key):
                payload[key] = data[key]
        return self.create_client(payload)

    def suggest_port(self, preferred=None):
        used = {i["port"] for i in self.list_inbounds()}
        used.add(API_PORT)
        used.add(self.config.port)
        if preferred:
            port = _int(preferred, "port", minimum=1, maximum=65535)
            if port in used:
                raise ApiError(409, "port %d is already in use" % port)
            return port
        for _ in range(200):
            port = secrets.randbelow(50000) + 10000
            if port not in used:
                return port
        raise ApiError(500, "no free port found")

    @staticmethod
    def inbound_presets():
        return [
            {"key": "vless-reality", "title": "VLESS + Reality + Vision",
             "description": "پیشنهاد اصلی؛ بدون نیاز به دامنه و گواهی",
             "needs": [],
             "payload": {"remark": "Reality", "protocol": "vless",
                         "network": "tcp", "security": "reality",
                         "reality_dest": "www.microsoft.com:443",
                         "reality_server_names": "www.microsoft.com"}},
            {"key": "vless-grpc-reality", "title": "VLESS + gRPC + Reality",
             "description": "Reality روی gRPC", "needs": [],
             "payload": {"remark": "Reality-gRPC", "protocol": "vless",
                         "network": "grpc", "security": "reality",
                         "service_name": "grpc",
                         "reality_dest": "www.microsoft.com:443",
                         "reality_server_names": "www.microsoft.com"}},
            {"key": "vless-ws-tls", "title": "VLESS + WebSocket + TLS",
             "description": "مناسب پشت CDN؛ دامنه و گواهی لازم دارد",
             "needs": ["host", "tls_cert", "tls_key"],
             "payload": {"remark": "WS-TLS", "protocol": "vless",
                         "network": "ws", "security": "tls",
                         "path": "/ws"}},
            {"key": "vmess-ws", "title": "VMess + WebSocket",
             "description": "بدون TLS؛ برای پشت ریورس‌پروکسی/CDN",
             "needs": [],
             "payload": {"remark": "VMess-WS", "protocol": "vmess",
                         "network": "ws", "security": "none",
                         "path": "/vmess"}},
            {"key": "trojan-tls", "title": "Trojan + TLS",
             "description": "دامنه و گواهی لازم دارد",
             "needs": ["host", "tls_cert", "tls_key"],
             "payload": {"remark": "Trojan", "protocol": "trojan",
                         "network": "tcp", "security": "tls"}},
            {"key": "ss2022", "title": "Shadowsocks 2022 چندکاربره",
             "description": "کلید سرور خودکار ساخته می‌شود", "needs": [],
             "payload": {"remark": "SS2022", "protocol": "shadowsocks",
                         "network": "tcp", "security": "none",
                         "method": "2022-blake3-aes-128-gcm"}},
            {"key": "wireguard", "title": "WireGuard",
             "description": "کلید سرور خودکار ساخته می‌شود", "needs": [],
             "payload": {"remark": "WireGuard", "protocol": "wireguard",
                         "network": "tcp", "security": "none"}},
            {"key": "hysteria2", "title": "Hysteria2",
             "description": "UDP سریع؛ دامنه و گواهی لازم دارد",
             "needs": ["host", "tls_cert", "tls_key"],
             "payload": {"remark": "Hysteria2", "protocol": "hysteria",
                         "network": "hysteria", "security": "tls"}},
            {"key": "amneziawg", "title": "AmneziaWG",
             "description": "WireGuard مقاوم در برابر DPI؛ کانفیگ سایدکار awg-quick ساخته می‌شود",
             "needs": [],
             "payload": {"remark": "AmneziaWG", "protocol": "amneziawg",
                         "network": "tcp", "security": "none"}},
            {"key": "tuic", "title": "TUIC v5",
             "description": "QUIC سریع؛ دامنه و گواهی و باینری tuic-server لازم دارد",
             "needs": ["host", "tls_cert", "tls_key"],
             "payload": {"remark": "TUIC", "protocol": "tuic",
                         "network": "tcp", "security": "tls"}},
            {"key": "mtproto", "title": "MTProto FakeTLS",
             "description": "پروکسی تلگرام با سکرت FakeTLS هر کاربر",
             "needs": [],
             "payload": {"remark": "MTProto", "protocol": "mtproto",
                         "network": "tcp", "security": "none",
                         "host": "www.google.com"}},
            {"key": "socks", "title": "SOCKS5 / Mixed",
             "description": "پروکسی ساده با نام کاربری و رمز هر کاربر",
             "needs": [],
             "payload": {"remark": "SOCKS", "protocol": "mixed",
                         "network": "tcp", "security": "none"}},
        ]

    def create_preset(self, key, data=None):
        data = data or {}
        preset = None
        for item in self.inbound_presets():
            if item["key"] == key:
                preset = item
        if not preset:
            raise ApiError(404, "preset not found")
        payload = dict(preset["payload"])
        for field in ("remark", "host", "tls_cert", "tls_key", "path",
                      "reality_dest", "reality_server_names",
                      "service_name"):
            if data.get(field):
                payload[field] = data[field]
        missing = [f for f in preset["needs"] if not payload.get(f)]
        if missing:
            raise ApiError(400, "preset %s needs: %s"
                           % (key, ", ".join(missing)))
        payload["port"] = self.suggest_port(data.get("port"))
        existing_tags = {i["tag"] for i in self.list_inbounds()}
        tag = _str(data.get("tag")) or "inbound-%d" % payload["port"]
        if tag in existing_tags:
            tag = "%s-%s" % (tag, secrets.token_hex(2))
        payload["tag"] = tag
        inbound, result = self.create_inbound(payload)
        return inbound, result, preset

    # ----- advanced: automation (auto-backup + alerts) ----------------------
    def backup_dir(self):
        path = os.path.join(self.config.data_dir, "backups")
        os.makedirs(path, exist_ok=True)
        return path

    def list_backups(self):
        out = []
        try:
            names = os.listdir(self.backup_dir())
        except OSError:
            return out
        for name in names:
            if not (name.startswith("tizropanel-") and name.endswith(".db")):
                continue
            full = os.path.join(self.backup_dir(), name)
            try:
                stat = os.stat(full)
            except OSError:
                continue
            out.append({"name": name, "size": stat.st_size,
                        "ts": int(stat.st_mtime)})
        out.sort(key=lambda b: -b["ts"])
        return out

    def backup_file_path(self, name):
        base = os.path.basename(str(name or ""))
        if base != name or not re.match(r"^tizropanel-[A-Za-z0-9_.\-]+\.db$",
                                        base):
            raise ApiError(400, "invalid backup name")
        path = os.path.join(self.backup_dir(), base)
        if not os.path.isfile(path):
            raise ApiError(404, "backup not found")
        return path

    def client_alerts(self, now=None, settings=None):
        """Expiry/volume (and disk) alerts, structured for the UI.

        Expired and fully-depleted clients are included, not only
        near-expiry / near-quota ones. Read-only: no notifications.
        """
        now = int(time.time()) if now is None else int(now)
        settings = settings or self.panel_settings()
        def threshold(key, default):
            try:
                return int(settings.get(key) or default)
            except (TypeError, ValueError):
                return default
        expiry_days = threshold("alert_expiry_days", 3)
        usage_pct = threshold("alert_usage_percent", 90)
        disk_pct = threshold("alert_disk_percent", 90)
        out = []
        for c in self.list_clients():
            if not c["enable"]:
                continue
            if expiry_days > 0 and c["expiry_ts"] and \
                    c["expiry_ts"] <= now + expiry_days * 86400:
                if c["expiry_ts"] <= now:
                    text = "منقضی شده است"
                    severity = "bad"
                else:
                    left = max(1, int((c["expiry_ts"] - now + 86399)
                                      // 86400))
                    text = "%d روز تا انقضا مانده" % left
                    severity = "warn"
                out.append({
                    "key": "expiry-%d-%d" % (c["id"], c["expiry_ts"]),
                    "type": "expiry", "client_id": c["id"],
                    "client_name": c["name"], "text": text,
                    "severity": severity})
            if usage_pct > 0 and c["total_bytes"]:
                used_pct = (c["up"] + c["down"]) * 100.0 \
                    / c["total_bytes"]
                if used_pct >= usage_pct:
                    if used_pct >= 100:
                        text = "حجم تمام شده است"
                        severity = "bad"
                    else:
                        text = "%.0f٪ حجم مصرف شده" % used_pct
                        severity = "warn"
                    out.append({
                        "key": "usage-%d" % c["id"], "type": "usage",
                        "client_id": c["id"], "client_name": c["name"],
                        "text": text, "severity": severity})
        if disk_pct > 0:
            try:
                usage = shutil.disk_usage(self.config.data_dir)
                pct = usage.used * 100.0 / max(1, usage.total)
                if pct >= disk_pct:
                    out.append({
                        "key": "disk", "type": "disk", "client_id": None,
                        "client_name": "", "severity": "warn",
                        "text": "دیسک سرور %.1f٪ پر است" % pct})
            except Exception:
                pass
        return out

    def send_backup_to_telegram(self, name, data=None):
        """Send a backup file with the configured Telegram bot.

        Needs tg_bot_token + tg_chat_id from Settings > Notifications.
        Never raises; returns {"sent": True} / {"skipped": ...} /
        {"error": ...}.
        """
        token = self.get_setting("tg_bot_token")
        chat = self.get_setting("tg_chat_id")
        if not token or not chat:
            return {"skipped": "telegram bot token/chat id not set"}
        try:
            if data is None:
                with open(self.backup_file_path(name), "rb") as fh:
                    data = fh.read()
            boundary = "tizropanel-boundary-" + secrets.token_hex(8)
            caption = "بکاپ خودکار تیزرو‌پنل: %s" % name
            body = (
                "--%s\r\nContent-Disposition: form-data; "
                "name=\"chat_id\"\r\n\r\n%s\r\n"
                "--%s\r\nContent-Disposition: form-data; "
                "name=\"caption\"\r\n\r\n%s\r\n"
                "--%s\r\nContent-Disposition: form-data; "
                "name=\"document\"; filename=\"%s\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n"
                % (boundary, chat, boundary, caption, boundary,
                   name)).encode("utf-8") + data + \
                ("\r\n--%s--\r\n" % boundary).encode()
            req = urllib.request.Request(
                "https://api.telegram.org/bot%s/sendDocument" % token,
                data=body,
                headers={"Content-Type":
                         "multipart/form-data; boundary=" + boundary})
            with urllib.request.urlopen(req, timeout=60) as resp:
                resp.read()
            self.audit("automation.backup.telegram", name)
            return {"sent": True}
        except Exception as exc:
            return {"error": str(exc)[:300]}

    def run_automation(self, force_backup=False, now=None):
        now = int(time.time()) if now is None else int(now)
        settings = self.panel_settings()
        result = {"backup": None, "alerts": [], "notified": {}}
        try:
            hours = int(settings.get("auto_backup_hours") or 0)
        except ValueError:
            hours = 0
        try:
            last = int(self.get_setting("last_auto_backup") or 0)
        except ValueError:
            last = 0
        if force_backup or (hours > 0 and now - last >= hours * 3600):
            stamp = time.strftime("%Y%m%d-%H%M%S",
                                  time.localtime(now))
            name = "tizropanel-%s.db" % stamp
            path = os.path.join(self.backup_dir(), name)
            if os.path.exists(path):
                name = "tizropanel-%s-%d.db" % (stamp, now)
                path = os.path.join(self.backup_dir(), name)
            with open(path, "wb") as fh:
                fh.write(self.backup_bytes())
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            self.set_setting("last_auto_backup", str(now))
            try:
                keep = max(1, int(settings.get("auto_backup_keep")
                                  or 7))
            except ValueError:
                keep = 7
            for old in self.list_backups()[keep:]:
                try:
                    os.remove(os.path.join(self.backup_dir(),
                                           old["name"]))
                except OSError:
                    pass
            result["backup"] = name
            self.audit("automation.backup", name)
            result["backup_telegram"] = \
                self.send_backup_to_telegram(name)
        # Alerts (deduplicated per day).
        marker = self.panel_now(
            settings.get("panel_timezone"), now).strftime("%Y-%m-%d")
        fresh = []
        for alert in self.client_alerts(now=now, settings=settings):
            sent = self.get_setting("alert_sent_" + alert["key"]) == marker
            result["alerts"].append(dict(alert, sent_today=sent))
            if not sent:
                fresh.append(alert)
        channels = bool(
            (settings.get("tg_notify") in ("1", "true")
             and self.get_setting("tg_bot_token")
             and settings.get("tg_chat_id"))
            or self.get_setting("discord_webhook")
            or self.get_setting("webhook_url"))
        if fresh and channels:
            text = "TizroPanel alert:\n" + "\n".join(
                "- %s: %s" % (a["client_name"] or "سیستم", a["text"])
                for a in fresh)
            event = "expiry" if any(a["type"] == "expiry"
                                    for a in fresh) else \
                "usage" if any(a["type"] == "usage"
                               for a in fresh) else "disk"
            result["notified"] = self.notify(text, event=event)
            delivered = any(
                not k.endswith("_error") and k != "skipped"
                for k in result["notified"])
            if delivered:
                for alert in fresh:
                    self.set_setting("alert_sent_" + alert["key"], marker)
        try:
            result["public_ip"] = self.refresh_public_ips()
        except Exception as exc:
            result["public_ip_error"] = str(exc)
        try:
            result["external_traffic"] = self.sync_external_traffic()
        except Exception as exc:
            result["external_traffic_error"] = str(exc)
        cert = self.panel_certificate_info()
        result["certificate"] = cert
        if cert.get("enabled") and cert.get("days_left") is not None:
            try:
                renew_days = int(settings.get("cert_renew_days") or 30)
            except ValueError:
                renew_days = 30
            if cert["days_left"] <= renew_days:
                key = "certificate-%s" % cert.get("not_after")
                if self.get_setting("alert_sent_" + key) != marker:
                    result["certificate_notified"] = self.notify(
                        "گواهی پنل %s روز دیگر منقضی می‌شود"
                        % cert["days_left"], event="certificate")
                    if any(not k.endswith("_error") and k != "skipped"
                           for k in result["certificate_notified"]):
                        self.set_setting("alert_sent_" + key, marker)
        result["backups"] = self.list_backups()
        return result

    # ----- advanced: sing-box subscription + access log ---------------------
    def record_sub_access(self, sub_id, ip="", user_agent="", fmt=""):
        try:
            conn = self.connect()
            try:
                conn.execute(
                    "INSERT INTO sub_access(ts,sub_id,ip,user_agent,"
                    "format) VALUES(?,?,?,?,?)",
                    (int(time.time()), str(sub_id)[:80], str(ip)[:80],
                     str(user_agent)[:300], str(fmt)[:30]))
                conn.execute(
                    "DELETE FROM sub_access WHERE id NOT IN "
                    "(SELECT id FROM sub_access ORDER BY id DESC "
                    "LIMIT 2000)")
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass

    def list_sub_access(self, limit=100):
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM sub_access ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit or 100), 1000)),)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def subscription_singbox(self, sub_id, host_header=""):
        entries = self.subscription_entries(sub_id, host_header)
        if not entries:
            return None
        host = self.resolve_public_host(host_header)
        outbounds = []
        names = []
        for client, ib, link in entries:
            server = ib.get("_server_address") or host
            proto = ib["protocol"]
            tag = "%s-%s" % (ib["remark"] or ib["tag"], client["name"])
            base = {"tag": tag, "server": server,
                    "server_port": ib["port"]}
            tls = None
            if ib["security"] == "reality":
                tls = {"enabled": True,
                       "server_name": ib.get("_sni") or (_split_list(
                           ib["reality_server_names"]) or [server])[0],
                       "utls": {"enabled": True,
                                "fingerprint": "chrome"},
                       "reality": {
                           "enabled": True,
                           "public_key": ib["reality_public_key"],
                           "short_id": (_split_list(
                               ib["reality_short_ids"]) or [""])[0]}}
            elif ib["security"] == "tls":
                tls = {"enabled": True,
                       "server_name": ib.get("_sni") or ib["host"] or server,
                       "insecure": bool(ib.get("_allow_insecure"))}
            if tls:
                if ib.get("_fingerprint"):
                    tls["utls"] = {"enabled": True,
                                   "fingerprint":
                                   ib["_fingerprint"]}
                if ib.get("_alpn"):
                    tls["alpn"] = _split_list(ib["_alpn"])
            transport = None
            if ib["network"] == "ws":
                transport = {"type": "ws", "path": ib["path"] or "/"}
                if ib["host"]:
                    transport["headers"] = {"Host": ib["host"]}
            elif ib["network"] == "grpc":
                transport = {"type": "grpc",
                             "service_name": ib["service_name"]
                             or "grpc"}
            elif ib["network"] == "httpupgrade":
                transport = {"type": "httpupgrade",
                             "path": ib["path"] or "/",
                             "host": ib["host"] or server}
            if proto == "vless":
                ob = dict(base, type="vless", uuid=client["uuid"])
                flow = ib.get("_flow_override") or client.get("flow")
                if flow:
                    ob["flow"] = flow
            elif proto == "vmess":
                ob = dict(base, type="vmess", uuid=client["uuid"],
                          security="auto", alter_id=0)
            elif proto == "trojan":
                ob = dict(base, type="trojan",
                          password=client["password"])
            elif proto == "shadowsocks":
                password = client["password"]
                if (ib.get("method") or "").startswith("2022-"):
                    password = "%s:%s" % (ib.get("password") or "",
                                          client["password"])
                ob = dict(base, type="shadowsocks",
                          method=ib["method"], password=password)
            elif proto in ("socks", "mixed"):
                ob = dict(base, type="socks",
                          username=client["name"],
                          password=client["password"])
            elif proto == "http":
                ob = dict(base, type="http",
                          username=client["name"],
                          password=client["password"])
            elif proto in ("hysteria", "hysteria2"):
                ob = dict(base, type="hysteria2",
                          password=client["password"])
            elif proto == "tuic":
                ob = dict(base, type="tuic", uuid=client["uuid"],
                          password=client["password"],
                          congestion_control="bbr",
                          udp_relay_mode="native")
            elif proto in ("wireguard", "amneziawg"):
                ob = {"tag": tag, "type": "wireguard", "server": server,
                      "server_port": ib["port"],
                      "local_address": [client.get("allowed_ips")
                                        or "10.0.0.2/32"],
                      "private_key": client.get("private_key") or "",
                      "peer_public_key": self._wg_server_public(ib),
                      "mtu": 1420}
            else:
                continue
            if tls and proto not in ("wireguard", "amneziawg"):
                ob["tls"] = tls
            if transport and proto in ("vless", "vmess", "trojan"):
                ob["transport"] = transport
            outbounds.append(ob)
            names.append(tag)
        if not outbounds:
            return None
        return {
            "log": {"level": "info"},
            "dns": {"servers": [{"tag": "remote",
                                 "address": "tls://1.1.1.1",
                                 "detour": "proxy"}],
                    "final": "remote"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in",
                          "listen": "127.0.0.1", "listen_port": 2080}],
            "outbounds": [
                {"type": "selector", "tag": "proxy",
                 "outbounds": names + ["direct"],
                 "default": names[0]},
            ] + outbounds + [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}],
            "route": {"final": "proxy", "auto_detect_interface": True},
        }

    # ----- advanced: CSV import/export + node health ------------------------
    def export_clients_csv(self):
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["name", "inbound_id", "quota_gb", "days",
                         "limit_ip", "flow", "group_id", "reset_days",
                         "comment", "sub_id", "tg_id", "enable",
                         "used_bytes", "expiry_ts"])
        now = int(time.time())
        for c in self.list_clients():
            days = ""
            if c["expiry_ts"] > now:
                days = int((c["expiry_ts"] - now) / 86400) + 1
            writer.writerow([
                c["name"], c["inbound_id"],
                round(c["total_bytes"] / float(1024 ** 3), 3)
                if c["total_bytes"] else 0,
                days, c["limit_ip"], c.get("flow") or "",
                c.get("group_id") or "", c.get("reset_days") or 0,
                c.get("comment") or "", c["sub_id"],
                c.get("tg_id") or "", c["enable"],
                c["up"] + c["down"], c["expiry_ts"]])
        return buf.getvalue()

    def import_clients_csv(self, text, default_inbound_id=None):
        if not text or not str(text).strip():
            raise ApiError(400, "csv text is required")
        reader = csv.DictReader(io.StringIO(str(text)))
        if not reader.fieldnames:
            raise ApiError(400, "csv header row is required")
        created, errors = [], []
        for index, row in enumerate(reader):
            if index >= 1000:
                errors.append("row limit 1000 reached")
                break
            payload = {}
            for key, value in row.items():
                if key is None or value is None:
                    continue
                value = str(value).strip()
                if value != "":
                    payload[key.strip()] = value
            if not payload:
                continue
            if "inbound_id" not in payload and default_inbound_id:
                payload["inbound_id"] = default_inbound_id
            for drop in ("used_bytes", "expiry_ts", "id", "up", "down"):
                payload.pop(drop, None)
            try:
                client, _ = self.create_client(payload)
                created.append(client)
            except ApiError as exc:
                errors.append("row %d (%s): %s"
                              % (index + 2, payload.get("name", "?"),
                                 exc.message))
        return created, errors

    def check_all_nodes(self):
        results = []
        for node in self.list_nodes():
            started = time.time()
            status = self.node_status(node["id"])
            latency = int((time.time() - started) * 1000)
            status["latency_ms"] = latency
            status["name"] = node["name"]
            if status["status"] == "online":
                conn = self.connect()
                try:
                    conn.execute(
                        "UPDATE nodes SET last_status=? WHERE id=?",
                        ("online (%dms)" % latency, node["id"]))
                    conn.commit()
                finally:
                    conn.close()
                status["status"] = "online (%dms)" % latency
            results.append(status)
        return results

    # ----- logs / QR / outbound import -----------------------------------------
    def tail_log(self, kind="panel", lines=200):
        lines = max(1, min(int(lines or 200), 1000))
        if kind == "panel":
            return ["%s [%s] %s" % (
                time.strftime("%Y-%m-%d %H:%M:%S",
                              time.localtime(r["ts"])),
                r["level"], r["message"])
                for r in reversed(self.panel_logs(lines))]
        settings = self.panel_settings()
        path = settings.get("access_log" if kind == "access"
                            else "error_log") or ""
        if not path or not os.path.isfile(path):
            return []
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 512 * 1024))
                text = fh.read().decode("utf-8", "replace")
            return text.splitlines()[-lines:]
        except Exception as exc:
            return ["log read error: %s" % exc]

    def qr_svg(self, text):
        vendor = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "vendor")
        if vendor not in sys.path:
            sys.path.insert(0, vendor)
        try:
            import segno
        except ImportError:
            raise ApiError(501, "QR library (segno) not installed")
        buf = io.BytesIO()
        segno.make(text, error="m").save(buf, kind="svg", scale=6,
                                         border=2)
        return buf.getvalue()

    def backup_bytes(self):
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            src = self.connect()
            try:
                dst = sqlite3.connect(path)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()
            with open(path, "rb") as fh:
                return fh.read()
        finally:
            try:
                os.remove(path)
            except OSError:
                pass


def parse_stats_output(text):
    """Parse `xray api statsquery` output (JSON or proto-text) into
    {name: (uplink, downlink)}."""
    found = {}  # (name, direction) -> value

    def record(full_name, value):
        m = re.match(r"^user>>>(.+)>>>traffic>>>(uplink|downlink)$",
                     full_name or "")
        if m:
            try:
                found[(m.group(1), m.group(2))] = int(value)
            except (TypeError, ValueError):
                pass

    text = text or ""
    # JSON form: {"stat":[{"name":"user>>>x>>>traffic>>>uplink","value":1}]}
    try:
        data = json.loads(text)
        stack = [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                if "name" in item and "value" in item:
                    record(item.get("name"), item.get("value"))
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
    except ValueError:
        pass
    if not found:
        # Proto-text form: name: "user>>>x>>>traffic>>>uplink"  value: 123
        for m in re.finditer(r'name:\s*"([^"]+)"\s*(?:value:\s*(\d+))?',
                             text):
            record(m.group(1), m.group(2) or 0)
    result = {}
    for (name, direction), value in found.items():
        up, down = result.get(name, (0, 0))
        if direction == "uplink":
            up = value
        else:
            down = value
        result[name] = (up, down)
    return result


def parse_all_stats_output(text):
    """{users:{}, inbounds:{}, outbounds:{}} from statsquery output."""
    found = {}

    def record(full_name, value):
        m = re.match(r"^(user|inbound|outbound)>>>(.+)>>>traffic>>>"
                     r"(uplink|downlink)$", full_name or "")
        if m:
            try:
                found[(m.group(1), m.group(2), m.group(3))] = int(value)
            except (TypeError, ValueError):
                pass

    try:
        data = json.loads(text or "")
        stack = [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                if "name" in item and "value" in item:
                    record(item.get("name"), item.get("value"))
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
    except ValueError:
        pass
    if not found:
        for m in re.finditer(r'name:\s*"([^"]+)"\s*(?:value:\s*(\d+))?',
                             text or ""):
            record(m.group(1), m.group(2) or 0)
    result = {"users": {}, "inbounds": {}, "outbounds": {}}
    keys = {"user": "users", "inbound": "inbounds",
            "outbound": "outbounds"}
    for (kind, name, direction), value in found.items():
        bucket = result[keys[kind]]
        up, down = bucket.get(name, (0, 0))
        bucket[name] = (value, down) if direction == "uplink" \
            else (up, value)
    return result


def parse_share_link(link):
    """Parse a vless/vmess/trojan/ss/socks share link into an Xray
    outbound dict (outbound import)."""
    link = _str(link)
    if link.startswith("vmess://"):
        raw = link[8:]
        raw += "=" * (-len(raw) % 4)
        data = json.loads(base64.b64decode(raw).decode("utf-8"))
        ib = {"network": data.get("net") or "tcp",
              "security": "tls" if data.get("tls") == "tls" else "none",
              "path": data.get("path") or "", "host": data.get("host")
              or "", "service_name": data.get("path") or "",
              "tls_cert": "", "tls_key": "", "reality_dest": "",
              "reality_server_names": data.get("sni") or "",
              "reality_private_key": "", "reality_public_key": "",
              "reality_short_ids": "", "stream_json": ""}
        return {"tag": data.get("ps") or "vmess-out", "protocol": "vmess",
                "settings": {"vnext": [{
                    "address": data.get("add"), "port": int(
                        data.get("port") or 443),
                    "users": [{"id": data.get("id"),
                               "alterId": int(data.get("aid") or 0),
                               "security": data.get("scy") or "auto"}]}]},
                "streamSettings": _stream_from_link(ib, {})}
    parsed = urlparse(link)
    scheme = parsed.scheme.lower()
    from urllib.parse import parse_qsl
    query = dict(parse_qsl(parsed.query))
    name = unquote(parsed.fragment) or (scheme + "-out")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if scheme == "ss":
        userinfo = unquote(parsed.username or "")
        if parsed.password:
            method, password = userinfo, unquote(parsed.password)
        else:
            raw = userinfo + "=" * (-len(userinfo) % 4)
            decoded = base64.urlsafe_b64decode(raw).decode("utf-8")
            method, _, password = decoded.partition(":")
        return {"tag": name, "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": host, "port": port, "method": method,
                    "password": password}]}}
    if scheme in ("socks", "socks5", "http"):
        return {"tag": name,
                "protocol": "http" if scheme == "http" else "socks",
                "settings": {"servers": [{
                    "address": host, "port": port,
                    "users": [{"user": unquote(parsed.username or ""),
                               "pass": unquote(parsed.password or "")}]}]}}
    if scheme not in ("vless", "trojan"):
        raise ApiError(400, "unsupported share link scheme %s" % scheme)
    ib = {"network": query.get("type") or "tcp",
          "security": query.get("security") or "none",
          "path": query.get("path") or "",
          "host": query.get("host") or query.get("authority") or "",
          "service_name": query.get("serviceName") or "",
          "tls_cert": "", "tls_key": "", "reality_dest": "",
          "reality_server_names": query.get("sni") or "",
          "reality_private_key": "",
          "reality_public_key": query.get("pbk") or "",
          "reality_short_ids": query.get("sid") or "",
          "stream_json": json.dumps({
              "mode": query.get("mode") or "auto",
              "headerType": query.get("headerType") or "none",
              "seed": query.get("seed") or "",
              "fingerprint": query.get("fp") or "chrome",
              "alpn": query.get("alpn") or "",
              "allowInsecure": query.get("allowInsecure") == "1",
              "spiderX": query.get("spx") or ""})}
    if scheme == "vless":
        settings = {"vnext": [{"address": host, "port": port, "users": [{
            "id": unquote(parsed.username or ""),
            "encryption": query.get("encryption") or "none",
            "flow": query.get("flow") or ""}]}]}
    else:
        settings = {"servers": [{"address": host, "port": port,
                                 "password": unquote(
                                     parsed.username or ""),
                                 "flow": query.get("flow") or ""}]}
    return {"tag": name, "protocol": scheme, "settings": settings,
            "streamSettings": _stream_from_link(ib, query)}


def _stream_from_link(ib, query):
    # Build client streamSettings without a Panel instance.
    network = ib["network"]
    stream = {"network": network, "security": ib["security"]}
    extra = {}
    if ib.get("stream_json"):
        try:
            extra = json.loads(ib["stream_json"])
        except ValueError:
            extra = {}
    if network == "ws":
        stream["wsSettings"] = {"path": ib["path"] or "/"}
        if ib["host"]:
            stream["wsSettings"]["headers"] = {"Host": ib["host"]}
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": ib["service_name"] or "grpc",
            "multiMode": (query.get("mode") == "multi")}
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": ib["path"] or "/",
                                         "host": ib["host"]}
    elif network == "xhttp":
        stream["xhttpSettings"] = {"path": ib["path"] or "/",
                                   "host": ib["host"],
                                   "mode": extra.get("mode") or "auto"}
    elif network == "mkcp":
        stream["kcpSettings"] = {
            "header": {"type": extra.get("headerType") or "none"},
            "seed": extra.get("seed") or ""}
    elif network == "tcp":
        stream["tcpSettings"] = {"header": {"type": "none"}}
    if ib["security"] == "tls":
        stream["tlsSettings"] = {
            "serverName": query.get("sni") or ib["host"] or "",
            "allowInsecure": bool(extra.get("allowInsecure")),
            "fingerprint": extra.get("fingerprint") or "chrome"}
        if extra.get("alpn"):
            stream["tlsSettings"]["alpn"] = _split_list(extra["alpn"])
    elif ib["security"] == "reality":
        stream["realitySettings"] = {
            "serverName": query.get("sni") or "",
            "publicKey": ib["reality_public_key"],
            "shortId": ib["reality_short_ids"],
            "fingerprint": extra.get("fingerprint") or "chrome",
            "spiderX": extra.get("spiderX") or "/"}
    return stream


# --------------------------------------------------------------------------
# Web UI (embedded, Persian RTL, dark)
# --------------------------------------------------------------------------
INDEX_HTML = r"""
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>تیزرو‌پنل | TizroPanel</title>
<link rel="manifest" href="__TIZROPANEL_BASE__/manifest.webmanifest">
<link rel="icon" href="__TIZROPANEL_BASE__/icon.svg" type="image/svg+xml">
<meta name="theme-color" content="#08131a">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<style>
:root{--bg:#08131a;--bg2:#0b1a23;--card:#0e2029;--card2:#122833;--text:#e9f4f2;--muted:#8fb0b5;
--accent:#2ee6a8;--accent2:#0e7c86;--mint:#2ee6a8;--mint-d:#0d3b2c;--amber:#ffb454;--violet:#9d8bff;--sky:#4cc9f0;--danger:#ff6b7a;--border:#16303d;--line:#1c3a47;--radius:20px;--input:#0b1a23}
body.light{--bg:#eef4f2;--bg2:#ffffff;--card:#ffffff;--card2:#f4f8f7;--text:#10231f;--muted:#5d7a76;--border:#d7e5e1;--line:#c8dcd7;--input:#ffffff;--accent:#0aa878;--mint:#0aa878;--mint-d:#d9f5ea}
*{box-sizing:border-box}
body{margin:0;font-family:Vazirmatn,Tahoma,system-ui,sans-serif;color:var(--text);min-height:100vh;
background:radial-gradient(circle,rgba(46,230,168,.09) 1px,transparent 1.4px) 0 0/26px 26px,linear-gradient(180deg,var(--bg),var(--bg));background-attachment:fixed;padding-bottom:56px;font-size:14.5px;line-height:1.7}
a{color:var(--mint)}
header{position:sticky;top:0;z-index:50;margin:0 auto;max-width:1240px;width:100%;
display:flex;align-items:center;gap:14px;padding:12px 16px;border-bottom:1px solid var(--border);
background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(14px)}
.logo{font-size:24px;font-weight:900;letter-spacing:-.5px;color:var(--text);display:flex;align-items:center;gap:10px}
.logo::before{content:"";width:42px;height:42px;border-radius:13px;flex:none;
background:linear-gradient(140deg,#2ee6a8,#0e7c86);box-shadow:0 8px 24px rgba(46,230,168,.28)}
.logo small{font-size:11px;color:var(--muted);font-weight:600}
header{flex-wrap:wrap}
#menuBtn{border:1px solid var(--mint);background:var(--mint-d);color:var(--mint);border-radius:999px;padding:8px 17px;min-height:42px;font-weight:800}
#alertBell{position:relative;padding:9px 13px}
#alertCount{position:absolute;top:-6px;inset-inline-end:-6px;background:var(--danger);color:#fff;
border-radius:99px;min-width:20px;height:20px;line-height:20px;font-size:11px;font-weight:900;padding:0 5px}
nav#mainNav{display:none;position:absolute;top:100%;inset-inline:0;z-index:40;
flex-wrap:wrap;gap:8px;padding:14px 16px 16px;border-bottom:1px solid var(--border);background:var(--bg2);
box-shadow:0 14px 34px rgba(0,0,0,.38)}
nav#mainNav.open{display:flex}
nav#mainNav button{border-radius:999px;padding:8px 15px;min-height:40px}
.alertRow{display:flex;align-items:center;gap:10px;padding:9px 2px;border-bottom:1px dashed var(--border);text-align:right}
.alertRow:last-child{border-bottom:none}
.alertRow .grow{flex:1;min-width:0}
.alertChip{display:inline-block;border-radius:99px;padding:2px 9px;font-size:11px;font-weight:800;margin:2px 0 2px 4px;
background:rgba(46,230,168,.18);color:var(--accent)}
.alertChip.bad{background:rgba(255,93,122,.18);color:var(--danger)}
button,.btn{background:var(--card2);color:var(--text);border:1px solid var(--line);border-radius:12px;min-height:40px;
padding:9px 16px;cursor:pointer;font-family:inherit;font-size:13px;font-weight:700;text-decoration:none;
display:inline-block;white-space:nowrap;transition:.18s}
button:hover,.btn:hover{transform:translateY(-1px);border-color:var(--accent)}
button.active{background:var(--mint);color:#06231a;border-color:transparent;font-weight:800}
button.primary{background:var(--mint);border:none;color:#06231a;font-weight:800}
button.danger{background:transparent;border-color:var(--danger);color:var(--danger)}
button.small{padding:5px 11px;font-size:12px;margin:2px}
main{max-width:1240px;margin:0 auto;padding:0 16px 56px}
.card{background:var(--card);border:1px solid var(--border);
border-radius:20px;padding:18px;margin-bottom:14px;box-shadow:0 14px 34px rgba(0,0,0,.38)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:14px;margin-bottom:18px}
.stat{position:relative;overflow:hidden}
.stat::after{display:none}
.stat .num{font-size:27px;font-weight:900}.stat .lbl{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);text-align:right;padding:11px 10px;font-size:12px;border-bottom:1px solid var(--border);white-space:nowrap}
td{background:transparent;padding:11px 10px;text-align:right;vertical-align:middle;border-bottom:1px solid var(--border)}

.ltr{direction:ltr;text-align:left;unicode-bidi:embed}
input,select,textarea{background:var(--input);color:var(--text);border:1px solid var(--border);
border-radius:11px;padding:10px 13px;font-family:inherit;width:100%}
input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);border-color:transparent}
textarea{min-height:90px;direction:ltr;text-align:left;font-family:monospace;font-size:12px}
label{font-size:13px;color:var(--muted);display:block;margin-bottom:5px;font-weight:700}

.ibTabs{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 16px;padding:6px;border:1px solid var(--border);border-radius:999px;background:var(--input)}
.ibTabs button{flex:1;min-width:104px}
.ibTabs button.active{background:var(--mint);color:#06231a;border-color:transparent;font-weight:800}
.ibPane{animation:ibIn .18s ease}.ibPane .form{align-items:start}
@keyframes ibIn{from{opacity:.35;transform:translateY(4px)}to{opacity:1;transform:none}}
.ibSecBox{border:1px dashed var(--border);border-radius:20px 8px;padding:16px;background:color-mix(in srgb,var(--card2) 55%,transparent)}
.ibSecBox h3{margin-top:0}
.ibChecks{display:flex;gap:14px;flex-wrap:wrap}.ibChecks label{display:flex;gap:6px;align-items:center;color:var(--text)}
.ibChecks input{width:auto}
.form{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px}
.clFlat{display:block;max-width:560px;margin:0 auto;text-align:right}
.clFlat>div{margin-bottom:12px}
.ibClients{background:color-mix(in srgb,var(--card2) 45%,transparent);border:1px dashed var(--border);border-radius:18px;padding:14px}
.ibClients h3{margin:0}
.ibClients table td{background:var(--card)}
.form .wide{grid-column:1/-1}.muted{color:var(--muted);font-size:13px}
.badge{display:inline-block;padding:3px 11px;border-radius:99px;font-size:11px;font-weight:800;background:rgba(46,230,168,.16);color:var(--mint)}
.badge.off{background:rgba(255,93,122,.16);color:var(--danger)}.badge.on{background:rgba(46,230,168,.16);color:var(--mint)}
#login{max-width:430px;margin:10vh auto;position:relative;overflow:hidden;text-align:center}
#login::before{content:"";position:absolute;width:340px;height:340px;border-radius:50%;
border:2px dashed rgba(46,230,168,.4);top:-190px;inset-inline-start:-90px}
#login::after{content:"";position:absolute;width:220px;height:220px;border-radius:50%;
border:2px solid rgba(76,201,240,.3);bottom:-140px;inset-inline-end:-70px}
#login form{position:relative;z-index:1;text-align:right}
.hidden{display:none!important}
#toast{position:fixed;bottom:96px;inset-inline-start:50%;transform:translateX(50%);background:var(--card2);
border:1px solid var(--accent);border-radius:999px;padding:11px 20px;opacity:0;transition:.25s;z-index:60;max-width:92vw;font-weight:700}
#toast.show{opacity:1}#toast.err{border-color:var(--danger);color:var(--danger)}
h2{margin:4px 0 14px;font-size:19px;font-weight:900}h3{margin:14px 0 10px;font-size:15px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
code{background:var(--input);padding:2px 8px;border-radius:8px;direction:ltr;display:inline-block;word-break:break-all}
.bar{height:9px;background:var(--input);border-radius:99px;overflow:hidden;min-width:90px}
.bar{height:8px}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--mint),var(--sky))}
pre{background:var(--input);border:1px solid var(--border);border-radius:16px;padding:12px;overflow:auto;
direction:ltr;text-align:left;font-size:12px;max-height:420px;white-space:pre-wrap}
.modal{position:fixed;inset:0;background:rgba(20,8,32,.72);display:flex;align-items:center;justify-content:center;z-index:50;padding:16px}
.modal .box{background:var(--card);border:1px solid var(--border);border-radius:28px 10px;padding:22px;max-width:520px;width:100%;text-align:center}
.modal img{background:#fff;border-radius:16px;padding:8px;max-width:280px;width:100%}
details{margin:10px 0}summary{cursor:pointer;color:var(--muted);font-weight:700}
.nodeHero{display:flex;justify-content:space-between;gap:14px;align-items:center;flex-wrap:wrap}
.nodeOrbit{width:74px;height:74px;border-radius:50%;flex:none;position:relative;border:2px dashed rgba(46,230,168,.55);
background:radial-gradient(circle at 50% 50%,var(--accent) 0 12%,transparent 13%)}
.nodeOrbit::before,.nodeOrbit::after{content:"";position:absolute;border:1px solid rgba(46,230,168,.5);border-radius:50%;inset:10px;transform:rotate(-18deg) scaleY(.45)}
.nodeOrbit::after{inset:18px;transform:rotate(24deg) scaleY(.5);border-color:rgba(76,201,240,.55)}
.nodeStats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}
.nodeStat{background:var(--input);border:1px solid var(--border);border-radius:18px 6px;padding:12px}
.nodeStat b{font-size:21px;display:block}.nodeStat span{color:var(--muted);font-size:12px}
.nodeGroups{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:14px}
.nodeGroup{border:1px dashed var(--border);border-radius:22px 8px;padding:16px;background:color-mix(in srgb,var(--card2) 48%,transparent)}
.nodeGroup h3{margin-top:0}.nodeGroup .form{grid-template-columns:1fr 1fr}
.nodeSwitch{display:flex;justify-content:space-between;align-items:center;gap:12px;background:var(--input);
border:1px solid var(--border);border-radius:16px;padding:11px 13px}.nodeSwitch input{width:auto;accent-color:var(--mint)}
.nodeCards{display:grid;grid-template-columns:repeat(auto-fit,minmax(285px,1fr));gap:12px}
.nodeCard{background:var(--card2);border:1px solid var(--border);border-radius:22px 8px;padding:16px;position:relative;overflow:hidden}
.nodeCard::after{content:"";position:absolute;width:92px;height:92px;border:2px dashed rgba(46,230,168,.28);border-radius:50%;inset-inline-end:-42px;top:-42px}
.nodeMeta{color:var(--muted);font-size:12px;line-height:1.9}.nodeActions{display:flex;gap:6px;flex-wrap:wrap;margin-top:12px;position:relative;z-index:1}
@media(max-width:560px){.nodeGroup .form{grid-template-columns:1fr}}
.hostTabs{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 16px;padding:6px;border:1px solid var(--border);border-radius:999px;background:var(--input)}
.hostTabs button{flex:1;min-width:118px}.hostTabs button.active{background:linear-gradient(120deg,var(--mint),var(--accent));color:#06231a;border-color:transparent}
.hostPane{animation:ibIn .18s ease}.hostPane .form{align-items:start}
.hostCard{background:var(--card2);border:1px solid var(--border);border-radius:8px 22px;padding:16px;position:relative;overflow:hidden}
.hostCard::before{content:"";position:absolute;width:86px;height:86px;border:2px solid rgba(46,230,168,.28);border-radius:50%;inset-inline-start:-44px;bottom:-44px}
.hostTags{display:flex;gap:5px;flex-wrap:wrap;margin-top:8px}.hostTag{background:rgba(46,230,168,.16);color:var(--accent);border-radius:99px;padding:2px 9px;font-size:11px;font-weight:800}
select[multiple]{min-height:104px}
.cmdDeck{position:relative;overflow:hidden}.cmdDeck::before{content:"";position:absolute;width:340px;height:340px;border:2px dashed rgba(46,230,168,.25);border-radius:50%;inset-inline-end:-150px;top:-170px;pointer-events:none}
.cmdTabs{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 16px;padding:6px;border:1px solid var(--border);border-radius:999px;background:var(--input);position:relative;z-index:1}
.cmdTabs button{flex:1;min-width:132px}.cmdTabs button small{display:block;font-size:10px;opacity:.75}
.cmdTabs button.active{background:var(--mint);color:#06231a;border-color:transparent;font-weight:800}
.cmdPane{animation:ibIn .18s ease;position:relative;z-index:1}
.hero{font-size:15px;color:var(--muted);margin:2px 4px 18px}
.hero b{color:var(--text);font-size:22px}
@media(max-width:980px){.grid{grid-template-columns:repeat(2,1fr)}}
@media(max-width:620px){main{padding:0 14px 40px}header{position:static;padding:10px 14px;gap:10px}.logo{font-size:19px}.grid{grid-template-columns:1fr}nav#mainNav{display:none}nav#mainNav.open{display:grid;grid-template-columns:1fr 1fr}nav#mainNav button{text-align:right}#panelTitle{display:none}}
@media(max-width:720px){table thead{display:none}table tr{display:block;background:var(--card2);border:1px solid var(--border);border-radius:14px;padding:8px 12px;margin-bottom:10px}table td{display:flex;justify-content:space-between;gap:12px;border-bottom:1px dashed var(--border)}}
</style>
</head>
<body>
<div id="login" class="card hidden">
  <div class="logo" style="font-size:32px;justify-content:center">تیزرو‌پنل</div>
  <p class="muted">به تیزرو خوش آمدید — ورود به مرکز فرمان</p>
  <form id="loginForm">
    <label>نام کاربری</label><input id="liUser" autocomplete="username" required>
    <div style="height:10px"></div>
    <label>رمز عبور</label><input id="liPass" type="password" autocomplete="current-password" required>
    <div style="height:10px"></div>
    <label>کد دومرحله‌ای (اگر فعال است)</label><input id="liTotp" inputmode="numeric" autocomplete="one-time-code" placeholder="123456">
    <div style="height:14px"></div>
    <button class="primary" style="width:100%">ورود</button>
  </form>
</div>

<div id="app" class="hidden">
<header>
  <div class="logo">تیزرو‌پنل <small>TizroPanel</small></div><span class="muted" id="panelTitle">پنل مدیریت Xray · نسخه ۱٫۰٫۰</span>
  <button id="menuBtn" onclick="toggleMenu()" aria-expanded="false" aria-controls="mainNav">☰ منو</button>
  <button id="alertBell" onclick="openAlerts()" aria-label="هشدارها">🔔<span id="alertCount" class="hidden">0</span></button>
  <nav id="mainNav">
    <button data-tab="dash" onclick="show('dash')">خانه</button>
    <button data-tab="inbounds" onclick="show('inbounds')">اینباندها</button>
    <button data-tab="clients" onclick="show('clients')">کلاینت‌ها</button>
    <button data-tab="xray" onclick="show('xray')">🧭 موتور Xray</button>
    <button data-tab="logs" onclick="show('logs')">📜 دفتر رویداد</button>
    <button data-tab="nodes" onclick="show('nodes')">نودها</button>
    <button data-tab="hosts" onclick="show('hosts')">هاست‌ها</button>
    <button data-tab="advanced" onclick="show('advanced')">مسیریابی</button>
    <button data-tab="settings" onclick="show('settings')">تنظیمات پنل</button>
    <button data-tab="api" onclick="show('api')">🔌 API</button>
    <button onclick="toggleLang()" id="langBtn">EN</button>
    <button onclick="toggleTheme()">تم</button>
    <button onclick="restartXray()">ری‌استارت Xray</button>
    <button onclick="logout()">خروج</button>
  </nav>
</header>
<main>
<section id="tab-dash"><p class="hero"><b>خانه</b><br>نمای کلی سرور، هسته و ترافیک — به‌روزرسانی زنده</p>
  <div class="card"><div class="row"><input id="searchBox" placeholder="جستجو در اینباندها و کاربران…" style="flex:1">
  <button onclick="doSearch()">جستجو</button></div><div id="searchResult"></div></div>
  <div class="grid" id="stats"></div>
  <div class="card"><h2>نبض سیستم و موتور Xray</h2><div id="xrayStatus" class="muted">…</div></div>
  <div class="card"><h2>موج ترافیک ۲۴ ساعت اخیر</h2><canvas id="trafficChart" width="1100" height="220" style="width:100%"></canvas>
  <div id="trafficLegend" class="muted"></div></div>
</section>

<section id="tab-inbounds" class="hidden">
  <div class="card"><h2 id="ibTitle">ساخت گذرگاه جدید</h2>
    <form id="ibForm">
      <input type="hidden" id="ibId">
      <div class="ibTabs" role="tablist" aria-label="مراحل ساخت اینباند">
        <button type="button" data-ibtab="basics" class="active" onclick="ibTab('basics')">۱ · پایه<br><small>Basics</small></button>
        <button type="button" data-ibtab="protocol" onclick="ibTab('protocol')">۲ · پروتکل<br><small>Protocol</small></button>
        <button type="button" data-ibtab="stream" onclick="ibTab('stream')">۳ · انتقال<br><small>Stream</small></button>
        <button type="button" data-ibtab="security" onclick="ibTab('security')">۴ · امنیت<br><small>Security</small></button>
        <button type="button" data-ibtab="sniffing" onclick="ibTab('sniffing')">۵ · اسنیفینگ<br><small>Sniffing</small></button>
        <button type="button" data-ibtab="advanced" onclick="ibTab('advanced')">۶ · پیشرفته<br><small>Advanced</small></button>
      </div>

      <div class="ibPane" data-ibpane="basics"><div class="form">
        <div><label>فعال (Enable)</label><select id="ibEnable"><option value="1">بله</option><option value="0">نه</option></select></div>
        <div><label>نام (Remark)</label><input id="ibRemark" placeholder="مثلاً آلمان"></div>
        <div><label>پروتکل (Protocol)</label><select id="ibProtocol" onchange="syncIbForm()">
          <option>vless</option><option>vmess</option><option>trojan</option>
          <option>shadowsocks</option><option>wireguard</option><option>hysteria</option>
          <option>socks</option><option>mixed</option><option>http</option>
          <option>dokodemo-door</option><option>tunnel</option><option>tun</option>
          <option>mtproto</option><option>amneziawg</option><option>tuic</option></select></div>
        <div><label>Listen IP</label><input id="ibListen" value="0.0.0.0" class="ltr"></div>
        <div><label>پورت (Port)</label><input id="ibPort" type="number" min="0" max="65535" value="443"></div>
        <div><label>حجم کل (GB، ۰=نامحدود)</label><input id="ibGb" type="number" step="0.1" min="0" value="0"></div>
        <div><label>انقضا (روز، ۰=نامحدود)</label><input id="ibDays" type="number" min="0" value="0"></div>
        <div><label>ریست ترافیک (روز ماه، ۰=خاموش)</label><input id="ibResetDay" type="number" min="0" max="31" value="0"></div>
        <p class="muted wide">قدم‌به‌قدم جلو بروید: پایه ← پروتکل ← انتقال ← امنیت ← اسنیفینگ ← پیشرفته؛ در پایان ذخیره کنید. ظاهر و نام‌ها مال تیزرو‌پنل است.</p>
      </div></div>

      <div class="ibPane hidden" data-ibpane="protocol"><div class="form">
        <div class="wide ibSecBox" data-proto="vless"><h3>VLESS</h3><div class="form">
          <div><label>Decryption</label><input id="ibDecryption" class="ltr" value="none"></div>
          <p class="muted">کاربران و Flow هر کاربر در بخش کاربران ساخته می‌شوند؛ Fallbacks در تب پیشرفته است.</p></div></div>
        <div class="wide ibSecBox hidden" data-proto="vmess"><h3>VMess</h3><div class="form">
          <div><label>AlterId</label><input id="ibAlterId" type="number" min="0" value="0"></div>
          <div><label>Security</label><select id="ibVmessSecurity"><option>auto</option><option>aes-128-gcm</option><option>chacha20-poly1305</option><option>none</option></select></div></div></div>
        <div class="wide ibSecBox hidden" data-proto="trojan"><h3>Trojan</h3>
          <p class="muted">رمز هر کاربر در بخش کاربران است؛ Fallbacks در تب پیشرفته تنظیم می‌شود. برای Trojan معمولاً امنیت TLS انتخاب کنید.</p></div>
        <div class="wide ibSecBox hidden" data-proto="shadowsocks"><h3>Shadowsocks</h3><div class="form">
          <div><label>روش (Method)</label><select id="ibMethod">
            <option>aes-128-gcm</option><option>aes-256-gcm</option>
            <option>chacha20-poly1305</option><option>chacha20-ietf-poly1305</option>
            <option>2022-blake3-aes-128-gcm</option><option>2022-blake3-aes-256-gcm</option>
            <option>2022-blake3-chacha20-poly1305</option></select></div>
          <div><label>رمز سرور (فقط SS-2022؛ خالی=خودکار)</label><input id="ibPassword" class="ltr" placeholder="خودکار"></div>
          <div><label>Network</label><select id="ibSsNetwork"><option>tcp,udp</option><option>tcp</option><option>udp</option></select></div>
          <p class="muted wide">Shadowsocks قدیمی تک‌کاربره است؛ روش‌های 2022 چندکاربره‌اند.</p></div></div>
        <div class="wide ibSecBox hidden" data-proto="wireguard"><h3>WireGuard</h3><div class="form">
          <div><label>کلید خصوصی سرور (Secret Key)</label><input id="ibWgKey" class="ltr" placeholder="خودکار"></div>
          <div><label>MTU</label><input id="ibWgMtu" type="number" value="1420"></div>
          <div class="wide row"><button type="button" onclick="genWireguard()">ساخت کلید WireGuard</button></div></div></div>
        <div class="wide ibSecBox hidden" data-proto="hysteria"><h3>Hysteria2</h3><div class="form">
          <div><label>Version</label><input value="2" disabled></div>
          <div><label>UDP Idle Timeout (ثانیه)</label><input id="ibHyIdle" type="number" value="60"></div>
          <p class="muted wide">Hysteria روی UDP است و گواهی TLS در تب امنیت لازم دارد.</p></div></div>
        <div class="wide ibSecBox hidden" data-proto="socks mixed"><h3>SOCKS / Mixed</h3><div class="form">
          <div><label>UDP</label><select id="ibSocksUdp"><option value="1">فعال</option><option value="0">غیرفعال</option></select></div>
          <div><label>UDP IP</label><input id="ibSocksIp" class="ltr" value="127.0.0.1"></div>
          <p class="muted wide">اگر کاربر بسازید احراز هویت با نام/رمز کاربر فعال می‌شود؛ بدون کاربر، بدون رمز است.</p></div></div>
        <div class="wide ibSecBox hidden" data-proto="http"><h3>HTTP Proxy</h3><div class="form">
          <div><label>Allow Transparent</label><select id="ibHttpTransparent"><option value="0">نه</option><option value="1">بله</option></select></div></div></div>
        <div class="wide ibSecBox hidden" data-proto="dokodemo-door tunnel"><h3>Dokodemo-door / Tunnel</h3><div class="form">
          <div><label>آدرس مقصد (Address)</label><input id="ibDokAddress" class="ltr" value="127.0.0.1"></div>
          <div><label>پورت مقصد</label><input id="ibDokPort" type="number" value="80"></div>
          <div><label>Network</label><select id="ibDokNetwork"><option>tcp,udp</option><option>tcp</option><option>udp</option></select></div>
          <div><label>Follow Redirect</label><select id="ibDokFollow"><option value="0">نه</option><option value="1">بله</option></select></div></div></div>
        <div class="wide ibSecBox hidden" data-proto="tun"><h3>TUN</h3><div class="form">
          <div><label>نام اینترفیس</label><input id="ibTunName" class="ltr" value="xray0"></div>
          <div><label>MTU</label><input id="ibTunMtu" type="number" value="1500"></div>
          <div><label>Gateway</label><input id="ibTunGateway" class="ltr" value="172.19.0.1/30"></div>
          <div><label>DNS</label><input id="ibTunDns" class="ltr" value="1.1.1.1"></div></div></div>
        <div class="wide ibSecBox hidden" id="protoAmnezia" data-proto="amneziawg"><h3>AmneziaWG (WireGuard مبهم‌سازی‌شده)</h3><div class="form">
          <div><label>آدرس‌های تونل</label><input id="awgAddress" class="ltr" value="10.8.1.1/24"></div>
          <div><label>DNS</label><input id="awgDns" class="ltr" value="1.1.1.1, 8.8.8.8"></div>
          <div><label>MTU</label><input id="awgMtu" type="number" value="1280"></div>
          <div><label>Jc (تعداد پکت Junk)</label><input id="awgJc" type="number" value="4"></div>
          <div><label>Jmin</label><input id="awgJmin" type="number" value="40"></div>
          <div><label>Jmax</label><input id="awgJmax" type="number" value="70"></div>
          <div><label>S1</label><input id="awgS1" type="number" value="0"></div>
          <div><label>S2</label><input id="awgS2" type="number" value="0"></div>
          <div><label>H1</label><input id="awgH1" type="number" class="ltr" placeholder="خودکار"></div>
          <div><label>H2</label><input id="awgH2" type="number" class="ltr" placeholder="خودکار"></div>
          <div><label>H3</label><input id="awgH3" type="number" class="ltr" placeholder="خودکار"></div>
          <div><label>H4</label><input id="awgH4" type="number" class="ltr" placeholder="خودکار"></div>
          <div><label>کلید خصوصی سرور</label><input id="awgPriv" class="ltr" placeholder="خودکار"></div>
          <div><label>کلید عمومی سرور</label><input id="awgPub" class="ltr" placeholder="خودکار"></div>
          <div class="wide row"><button type="button" onclick="genAmnezia()">ساخت کلید و پارامترهای مبهم‌سازی</button>
          <span class="muted">کلاینت: AmneziaVPN — کانفیگ هر کاربر در لینک اشتراک می‌آید.</span></div></div></div>
        <div class="wide ibSecBox hidden" id="protoTuic" data-proto="tuic"><h3>TUIC v5 (QUIC)</h3><div class="form">
          <div><label>Congestion Control</label><select id="tuicCongestion"><option>bbr</option><option>cubic</option><option>new_reno</option></select></div>
          <div><label>UDP Relay Mode</label><select id="tuicUdpMode"><option>quic</option><option>native</option></select></div>
          <div><label>ALPN</label><input id="tuicAlpn" class="ltr" value="h3"></div>
          <div><label>Zero-RTT Handshake</label><select id="tuicZeroRtt"><option value="1">فعال</option><option value="0">غیرفعال</option></select></div>
          <div><label>Heartbeat (ثانیه)</label><input id="tuicHeartbeat" type="number" value="10"></div>
          <div><label>Auth Timeout (ثانیه)</label><input id="tuicAuthTimeout" type="number" value="3"></div>
          <div><label>Max Idle Timeout (میلی‌ثانیه)</label><input id="tuicIdle" type="number" value="15000"></div>
          <div><label>گواهی TLS (الزامی)</label><input id="tuicCert" class="ltr" placeholder="/etc/ssl/cert.pem"></div>
          <div><label>کلید TLS (الزامی)</label><input id="tuicKey" class="ltr" placeholder="/etc/ssl/key.pem"></div>
          <p class="muted wide">TUIC v5 با UUID + رمز هر کاربر کار می‌کند و روی UDP/QUIC است؛ پورت UDP باید در فایروال باز باشد.</p></div></div>
        <div class="wide ibSecBox hidden" id="protoMtproto" data-proto="mtproto"><h3>MTProto Proxy (تلگرام)</h3><div class="form">
          <div><label>حالت FakeTLS</label><select id="mtpFakeTls"><option value="1">فعال (ee…)</option><option value="0">غیرفعال (dd… / ساده)</option></select></div>
          <div><label>دامنه FakeTLS</label><input id="mtpDomain" class="ltr" value="www.microsoft.com"></div>
          <div><label>AdTag (از @MTProxybot)</label><input id="mtpAdtag" class="ltr" placeholder="32 کاراکتر هگز"></div>
          <div><label>Secret</label><input id="mtpSecret" class="ltr" placeholder="خودکار (۳۲ هگز)"></div>
          <div class="wide row"><button type="button" onclick="genMtproto()">ساخت Secret جدید</button>
          <button type="button" onclick="copyMtprotoLink()">کپی لینک tg://proxy</button>
          <span class="muted">AdTag برای نمایش کانال اسپانسری در پروکسی تلگرام است.</span></div></div></div>
      </div></div>

      <div class="ibPane hidden" data-ibpane="stream"><div class="form">
        <div><label>ترنسپورت (Transmission)</label><select id="ibNetwork" onchange="syncIbForm()">
          <option>tcp</option><option>ws</option><option>grpc</option>
          <option>httpupgrade</option><option>xhttp</option><option>mkcp</option>
          <option>hysteria</option></select></div>
        <div data-stream="tcp"><label>TCP Header Type</label><select id="ibTcpHeader"><option>none</option><option>http</option></select></div>
        <div data-stream="tcp ws httpupgrade"><label>Accept Proxy Protocol</label><select id="ibProxyProtocol"><option value="0">نه</option><option value="1">بله</option></select></div>
        <div data-stream="ws httpupgrade xhttp"><label>Path</label><input id="ibPath" placeholder="/ws" class="ltr"></div>
        <div data-stream="ws grpc httpupgrade xhttp"><label>Host / Authority</label><input id="ibHost" class="ltr"></div>
        <div data-stream="ws"><label>Heartbeat Period (ثانیه)</label><input id="ibWsHeartbeat" type="number" value="0"></div>
        <div data-stream="grpc"><label>Service Name</label><input id="ibService" class="ltr" placeholder="grpc"></div>
        <div data-stream="grpc"><label>Multi Mode</label><select id="ibGrpcMulti"><option value="0">نه</option><option value="1">بله</option></select></div>
        <div data-stream="xhttp"><label>XHTTP Mode</label><select id="ibXhttpMode"><option>auto</option><option>packet-up</option><option>stream-up</option><option>stream-one</option></select></div>
        <div data-stream="mkcp"><label>mKCP MTU</label><input id="ibKcpMtu" type="number" value="1350"></div>
        <div data-stream="mkcp"><label>mKCP TTI</label><input id="ibKcpTti" type="number" value="50"></div>
        <div data-stream="mkcp"><label>Uplink Capacity</label><input id="ibKcpUp" type="number" value="5"></div>
        <div data-stream="mkcp"><label>Downlink Capacity</label><input id="ibKcpDown" type="number" value="20"></div>
        <div data-stream="mkcp"><label>Congestion</label><select id="ibKcpCongestion"><option value="0">نه</option><option value="1">بله</option></select></div>
        <div data-stream="mkcp"><label>Header Type</label><select id="ibKcpHeader"><option>none</option><option>srtp</option><option>utp</option><option>wechat-video</option><option>dtls</option><option>wireguard</option></select></div>
        <div data-stream="mkcp"><label>Seed</label><input id="ibKcpSeed" class="ltr" placeholder="اختیاری"></div>
        <p class="muted wide" id="ibStreamNote"></p>
      </div></div>

      <div class="ibPane hidden" data-ibpane="security"><div class="form">
        <div><label>امنیت (Security)</label><select id="ibSecurity" onchange="syncIbForm()">
          <option>none</option><option>tls</option><option>reality</option></select></div>
        <p class="muted wide" id="ibSecurityNote"></p>
        <div class="wide ibSecBox hidden" id="tlsBox">
          <h3>🔐 گواهی TLS (سرتیفیکت)</h3>
          <p class="muted">برای TLS حتماً گواهی لازم است: یا مسیر فایل‌های روی سرور را بدهید، یا متن PEM گواهی و کلید را همین‌جا بچسبانید (پنل خودش ذخیره می‌کند).</p>
          <div class="form">
            <div><label>SNI / دامنه گواهی</label><input id="ibTlsSni" class="ltr" placeholder="cdn.example.com"></div>
            <div><label>مسیر گواهی (Certificate File)</label><input id="ibCert" class="ltr" placeholder="/etc/letsencrypt/live/example.com/fullchain.pem"></div>
            <div><label>مسیر کلید خصوصی (Key File)</label><input id="ibKey" class="ltr" placeholder="/etc/letsencrypt/live/example.com/privkey.pem"></div>
            <div><label>ALPN</label><input id="ibTlsAlpn" class="ltr" value="h2,http/1.1"></div>
            <div><label>Fingerprint (uTLS)</label><select id="ibTlsFingerprint"><option>chrome</option><option>firefox</option><option>safari</option><option>ios</option><option>android</option><option>edge</option><option>random</option><option>randomized</option></select></div>
            <div><label>حداقل نسخه TLS</label><select id="ibTlsMin"><option>1.0</option><option>1.1</option><option selected>1.2</option><option>1.3</option></select></div>
            <div><label>حداکثر نسخه TLS</label><select id="ibTlsMax"><option>1.2</option><option selected>1.3</option></select></div>
            <div><label>Reject Unknown SNI</label><select id="ibTlsRejectSni"><option value="0">نه</option><option value="1">بله</option></select></div>
            <div><label>OCSP Stapling (ثانیه، ۰=خاموش)</label><input id="ibTlsOcsp" type="number" min="0" value="0"></div>
            <div class="wide row"><button type="button" class="primary" onclick="genCert()">✨ ساخت خودکار گواهی (Self-Signed)</button>
            <span class="muted">با دامنه/SNI بالا گواهی ساخته و مسیرها خودکار پر می‌شوند؛ گواهی خودامضاست و کلاینت ممکن است هشدار اعتماد بدهد.</span></div>
            <div class="wide"><label>یا چسباندن گواهی PEM</label><textarea id="ibCertPem" class="ltr" rows="4" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
            <div class="wide"><label>یا چسباندن کلید خصوصی PEM</label><textarea id="ibKeyPem" class="ltr" rows="4" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>
          </div>
        </div>
        <div class="wide ibSecBox hidden" id="realityBox">
          <h3>🛡 REALITY</h3>
          <div class="form">
            <div><label>Dest (Target)</label><input id="ibDest" placeholder="www.microsoft.com:443" class="ltr"></div>
            <div><label>Server Names (SNI)</label><input id="ibNames" placeholder="www.microsoft.com" class="ltr"></div>
            <div><label>Private Key</label><input id="ibPriv" class="ltr" placeholder="خودکار"></div>
            <div><label>Public Key</label><input id="ibPub" class="ltr" placeholder="خودکار"></div>
            <div><label>Short IDs</label><input id="ibShort" class="ltr" placeholder="خودکار"></div>
            <div><label>SpiderX</label><input id="ibSpiderX" class="ltr" placeholder="/"></div>
            <div class="wide row"><button type="button" onclick="genReality()">ساخت کلید Reality</button>
            <span class="muted">Reality برای VLESS روی TCP/gRPC/XHTTP است و کلیدها اگر خالی باشند خودکار ساخته می‌شوند.</span></div>
          </div>
        </div>
      </div></div>

      <div class="ibPane hidden" data-ibpane="sniffing"><div class="form">
        <div><label>Sniffing فعال</label><select id="ibSniff" onchange="syncIbForm()"><option value="1">بله</option><option value="0">نه</option></select></div>
        <div class="wide" id="ibSniffOpts"><label>Dest Override</label>
          <div class="ibChecks">
            <label><input type="checkbox" class="ibDestOverride" value="http" checked> HTTP</label>
            <label><input type="checkbox" class="ibDestOverride" value="tls" checked> TLS</label>
            <label><input type="checkbox" class="ibDestOverride" value="quic" checked> QUIC</label>
            <label><input type="checkbox" class="ibDestOverride" value="fakedns"> FakeDNS</label>
          </div></div>
        <div><label>Metadata Only</label><select id="ibSniffMetadata"><option value="0">نه</option><option value="1">بله</option></select></div>
        <div><label>Route Only</label><select id="ibSniffRouteOnly"><option value="0">نه</option><option value="1">بله</option></select></div>
        <div class="wide"><label>Sniffing JSON (پیشرفته، روی گزینه‌های بالا اعمال می‌شود)</label>
          <textarea id="ibSniffingJson" placeholder='{"destOverride":["http","tls","quic"],"routeOnly":false}'></textarea></div>
      </div></div>

      <div class="ibPane hidden" data-ibpane="advanced"><div class="form">
        <div><label>Tag</label><input id="ibTag" class="ltr" placeholder="خودکار"></div>
        <div class="wide"><label>Protocol Settings JSON</label><textarea id="ibSettingsJson" placeholder='{"decryption":"none"}'></textarea></div>
        <div class="wide"><label>Stream Settings JSON (sockopt/finalmask/xmux/…)</label><textarea id="ibStreamJson" placeholder='{"mode":"auto","fingerprint":"chrome"}'></textarea></div>
        <div class="wide"><label>Fallbacks JSON (VLESS/Trojan)</label><textarea id="ibFallbacksJson" placeholder='[{"dest":8443}]'></textarea></div>
        <div class="wide"><label>External Proxy JSON</label><textarea id="ibExternalJson" placeholder='[{"dest":"cdn.example.com","port":443}]'></textarea></div>
        <p class="muted wide">فیلدهای ساخت‌یافته تب‌های قبلی هنگام ذخیره داخل همین JSONها ادغام می‌شوند؛ JSON دستی برای تنظیمات خاص Xray است.</p>
      </div></div>

      <div class="row" style="margin-top:16px">
        <button type="button" onclick="ibStep(-1)">⬅ مرحله قبل</button>
        <button type="button" onclick="ibStep(1)">مرحله بعد ➡</button>
        <button class="primary">ذخیره اینباند</button>
        <button type="button" onclick="resetIb()">فرم جدید</button>
      </div>
    </form>
  </div>
  <div class="card"><h2>اینباندها</h2><div style="overflow:auto"><table id="ibTable"></table></div></div>
</section>

<section id="tab-clients" class="hidden">
  <div class="card"><h2>کاربران <span class="muted" id="onlineCount"></span></h2>
    <div class="form">
      <div><label>جستجو (نام/توضیح)</label><input id="clSearch" oninput="renderClients()" placeholder="جستجو…"></div>
      <div><label>فیلتر اینباند</label><select id="clFilterInbound" onchange="renderClients()"><option value="">همه اینباندها</option></select></div>
      <div><label>وضعیت</label><select id="clFilterStatus" onchange="renderClients()">
        <option value="">همه</option><option value="enable">فعال</option>
        <option value="disable">غیرفعال</option><option value="online">آنلاین</option>
        <option value="expired">منقضی/تمام‌شده</option></select></div>
      <div><label>&nbsp;</label><div class="row">
        <button class="primary" onclick="openClModal()">➕ افزودن کلاینت</button>
        <button onclick="openBulk()">ساخت گروهی</button>
      </div></div>
      <p class="muted wide">برای ساخت کاربر فقط همین دکمه «➕ افزودن کلاینت» بالای صفحه است؛ داخل فرم می‌توانید چند اینباند به یک کلاینت وصل کنید.</p>
    </div>
    <div style="overflow:auto;margin-top:12px"><table id="clTable"></table></div>
    <div class="row" style="margin-top:12px">
      <button onclick="bulkAction('enable')">فعال‌کردن انتخاب‌شده‌ها</button>
      <button onclick="bulkAction('disable')">غیرفعال‌کردن</button>
      <button onclick="bulkAction('reset-traffic')">صفرکردن مصرف</button>
      <button class="danger" onclick="bulkAction('delete')">حذف انتخاب‌شده‌ها</button>
      <button class="danger" onclick="bulkAction('delete-depleted')">حذف تمام‌شده/منقضی‌ها</button>
    </div>
  </div>
  <div id="clModal" class="modal hidden"><div class="box" style="max-width:760px;max-height:92vh;overflow:auto;text-align:right">
    <h2 id="clTitle">افزودن کلاینت</h2>
    <form id="clForm" class="clFlat">
      <input type="hidden" id="clId">
      <div class="row" role="tablist" aria-label="Add Client">
        <button type="button" class="small primary" data-cltab="basics" onclick="clTab('basics')">Basics</button>
        <button type="button" class="small" data-cltab="credentials" onclick="clTab('credentials')">Credentials</button>
        <button type="button" class="small" data-cltab="links" onclick="clTab('links')">Links</button>
      </div>
      <div data-clpane="basics">
        <div><label>* Email (نام کلاینت)</label><div class="row"><input id="clName" required placeholder="مثلاً ali-home" style="flex:1">
          <button type="button" onclick="genEmail()" title="ساخت نام جدید">🔄</button></div></div>
        <div><label>Traffic Limit (GB) — حجم کل، ۰=نامحدود</label><input id="clGb" type="number" step="0.1" min="0" value="0"></div>
        <div><label>IP Limit (محدودیت IP)</label><input id="clLimitIp" type="number" min="0" value="0"></div>
        <div><label>HWID Limit (محدودیت دستگاه)</label><input id="clHwid" type="number" min="0" value="0"></div>
        <div><label>Expiry (تاریخ انقضا)</label><input id="clExpiryDate" type="date">
          <input id="clExpiryMode" type="hidden" value="never"></div>
        <div><label>Start After First Use (از اولین استفاده)</label>
          <label class="row"><input id="clStartFirst" type="checkbox" style="width:auto" onchange="syncClExpiry()"> فعال</label>
          <div id="clDaysWrap" class="hidden"><label>مدت از اولین استفاده (روز)</label>
            <input id="clDays" type="number" min="1" value="30"></div></div>
        <div><label>Traffic Reset (ریست دوره‌ای ترافیک)</label><select id="clResetPeriod">
          <option value="0">Never — هرگز</option><option value="1">Daily — روزانه</option>
          <option value="7">Weekly — هفتگی</option><option value="30">Monthly — ماهانه</option></select>
          <input id="clResetDays" type="hidden" value="0"></div>
        <div><label>Auto renewal (تمدید خودکار)</label><select id="clAutoRenewal">
          <option value="">Disabled — غیرفعال</option><option value="daily">Daily — روزانه</option>
          <option value="weekly">Weekly — هفتگی</option><option value="monthly">Monthly — ماهانه</option></select></div>
        <div><label>Comment (توضیح)</label><input id="clComment"></div>
        <div><label>Group (گروه)</label><input id="clGroup" placeholder="e.g. customer-a"></div>
        <div><label>Host Rule Override</label><select id="clHostRule">
          <option value="">Default (inbound rule)</option>
          <option value="direct">Direct host</option>
          <option value="external">External hosts only</option></select></div>
        <div><label>* Attached inbounds (اینباندهای متصل — چندتا را انتخاب کنید)</label>
          <div class="row"><button type="button" class="small" onclick="selectAllAttached(true)">Select all</button>
          <button type="button" class="small" onclick="selectAllAttached(false)">Clear all</button></div>
          <select id="clInbound" multiple required size="6"></select>
          <p class="muted">با Ctrl/Cmd یا لمس چند اینباند را انتخاب کنید؛ لینک اشتراک همه آن‌ها را شامل می‌شود.</p></div>
        <div><label>Enabled (فعال)</label><select id="clEnable"><option value="1">بله</option><option value="0">نه</option></select></div>
      </div>
      <div data-clpane="credentials" class="hidden">
        <div><label>ID (UUID)</label><div class="row"><input id="clUuid" class="ltr" style="flex:1">
          <button type="button" onclick="genUuid()" title="ساخت UUID جدید">🔄</button></div></div>
        <div><label>Password (رمز)</label><div class="row"><input id="clPassword" class="ltr" style="flex:1">
          <button type="button" onclick="genPassword()" title="ساخت رمز جدید">🔄</button></div></div>
        <div><label>Flow</label><select id="clFlow"><option value="">بدون Flow</option>
          <option>xtls-rprx-vision</option><option>xtls-rprx-vision-udp443</option></select></div>
        <div><label>Sub ID</label><div class="row"><input id="clSubId" class="ltr" style="flex:1" placeholder="خودکار">
          <button type="button" onclick="genSubId()" title="ساخت Sub ID جدید">🔄</button></div></div>
        <div><label>Telegram ID</label><input id="clTgId" class="ltr"></div>
      </div>
      <div data-clpane="links" class="hidden">
        <div id="clLinks"><p class="muted">بعد از ذخیره، لینک اشتراک و لینک هر اینباند متصل اینجا دیده می‌شود.</p></div>
      </div>
      <div class="row"><button class="primary">ذخیره کلاینت</button>
        <button type="button" onclick="closeClModal()">انصراف</button></div>
    </form>
  </div></div>
  <div class="card hidden" id="clBulkCard"><h2>ساخت گروهی کاربران</h2>
    <div class="form">
      <div><label>اینباند</label><select id="bulkInbound" required></select></div>
      <div><label>پیشوند نام</label><input id="bulkPrefix" value="user"></div>
      <div><label>تعداد</label><input id="bulkCount" type="number" min="1" max="500" value="10"></div>
      <div><label>حجم هر کاربر (GB)</label><input id="bulkGb" type="number" step="0.1" min="0" value="0"></div>
      <div><label>مدت (روز)</label><input id="bulkDays" type="number" value="30"></div>
      <div><label>&nbsp;</label><button onclick="bulkCreate()">ساخت گروهی</button></div>
    </div>
  </div>
</section>

<section id="tab-xray" class="hidden">
  <div class="card">
    <div class="nodeHero">
      <div><h2>🚀 خروجی‌های تیزرو</h2>
      <p class="muted">مسیر خروج ترافیک را بسازید؛ هر خروجی با Tag خودش در مسیریابی و Balancer صدا زده می‌شود. هر تغییری با ذخیره روی کانفیگ Xray اعمال می‌شود.</p></div>
      <div class="nodeOrbit" aria-hidden="true"></div>
    </div>
    <div class="nodeStats" id="outboundStats"></div>
    <form id="outboundForm">
      <input type="hidden" id="outOriginalTag">
      <div class="hostTabs" role="tablist" aria-label="بخش‌های خروجی">
        <button type="button" data-outtab="basics" class="active" onclick="outTab('basics')">🧩 مشخصات<br><small>Basics</small></button>
        <button type="button" data-outtab="json" onclick="outTab('json')">🧾 کد خام<br><small>JSON</small></button>
      </div>
      <div class="hostPane" data-outpane="basics">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🛰 هویت خروجی</h3><div class="form">
          <div><label>پروتکل (Protocol)</label><select id="outProtocol" onchange="syncOutForm()">
            <option value="vless">VLESS</option><option value="vmess">VMess</option>
            <option value="trojan">Trojan</option><option value="shadowsocks">Shadowsocks</option>
            <option value="socks">SOCKS</option><option value="http">HTTP</option>
            <option value="wireguard">WireGuard</option><option value="freedom">Freedom (مستقیم)</option>
            <option value="blackhole">Blackhole (مسدود)</option><option value="dns">DNS</option>
            <option value="loopback">Loopback</option></select></div>
          <div><label>برچسب یکتا (Tag) *</label><input id="outTag" class="ltr" required placeholder="unique-tag"></div>
          <div><label>ارسال از IP محلی (Send Through)</label><input id="outSendThrough" class="ltr" placeholder="local IP"></div>
          <div><label>استراتژی مقصد (Target Strategy)</label><select id="outTargetStrategy">
            <option value="">پیش‌فرض</option><option>AsIs</option><option>UseIP</option>
            <option>UseIPv4</option><option>UseIPv6</option><option>ForceIP</option>
            <option>ForceIPv4</option><option>ForceIPv6</option></select></div>
          <div><label>زنجیره خروجی (Proxy / Chain Tag)</label><input id="outChainTag" class="ltr" placeholder="مثلاً warp"></div>
        </div></div>
        <div class="nodeGroup"><h3>🎯 مقصد و اعتبار</h3><div class="form">
          <div data-outproto="vless vmess trojan shadowsocks socks http wireguard freedom dns"><label>نشانی مقصد (Address) *</label><input id="outAddress" class="ltr" placeholder="example.com"></div>
          <div data-outproto="vless vmess trojan shadowsocks socks http wireguard dns"><label>پورت (Port) *</label><input id="outPort" class="ltr" type="number" min="1" max="65535" value="443"></div>
          <div data-outproto="vless vmess"><label>شناسه کاربر (ID / UUID) *</label><div class="row" style="flex-wrap:nowrap"><input id="outId" class="ltr" placeholder="UUID"><button type="button" class="small" onclick="genOutUuid()">ساخت</button></div></div>
          <div data-outproto="vless vmess shadowsocks"><label>رمزنگاری / روش (Encryption)</label><input id="outEncryption" class="ltr" value="none" placeholder="none / auto / aes-128-gcm"></div>
          <div data-outproto="vless trojan"><label>Flow</label><select id="outFlow"><option value="">بدون Flow</option><option>xtls-rprx-vision</option><option>xtls-rprx-vision-udp443</option></select></div>
          <div data-outproto="vless"><label>برچسب معکوس (Reverse Tag)</label><input id="outReverseTag" class="ltr" placeholder="optional"></div>
          <div data-outproto="vmess"><label>AlterId</label><input id="outAlterId" type="number" min="0" value="0"></div>
          <div data-outproto="trojan shadowsocks socks http"><label>رمز عبور (Password)</label><input id="outPassword" class="ltr" type="password" autocomplete="off"></div>
          <div data-outproto="socks http"><label>نام کاربری (Username)</label><input id="outUsername" class="ltr"></div>
          <div data-outproto="wireguard"><label>کلید خصوصی (Secret Key) *</label><input id="outWgSecret" class="ltr"></div>
          <div data-outproto="wireguard"><label>کلید عمومی سرور (Peer Public Key) *</label><input id="outWgPublic" class="ltr"></div>
          <div data-outproto="wireguard"><label>نشانی محلی (Local Address)</label><input id="outWgLocal" class="ltr" value="10.5.0.2/32"></div>
          <div data-outproto="wireguard"><label>MTU</label><input id="outWgMtu" type="number" min="576" max="9000" value="1420"></div>
          <div data-outproto="blackhole"><label>پاسخ (Response)</label><select id="outResponse"><option value="none">none</option><option value="http">http</option></select></div>
          <div data-outproto="loopback"><label>Tag اینباند مقصد (Inbound Tag) *</label><input id="outInboundTag" class="ltr" placeholder="inbound-443"></div>
        </div></div>
        <div class="nodeGroup" data-outproto="vless vmess trojan shadowsocks socks http"><h3>🛡 انتقال و امنیت</h3><div class="form">
          <div><label>انتقال (Transmission)</label><select id="outTransmission" onchange="syncOutForm()">
            <option value="raw">RAW</option><option value="ws">WebSocket</option>
            <option value="grpc">gRPC</option><option value="httpupgrade">HTTPUpgrade</option>
            <option value="xhttp">XHTTP</option><option value="mkcp">mKCP</option></select></div>
          <div data-outnet="ws httpupgrade xhttp raw"><label>مسیر (Path)</label><input id="outPath" class="ltr" value="/"></div>
          <div data-outnet="ws httpupgrade xhttp raw"><label>هدر Host / Authority</label><input id="outHost" class="ltr"></div>
          <div data-outnet="grpc"><label>نام سرویس gRPC</label><input id="outService" class="ltr" value="grpc"></div>
          <label class="nodeSwitch" data-outnet="raw"><span>مبهم‌سازی HTTP (HTTP Obfuscation)</span><input id="outHttpObfuscation" type="checkbox"></label>
          <div class="wide"><label>امنیت (Security)</label>
            <div class="hostTabs" style="margin:0" role="group" aria-label="امنیت خروجی">
              <button type="button" data-outsec="none" class="active" onclick="outSecurity('none')">None</button>
              <button type="button" data-outsec="tls" onclick="outSecurity('tls')">TLS</button>
              <button type="button" data-outsec="reality" onclick="outSecurity('reality')">Reality</button>
            </div><input type="hidden" id="outSecurity" value="none"></div>
          <div data-outsecbox="tls reality"><label>SNI / Server Name</label><input id="outSni" class="ltr"></div>
          <div data-outsecbox="tls reality"><label>اثر انگشت (Fingerprint)</label><select id="outFingerprint"><option>chrome</option><option>firefox</option><option>safari</option><option>ios</option><option>android</option><option>edge</option><option>random</option></select></div>
          <label class="nodeSwitch" data-outsecbox="tls"><span>پذیرش گواهی نامعتبر (Allow insecure)</span><input id="outAllowInsecure" type="checkbox"></label>
          <div data-outsecbox="reality"><label>کلید عمومی Reality *</label><input id="outRealityPublic" class="ltr"></div>
          <div data-outsecbox="reality"><label>Short ID</label><input id="outRealityShort" class="ltr"></div>
          <div data-outsecbox="reality"><label>SpiderX</label><input id="outSpiderX" class="ltr" value="/"></div>
        </div></div>
        <div class="nodeGroup" data-outproto="vless vmess trojan shadowsocks socks http"><h3>🧪 گزینه‌های پیشرفته</h3><div class="form">
          <label class="nodeSwitch"><span>Sockopts</span><input id="outSockopts" type="checkbox" onchange="syncOutForm()"></label>
          <div data-outsock="1"><label>Mark</label><input id="outSockMark" type="number" min="0" value="0"></div>
          <div data-outsock="1"><label>TProxy</label><select id="outSockTproxy"><option value="">خاموش</option><option>redirect</option><option>tproxy</option></select></div>
          <div data-outsock="1"><label>Interface</label><input id="outSockInterface" class="ltr"></div>
          <label class="nodeSwitch" data-outsock="1"><span>TCP Fast Open</span><input id="outSockFastOpen" type="checkbox"></label>
          <label class="nodeSwitch" data-outsock="1"><span>TCP MPTCP</span><input id="outSockMptcp" type="checkbox"></label>
          <div class="wide"><label>ماسک‌های TCP (TCP Masks)</label>
            <div class="row" style="flex-wrap:nowrap"><button type="button" class="small" onclick="addOutMask()">＋</button>
            <select id="outMaskPreset"><option value="">Presets</option>
              <option value="fragment">Fragment</option><option value="noise">Noise</option>
              <option value="salamander">Salamander</option></select></div>
            <textarea id="outTcpMasks" placeholder="[] — فهرست JSON ماسک‌ها" style="min-height:64px;margin-top:8px"></textarea></div>
          <label class="nodeSwitch"><span>Mux</span><input id="outMux" type="checkbox" onchange="syncOutForm()"></label>
          <div data-outmux="1"><label>Concurrency</label><input id="outMuxConcurrency" type="number" min="-1" max="1024" value="8"></div>
          <div data-outmux="1"><label>XUDP Concurrency</label><input id="outMuxXudp" type="number" min="-1" max="1024" value="16"></div>
          <div data-outmux="1"><label>XUDP Proxy UDP443</label><select id="outMuxUdp443"><option>reject</option><option>allow</option><option>skip</option></select></div>
        </div></div>
      </div>
      </div>
      <div class="hostPane hidden" data-outpane="json">
        <label>JSON همین خروجی (Outbound JSON)</label>
        <textarea id="outJson" style="min-height:260px" placeholder='{"tag":"de-out","protocol":"vless","settings":{…}}'></textarea>
        <p class="muted">از تب مشخصات که بیایید، JSON ساخته‌شده از فرم اینجا دیده می‌شود؛ اگر همین‌جا ویرایش کنید، ذخیره از روی JSON انجام می‌شود.</p>
        <div class="row"><button type="button" onclick="outJsonFromForm()">ساخت JSON از فرم</button>
        <button type="button" onclick="outFormFromJson()">پرکردن فرم از JSON</button></div>
      </div>
      <div class="row" style="margin-top:16px">
        <button class="primary" id="outSaveBtn">ساخت خروجی</button>
        <button type="button" class="hidden" id="outCancelBtn" onclick="resetOutForm()">لغو ویرایش</button>
        <span id="outResult" class="muted"></span>
      </div>
    </form>
    <label style="margin-top:16px">افزودن سریع از لینک اشتراک</label>
    <div class="row"><input id="outboundLink" class="ltr" placeholder="vless://…" style="flex:1">
    <button type="button" onclick="addOutboundLink()">افزودن از لینک</button></div>
    <details><summary>همه خروجی‌ها به‌صورت JSON (Outbounds JSON)</summary>
    <textarea id="outboundsJson" style="margin-top:10px"></textarea>
    <div class="row"><button type="button" onclick="saveOutbounds()">ذخیره همه خروجی‌ها</button></div></details>
  </div>
  <div class="card"><h2>خروجی‌های ساخته‌شده</h2><div id="outboundList" class="nodeCards"></div></div>
  <div class="card"><h2>🧭 قطب‌نمای تیزرو (مسیریابی)</h2>
    <p class="muted">ترتیب اجرا: سپر مسدودسازی ← قوانین شما ← مسیر مستقیم ← IPv4 ← خروجی پیش‌فرض. هر تغییر با ذخیره روی کانفیگ Xray اعمال می‌شود؛ برای اعمال نهایی هسته را ری‌استارت کنید.</p>
    <div class="hostTabs" role="tablist" aria-label="بخش‌های مسیریابی">
      <button type="button" id="routeTabBasic" class="active" onclick="routeTab('basic')">🛰 مسیریابی پایه</button>
      <button type="button" id="routeTabRules" onclick="routeTab('rules')">📜 قوانین مسیریابی</button>
      <button type="button" id="routeTabTest" onclick="routeTab('test')">🎯 آزمایش مسیر</button>
      <button type="button" id="routeTabBalancers" onclick="routeTab('balancers')">⚖️ بالانسرها</button>
    </div>
    <div id="routePaneBasic">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🚀 مسیر پیش‌فرض</h3><div class="form">
          <div><label>خروجی پیش‌فرض (Default Outbound)</label><select id="routeDefault"></select>
          <span class="muted">ترافیکی که با هیچ قانونی جور نشود از این خروجی می‌رود.</span></div>
          <div><label>استراتژی دامنه (Domain Strategy)</label><select id="routeDomainStrategy">
            <option>AsIs</option><option>IPIfNonMatch</option><option>IPOnDemand</option></select></div>
          <div class="wide"><label>مسیریابی IPv4 (IPv4 Routing)</label><select id="routeIpv4"></select>
          <span class="muted">خالی یعنی خاموش؛ اگر خروجی انتخاب شود، مقصدهای IPv4 از همان مسیر می‌روند.</span></div>
        </div></div>
        <div class="nodeGroup"><h3>⛔ سپر مسدودسازی</h3><div class="form">
          <div><label>مسدودسازی پروتکل BitTorrent</label>
          <label class="row"><input type="checkbox" id="routeBlockTorrent" style="width:auto"> فعال باشد</label>
          <span class="muted">نیازمند روشن بودن Sniffing روی اینباند است.</span></div>
          <div><label>مسدود کردن IPها (Block IPs)</label><input id="routeBlockIps" class="ltr" placeholder="geoip:private, geoip:ir, 10.0.0.0/8">
          <span class="muted">با ویرگول جدا کنید؛ برای کشور از geoip:ir و مانند آن استفاده کنید.</span></div>
          <div class="wide"><label>مسدود کردن دامنه‌ها (Block Domains)</label><input id="routeBlockDomains" class="ltr" placeholder="geosite:category-ads-all, example.com"></div>
          <div class="wide row">
            <button type="button" class="small" onclick="routePreset('routeBlockIps','geoip:private')">IPهای خصوصی</button>
            <button type="button" class="small" onclick="routePreset('routeBlockDomains','geosite:category-ads-all')">تبلیغات</button>
            <button type="button" class="small" onclick="routePreset('routeDirectDomains','geosite:ir')">دامنه‌های ایران مستقیم</button>
            <button type="button" class="small" onclick="routePreset('routeDirectIps','geoip:ir')">IP ایران مستقیم</button>
          </div>
        </div></div>
        <div class="nodeGroup"><h3>🏠 مسیر مستقیم</h3><div class="form">
          <div><label>IPهای مستقیم (Direct IPs)</label><input id="routeDirectIps" class="ltr" placeholder="geoip:ir, 192.168.0.0/16">
          <span class="muted">این مقصدها بدون عبور از خروجی دیگر، مستقیم از سرور می‌روند.</span></div>
          <div><label>دامنه‌های مستقیم (Direct Domains)</label><input id="routeDirectDomains" class="ltr" placeholder="geosite:ir, example.ir"></div>
        </div></div>
      </div>
      <div class="row" style="margin-top:14px"><button class="primary" onclick="saveRoutingBasic()">ذخیره مسیریابی پایه</button>
      <span id="routeBasicResult" class="muted"></span></div>
    </div>
    <div id="routePaneRules" class="hidden">
      <div class="nodeGroup"><h3>📜 قانون تازه</h3><div class="form">
        <div><label>نام قانون (Rule Tag)</label><input id="ruleTag" class="ltr" placeholder="ads-block"></div>
        <div><label>خروجی / Balancer</label><select id="ruleOutbound"></select></div>
        <div><label>دامنه‌ها</label><input id="ruleDomains" class="ltr" placeholder="geosite:google, youtube.com"></div>
        <div><label>IPها</label><input id="ruleIps" class="ltr" placeholder="geoip:us, 8.8.8.0/24"></div>
        <div><label>پورت مقصد</label><input id="rulePort" class="ltr" placeholder="443 یا 1000-2000"></div>
        <div><label>شبکه</label><select id="ruleNetwork"><option value="">هر دو</option><option>tcp</option><option>udp</option><option value="tcp,udp">tcp,udp</option></select></div>
        <div><label>پروتکل شناسایی‌شده</label><input id="ruleProtocol" class="ltr" placeholder="bittorrent, tls, http"></div>
        <div><label>اینباندها (Tag)</label><input id="ruleInbounds" class="ltr" placeholder="inbound-443"></div>
        <div><label>کاربرها (User)</label><input id="ruleUsers" class="ltr" placeholder="alice, bob"></div>
      </div>
      <div class="row" style="margin-top:10px"><button class="primary" id="ruleAddBtn" onclick="addRouteRule()">افزودن قانون</button>
      <button type="button" class="hidden" id="ruleCancelBtn" onclick="resetRuleForm()">لغو ویرایش</button></div></div>
      <div id="routeRuleList" class="nodeCards" style="margin-top:14px"></div>
      <div class="row" style="margin-top:14px"><button class="primary" onclick="saveRoutingRules()">ذخیره قوانین</button>
      <span class="muted">ترتیب لیست همان ترتیب اجراست؛ با ↑ و ↓ جابه‌جا کنید.</span></div>
      <details style="margin-top:16px"><summary>پیشرفته: Routing JSON خام (شامل Balancerها)</summary>
      <label>Routing JSON</label><textarea id="routingJson"></textarea>
      <div class="row"><button onclick="saveRouting()">ذخیره JSON خام</button>
      <span class="muted">ذخیره JSON خام قوانین ساخته‌شده از مسیریابی پایه را جایگزین می‌کند.</span></div></details>
    </div>
    <div id="routePaneBalancers" class="hidden">
      <div class="nodeGroup"><h3>⚖️ توزیع بار (Balancer)</h3>
      <p class="muted">یک بالانسر ترافیک را بین چند خروجی پخش می‌کند؛ در قوانین مسیریابی و خروجی پیش‌فرض مثل یک خروجی انتخاب می‌شود.</p>
      <div class="form">
        <div><label>تگ (Tag) *</label><input id="balancerTag" class="ltr" placeholder="تگ منحصربه‌فرد بالانسر">
        <input type="hidden" id="balancerOriginalTag"></div>
        <div><label>استراتژی (Strategy)</label><select id="balancerStrategy">
          <option value="random">Random — تصادفی</option>
          <option value="roundRobin">Round Robin — نوبتی</option>
          <option value="leastPing">Least Ping — کمترین پینگ</option>
          <option value="leastLoad">Least Load — کمترین بار</option></select></div>
        <div class="wide"><label>انتخاب‌گر (Selector) *</label>
          <div id="balancerSelector" class="row"></div>
          <input id="balancerSelectorPrefix" class="ltr" placeholder="پیشوند تگ خروجی‌ها، با ویرگول — مثل de- , nl-" style="margin-top:8px">
          <span class="muted">خروجی‌ها را تیک بزنید یا پیشوند تگ بنویسید؛ هر خروجی‌ای که تگش با آن پیشوند شروع شود عضو بالانسر است.</span></div>
        <div><label>Fallback</label><select id="balancerFallback"></select>
        <span class="muted">اگر هیچ عضوی در دسترس نبود، ترافیک به این خروجی یا بالانسر پشتیبان می‌رود.</span></div>
      </div>
      <div class="row" style="margin-top:10px">
        <button class="primary" id="balancerSaveBtn" onclick="saveBalancer()">ایجاد بالانسر</button>
        <button type="button" class="hidden" id="balancerCancelBtn" onclick="resetBalancerForm()">بستن ویرایش</button>
        <span id="balancerResult" class="muted"></span></div></div>
      <div id="balancerList" class="nodeCards" style="margin-top:14px"></div>
    </div>
    <div id="routePaneTest" class="hidden">
      <div class="nodeGroup"><h3>🎯 این مقصد از کجا می‌رود؟</h3><div class="form">
        <div><label>دامنه مقصد</label><input id="routeTestDomain" class="ltr" placeholder="www.youtube.com"></div>
        <div><label>IP مقصد</label><input id="routeTestIp" class="ltr" placeholder="8.8.8.8"></div>
        <div><label>پورت</label><input id="routeTestPort" type="number" min="0" max="65535" placeholder="443"></div>
        <div><label>شبکه</label><select id="routeTestNetwork"><option value="">نامشخص</option><option>tcp</option><option>udp</option></select></div>
        <div><label>پروتکل شناسایی‌شده</label><input id="routeTestProtocol" class="ltr" placeholder="tls / bittorrent"></div>
        <div><label>Tag اینباند</label><input id="routeTestInbound" class="ltr" placeholder="inbound-443"></div>
        <div><label>کاربر</label><input id="routeTestUser" class="ltr" placeholder="alice"></div>
      </div>
      <div class="row" style="margin-top:10px"><button class="primary" onclick="testRouting()">آزمایش مسیر</button></div>
      <pre id="routeTestResult" class="hidden"></pre>
      <p class="muted">دسته‌های GeoSite/GeoIP کشورها بدون فایل Geo قابل بررسی آفلاین نیستند و در نتیجه با عنوان «احتمالی» گزارش می‌شوند.</p></div>
    </div>
  </div>
  <div class="card"><h2>قالب کانفیگ Xray (Template)</h2>
    <p class="muted">log / dns / routing / outbounds / policy / observatory / reverse / fakedns — اینباندهای تولیدشده همیشه حفظ می‌شوند.</p>
    <textarea id="templateJson" style="min-height:180px"></textarea>
    <div class="row"><button class="primary" onclick="saveTemplate()">ذخیره قالب</button>
    <button onclick="loadXrayConfig()">نمایش کانفیگ تولیدشده</button></div>
    <pre id="xrayConfigPre" class="hidden"></pre>
  </div>
</section>

<section id="tab-logs" class="hidden">
  <div class="card"><h2>لاگ‌ها</h2>
    <div class="row">
      <select id="logKind" style="width:auto"><option value="panel">پنل</option>
      <option value="access">Access Xray</option><option value="error">Error Xray</option></select>
      <button onclick="loadLogs()">بارگذاری</button>
      <label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="logAuto" style="width:auto"> به‌روزرسانی خودکار</label>
    </div>
    <pre id="logPre">…</pre>
  </div>
</section>

<section id="tab-nodes" class="hidden">
  <div class="card">
    <div class="nodeHero">
      <div><h2>گره‌های تیزرو</h2>
      <p class="muted">سرورهای دیگر تیزرو‌پنل را به این مرکز وصل کنید؛ هر گره تیزرو خودش را دارد و از همین‌جا پایش می‌شود.</p></div>
      <div class="nodeOrbit" aria-hidden="true"></div>
    </div>
    <div class="nodeStats" id="nodeStats"></div>
    <form id="nodeForm">
      <input type="hidden" id="nodeId">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🛰 هویت گره</h3><div class="form">
          <div><label>نام گره</label><input id="nodeName" placeholder="مثلاً گره فرانکفورت"></div>
          <div><label>برچسب / توضیح</label><input id="nodeRemark" placeholder="مسیر اصلی اروپا"></div>
          <label class="nodeSwitch wide"><span>گره فعال باشد</span><input id="nodeEnable" type="checkbox" checked></label>
        </div></div>
        <div class="nodeGroup"><h3>🧭 مسیر دسترسی</h3><div class="form">
          <div><label>پروتکل دسترسی</label><select id="nodeScheme"><option value="https">HTTPS</option><option value="http">HTTP</option></select></div>
          <div><label>نشانی میزبان</label><input id="nodeAddress" class="ltr" placeholder="panel.example.com" required></div>
          <div><label>درگاه پنل</label><input id="nodePort" class="ltr" type="number" min="1" max="65535" value="2087"></div>
          <div><label>مسیر پایه پنل</label><input id="nodeBasePath" class="ltr" value="/" placeholder="/"></div>
          <label class="nodeSwitch wide"><span>اجازه نشانی خصوصی / داخلی</span><input id="nodeAllowPrivate" type="checkbox"></label>
        </div></div>
        <div class="nodeGroup"><h3>🔐 اعتماد و همگام‌سازی</h3><div class="form">
          <div><label>بررسی گواهی TLS</label><select id="nodeTlsVerify"><option value="verify">بررسی کامل گواهی</option><option value="skip">بدون بررسی گواهی</option></select></div>
          <div><label>کلید دسترسی API</label><div class="row" style="flex-wrap:nowrap"><input id="nodeToken" class="ltr" type="password" autocomplete="off" placeholder="توکن پنل گره"><button type="button" class="small" onclick="toggleNodeToken()">نمایش</button></div></div>
          <div><label>مسیر خروجی اتصال</label><select id="nodeOutbound"><option value="direct">اتصال مستقیم</option></select></div>
          <div><label>دریافت اینباندهای گره</label><select id="nodeInboundImport"><option value="all">همه اینباندها</option><option value="none">دریافت نشود</option></select></div>
        </div></div>
      </div>
      <div class="row" style="margin-top:16px">
        <button class="primary" id="nodeSaveBtn">افزودن گره به تیزرو</button>
        <button type="button" onclick="testNodeForm()">📡 آزمون اتصال</button>
        <button type="button" class="hidden" id="nodeCancelBtn" onclick="resetNodeForm()">لغو ویرایش</button>
        <span id="nodeTestResult" class="muted"></span>
      </div>
    </form>
  </div>
  <div class="card"><div class="row" style="justify-content:space-between">
    <h2>گره‌های متصل</h2>
    <span><button onclick="checkAllNodes()">بررسی همه گره‌ها</button>
    <span id="nodeCheckResult" class="muted"></span></span></div>
    <div class="nodeCards" id="nodeCards"></div>
  </div>
</section>


<section id="tab-hosts" class="hidden">
  <div class="card">
    <div class="nodeHero">
      <div><h2>🏠 پل‌های اتصال تیزرو</h2>
      <p class="muted">برای یک یا چند اینباند، نشانی جایگزین CDN یا دامنه دیگر بسازید؛ هر پل در اشتراک کاربر به‌صورت کانفیگ جدا می‌آید.</p></div>
      <div class="nodeOrbit" aria-hidden="true"></div>
    </div>
    <div class="nodeStats" id="hostStats"></div>
    <form id="hostForm">
      <input type="hidden" id="hostId">
      <div class="hostTabs" role="tablist" aria-label="بخش‌های هاست">
        <button type="button" data-hosttab="basic" class="active" onclick="hostTab('basic')">🧩 پایه<br><small>Basic</small></button>
        <button type="button" data-hosttab="security" onclick="hostTab('security')">🛡 امنیت<br><small>Security</small></button>
        <button type="button" data-hosttab="advanced" onclick="hostTab('advanced')">🧪 پیشرفته<br><small>Advanced</small></button>
        <button type="button" data-hosttab="clash" onclick="hostTab('clash')">🌊 کلش<br><small>Clash (mihomo)</small></button>
      </div>
      <div class="hostPane" data-hostpane="basic"><div class="form">
        <div><label>نام نمایشی (Remark) *</label><input id="hostRemark" required placeholder="مثلاً CDN آلمان"></div>
        <div><label>توضیح (Description)</label><input id="hostDescription" placeholder="مسیر پشتیبان اروپا"></div>
        <div><label>اینباندها (Inbounds) *</label><select id="hostInbounds" multiple required></select><span class="muted">چند اینباند را با Ctrl یا لمس انتخاب کنید.</span></div>
        <div><label>نشانی‌ها (Address)</label><input id="hostAddress" class="ltr" placeholder="cdn.example.com, cdn2.example.com:443"><span class="muted">چند نشانی با ویرگول؛ پورت جدا هم می‌شود.</span></div>
        <div><label>پورت (Port، ۰=پورت اینباند)</label><input id="hostPort" type="number" min="0" max="65535" value="0"></div>
        <div><label>برچسب‌ها (Tags)</label><input id="hostTags" placeholder="cdn, اروپا, پشتیبان"></div>
        <div><label>گره‌ها (Nodes)</label><select id="hostNodes" multiple></select><span class="muted">اگر نشانی خالی باشد، نشانی گره‌های انتخابی استفاده می‌شود.</span></div>
        <label class="nodeSwitch"><span>هاست فعال باشد (Enable)</span><input id="hostEnable" type="checkbox" checked></label>
      </div></div>
      <div class="hostPane hidden" data-hostpane="security"><div class="form">
        <div><label>امنیت جایگزین (Security)</label><select id="hostSecurity"><option value="">مثل اینباند</option><option value="none">بدون امنیت</option><option value="tls">TLS</option><option value="reality">Reality</option></select></div>
        <div><label>SNI</label><input id="hostSni" class="ltr" placeholder="cdn.example.com"></div>
        <div><label>ALPN</label><input id="hostAlpn" class="ltr" placeholder="h2,http/1.1"></div>
        <div><label>اثر انگشت TLS (Fingerprint)</label><select id="hostFingerprint"><option value="">مثل اینباند / Chrome</option><option>chrome</option><option>firefox</option><option>safari</option><option>ios</option><option>android</option><option>edge</option><option>random</option></select></div>
        <label class="nodeSwitch"><span>پذیرش گواهی نامعتبر (Allow insecure)</span><input id="hostAllowInsecure" type="checkbox"></label>
        <p class="muted wide">این تنظیم‌ها فقط روی لینک همین هاست اعمال می‌شوند و اینباند اصلی دست نمی‌خورد.</p>
      </div></div>
      <div class="hostPane hidden" data-hostpane="advanced"><div class="form">
        <div><label>مسیر جایگزین (Path)</label><input id="hostPath" class="ltr" placeholder="/ws"></div>
        <div><label>هدر Host / Authority</label><input id="hostHeader" class="ltr" placeholder="cdn.example.com"></div>
        <div><label>نام سرویس gRPC</label><input id="hostService" class="ltr" placeholder="grpc"></div>
        <div><label>انتقال جایگزین (Network)</label><select id="hostNetwork"><option value="">مثل اینباند</option><option>tcp</option><option>ws</option><option>grpc</option><option>httpupgrade</option><option>xhttp</option><option>mkcp</option></select></div>
        <div><label>Flow جایگزین</label><select id="hostFlow"><option value="">مثل کلاینت</option><option value="xtls-rprx-vision">xtls-rprx-vision</option><option value="xtls-rprx-vision-udp443">xtls-rprx-vision-udp443</option></select></div>
        <p class="muted wide">Path و Host و Network و Flow در لینک‌های plain/JSON/Clash/sing-box همین هاست جایگزین می‌شوند.</p>
      </div></div>
      <div class="hostPane hidden" data-hostpane="clash"><div class="form">
        <label class="nodeSwitch"><span>UDP در Clash فعال باشد</span><input id="hostClashUdp" type="checkbox" checked></label>
        <label class="nodeSwitch"><span>ردکردن بررسی گواهی (skip-cert-verify)</span><input id="hostClashSkip" type="checkbox"></label>
        <div><label>اثر انگشت Clash</label><select id="hostClashFingerprint"><option value="">پیش‌فرض</option><option>chrome</option><option>firefox</option><option>safari</option><option>ios</option><option>android</option><option>edge</option><option>random</option></select></div>
        <div class="wide"><label>گزینه‌های اضافی Clash (JSON)</label><textarea id="hostClashExtra" placeholder='{"dialer-proxy":"PROXY"}'></textarea><span class="muted">فقط در خروجی Clash/mihomo همین هاست اضافه می‌شود؛ نام، سرور، پورت و اعتبارها قابل بازنویسی نیستند.</span></div>
      </div></div>
      <div class="row" style="margin-top:16px">
        <button class="primary" id="hostSaveBtn">افزودن هاست</button>
        <button type="button" class="hidden" id="hostCancelBtn" onclick="resetHostForm()">لغو ویرایش</button>
      </div>
    </form>
  </div>
  <div class="card"><h2>هاست‌های ساخته‌شده</h2><div class="nodeCards" id="hostCards"></div></div>
</section>

<section id="tab-advanced" class="hidden">
  <div class="card"><h2>عیب‌یابی خودکار (Doctor)</h2>
    <div class="row"><button class="primary" onclick="loadDoctor()">اجرای عیب‌یابی</button>
    <span id="doctorScore" class="muted"></span></div>
    <div id="doctorList" style="margin-top:10px"></div>
  </div>
  <div class="card"><h2>تحلیل مصرف و پیش‌بینی اتمام حجم</h2>
    <div class="row"><button class="primary" onclick="loadAnalytics()">بارگذاری تحلیل</button>
    <span id="analyticsSummary" class="muted"></span></div>
    <div style="overflow:auto"><table id="forecastTable"></table></div>
    <div id="topClients" class="muted" style="margin-top:10px"></div>
  </div>
  <div class="card"><h2>قالب‌های آماده اینباند (یک‌کلیکی)</h2>
    <div class="form">
      <div><label>پورت (خالی=تصادفی آزاد)</label><input id="presetPort" type="number" min="1" max="65535"></div>
      <div><label>دامنه/Host (برای TLS)</label><input id="presetHost" class="ltr"></div>
      <div><label>مسیر گواهی TLS</label><input id="presetCert" class="ltr"></div>
      <div><label>مسیر کلید TLS</label><input id="presetKey" class="ltr"></div>
    </div>
    <div id="presetList" class="grid" style="margin-top:14px"></div>
  </div>
  <div class="card"><h2>قالب کاربر (پلن آماده)</h2>
    <form id="templateForm" class="form">
      <div><label>نام قالب</label><input id="tplName" required placeholder="مثلاً ۵۰ گیگ یک‌ماهه"></div>
      <div><label>حجم (GB)</label><input id="tplGb" type="number" step="0.1" min="0" value="50"></div>
      <div><label>مدت (روز)</label><input id="tplDays" type="number" value="30"></div>
      <div><label>محدودیت IP</label><input id="tplLimitIp" type="number" min="0" value="0"></div>
      <div><label>Flow</label><select id="tplFlow"><option value="">بدون Flow</option>
        <option>xtls-rprx-vision</option><option>xtls-rprx-vision-udp443</option></select></div>
      <div><label>ریست دوره‌ای (روز)</label><input id="tplResetDays" type="number" min="0" value="0"></div>
      <div><label>&nbsp;</label><button class="primary">ساخت قالب</button></div>
    </form>
    <div class="form" style="margin-top:14px">
      <div><label>اینباند مقصد برای اعمال قالب</label><select id="tplInbound"></select></div>
      <div><label>نام کاربر جدید</label><input id="tplClientName"></div>
    </div>
    <div id="templateList" style="margin-top:10px"></div>
  </div>
  <div class="card"><h2>بکاپ خودکار و هشدارها</h2>
    <p class="muted">بازه بکاپ و آستانه هشدارها در تنظیمات تعیین می‌شود؛ اگر توکن ربات تلگرام و Chat ID در تنظیمات ← اعلان‌ها وارد شده باشد، فایل بکاپ خودکار با همان ربات برایتان ارسال می‌شود.</p>
    <div class="row">
      <button onclick="runAutomation(false)">اجرای بررسی هشدارها</button>
      <button class="primary" onclick="runAutomation(true)">بکاپ همین حالا</button>
      <span id="automationResult" class="muted"></span>
    </div>
    <div id="backupList" style="margin-top:10px"></div>
  </div>
  <div class="card"><h2>ورود دومرحله‌ای مدیر (2FA / TOTP)</h2>
    <p class="muted" id="totpState">…</p>
    <div class="row"><button onclick="totpSetup()">شروع فعال‌سازی</button></div>
    <p class="muted">کلید مخفی: <code id="totpSecret"></code></p>
    <div class="form">
      <div><label>کد ۶ رقمی اپ Authenticator</label><input id="totpCode" inputmode="numeric"></div>
      <div><label>&nbsp;</label><button class="primary" onclick="totpEnable()">فعال‌کردن 2FA</button></div>
      <div><label>رمز مدیر (برای غیرفعال‌کردن)</label><input id="totpPass" type="password"></div>
      <div><label>&nbsp;</label><button class="danger" onclick="totpDisable()">غیرفعال‌کردن 2FA</button></div>
    </div>
  </div>
  <div class="card"><h2>ورودی/خروجی CSV کاربران</h2>
    <div class="row"><a class="btn" href="__TIZROPANEL_BASE__/api/clients/export.csv">دانلود CSV کاربران</a></div>
    <label style="margin-top:12px">متن CSV برای ورود (ستون‌ها: name,inbound_id,quota_gb,days,limit_ip,flow,comment,sub_id)</label>
    <textarea id="csvText" placeholder="name,inbound_id,quota_gb,days&#10;alice,1,50,30"></textarea>
    <div class="form" style="margin-top:10px">
      <div><label>اینباند پیش‌فرض (اگر در CSV نیست)</label><select id="csvInbound"></select></div>
      <div><label>&nbsp;</label><button class="primary" onclick="importCsv()">ورود کاربران از CSV</button></div>
    </div>
    <div id="csvResult" class="muted"></div>
  </div>
  <div class="card"><h2>گزارش حسابرسی مدیر (Audit)</h2>
    <div class="row"><button onclick="loadAudit()">بارگذاری</button></div>
    <div style="overflow:auto"><table id="auditTable"></table></div>
  </div>
  <div class="card"><h2>آخرین دسترسی‌ها به لینک اشتراک</h2>
    <div class="row"><button onclick="loadSubAccess()">بارگذاری</button></div>
    <div style="overflow:auto"><table id="subAccessTable"></table></div>
  </div>
</section>

<section id="tab-settings" class="hidden">
  <div class="card cmdDeck">
    <div class="nodeHero">
      <div><h2>🎛 مرکز فرمان تیزرو</h2>
      <p class="muted">تنظیمات پنل در بخش‌های جدا: عمومی، اعلان، گواهی، ترافیک خارجی، زمان و LDAP. تغییر نشانی/پورت/مسیر/گواهی بعد از ری‌استارت پنل اعمال می‌شود.</p></div>
      <div class="nodeOrbit" aria-hidden="true"></div>
    </div>
    <div class="row" style="justify-content:space-between;margin:12px 0">
      <div class="row"><button class="primary" onclick="saveSettings()">💾 ذخیره همه تنظیمات</button>
      <button class="danger" onclick="restartPanel()">↻ ری‌استارت پنل</button></div>
      <span id="settingsRestartState" class="badge on">همه‌چیز اعمال شده</span>
    </div>
    <div class="cmdTabs" role="tablist" aria-label="بخش‌های تنظیمات">
      <button data-cmdtab="general" class="active" onclick="cmdTab('general')">⚙️ عمومی <small>General</small></button>
      <button data-cmdtab="notifications" onclick="cmdTab('notifications')">🔔 اعلان‌ها <small>Notifications</small></button>
      <button data-cmdtab="certificates" onclick="cmdTab('certificates')">🛡 گواهی‌ها <small>Certificates</small></button>
      <button data-cmdtab="external" onclick="cmdTab('external')">🌍 ترافیک خارجی <small>External Traffic</small></button>
      <button data-cmdtab="datetime" onclick="cmdTab('datetime')">🕒 تاریخ و زمان <small>Date and Time</small></button>
      <button data-cmdtab="ldap" onclick="cmdTab('ldap')">🗂 LDAP</button>
    </div>

    <div data-cmdpane="general" class="cmdPane">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🛰 نشانی ورود پنل</h3><div class="form">
          <div><label>Listen IP</label><input data-setting="panel_listen_ip" class="ltr" placeholder="0.0.0.0"></div>
          <div><label>Listen Domain</label><input data-setting="panel_listen_domain" class="ltr" placeholder="panel.example.com"></div>
          <div><label>Listen Port</label><input data-setting="panel_listen_port" type="number" min="1" max="65535"></div>
          <div><label>URI Path</label><input data-setting="panel_uri_path" class="ltr" placeholder="/"></div>
          <div class="wide"><span class="muted">آدرس فعلی مؤثر: </span><code id="effectivePanelUrl"></code></div>
        </div></div>
        <div class="nodeGroup"><h3>🔐 نشست و IP عمومی</h3><div class="form">
          <div><label>Session Duration (دقیقه)</label><input data-setting="session_duration_minutes" type="number" min="5" max="43200"></div>
          <div><label>Public IP Refresh (دقیقه، ۰=خاموش)</label><input data-setting="public_ip_refresh_minutes" type="number" min="0" max="1440"></div>
          <div><label>Detect Public IPv6</label><select data-setting="detect_public_ipv6"><option value="1">روشن</option><option value="0">خاموش</option></select></div>
          <div><label>Public IPv4 Override</label><input data-setting="public_ipv4_override" class="ltr"></div>
          <div><label>Public IPv6 Override</label><input data-setting="public_ipv6_override" class="ltr"></div>
          <div><label>IP عمومی شناسایی‌شده</label><input id="detectedPublicIp" class="ltr" readonly></div>
          <div class="wide row"><button onclick="refreshPublicIp()">شناسایی دوباره IP عمومی</button><span id="publicIpResult" class="muted"></span></div>
        </div></div>
        <div class="nodeGroup"><h3>🧭 پروکسی و محدودیت IP</h3><div class="form">
          <div class="wide"><label>Trusted Proxy CIDRs</label><textarea data-setting="trusted_proxy_cidrs" style="min-height:58px" placeholder="127.0.0.1/32, ::1/128"></textarea></div>
          <div class="wide"><label>IP Limit Allowlist</label><textarea data-setting="ip_limit_allowlist" style="min-height:58px" placeholder="203.0.113.0/24"></textarea></div>
          <div><label>اقدام محدودیت IP</label><select data-setting="ip_limit_action"><option value="log">فقط ثبت لاگ</option><option value="disable">غیرفعال‌کردن کاربر</option><option value="fail2ban">بن با Fail2ban</option></select></div>
          <div class="wide"><label>Reality Scan Candidates</label><textarea data-setting="reality_scan_candidates" style="min-height:72px"></textarea></div>
        </div></div>
        <div class="nodeGroup"><h3>📡 اشتراک و هسته</h3><div class="form">
          <div><label>هاست عمومی اشتراک</label><input data-setting="public_host" class="ltr"></div>
          <div><label>عنوان پنل</label><input data-setting="panel_title"></div>
          <div><label>عنوان اشتراک</label><input data-setting="sub_title"></div>
          <div><label>بازه به‌روزرسانی اشتراک (ساعت)</label><input data-setting="sub_update_interval" type="number" min="1"></div>
          <div><label>لینک پشتیبانی اشتراک</label><input data-setting="sub_support_url" class="ltr"></div>
          <div><label>اطلاعیه اشتراک</label><input data-setting="sub_announce"></div>
          <div><label>اشتراک فعال</label><select data-setting="sub_enable"><option value="1">بله</option><option value="0">نه</option></select></div>
          <div><label>روز ریست ماهانه ترافیک</label><input data-setting="traffic_reset_day" type="number" min="0" max="31"></div>
          <div><label>سطح لاگ Xray</label><select data-setting="log_level"><option>debug</option><option>info</option><option>warning</option><option>error</option><option>none</option></select></div>
          <div><label>مسیر Access Log</label><input data-setting="access_log" class="ltr"></div>
          <div><label>مسیر Error Log</label><input data-setting="error_log" class="ltr"></div>
        </div></div>
      </div>
    </div>

    <div data-cmdpane="notifications" class="cmdPane hidden">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🔔 قانون اعلان‌ها</h3><div class="form">
          <div><label>اعلان‌ها</label><select data-setting="notify_enabled"><option value="1">روشن</option><option value="0">خاموش</option></select></div>
          <div class="wide"><label>رویدادها (login, expiry, usage, disk, backup, certificate, external_traffic, system)</label><input data-setting="notify_events" class="ltr"></div>
          <div><label>هشدار انقضا (روز)</label><input data-setting="alert_expiry_days" type="number" min="0"></div>
          <div><label>هشدار مصرف (٪)</label><input data-setting="alert_usage_percent" type="number" min="0" max="100"></div>
          <div><label>هشدار دیسک (٪)</label><input data-setting="alert_disk_percent" type="number" min="0" max="100"></div>
          <div><label>بکاپ خودکار (ساعت)</label><input data-setting="auto_backup_hours" type="number" min="0"></div>
          <div><label>نگه‌داری بکاپ</label><input data-setting="auto_backup_keep" type="number" min="1"></div>
        </div></div>
        <div class="nodeGroup"><h3>✈️ تلگرام و دیسکورد</h3><div class="form">
          <div><label>اعلان تلگرام</label><select data-setting="tg_notify"><option value="0">خاموش</option><option value="1">روشن</option></select></div>
          <div><label>توکن ربات تلگرام <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="tg_bot_token" class="ltr" type="password"></div>
          <div><label>Chat ID</label><input data-setting="tg_chat_id" class="ltr"></div>
          <div><label>Parse Mode</label><select data-setting="notify_parse_mode"><option value="">متن ساده</option><option>HTML</option><option>MarkdownV2</option></select></div>
          <div class="wide"><label>Discord Webhook <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="discord_webhook" class="ltr" type="password" autocomplete="new-password"></div>
          <div><label>نام نمایشی دیسکورد</label><input data-setting="discord_username"></div>
          <div><label>Avatar URL</label><input data-setting="discord_avatar_url" class="ltr"></div>
        </div></div>
        <div class="nodeGroup"><h3>🌐 Webhook</h3><div class="form">
          <div class="wide"><label>Webhook عمومی هشدارها <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="webhook_url" class="ltr" type="password" autocomplete="new-password" placeholder="https://…"></div>
          <div class="wide"><label>Webhook Secret <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="webhook_secret" class="ltr" type="password" autocomplete="new-password"></div>
        </div></div>
        <div class="nodeGroup"><h3>✉️ ایمیل SMTP</h3><div class="form">
          <div><label>اعلان ایمیلی</label><select data-setting="email_notify_enabled"><option value="0">خاموش</option><option value="1">روشن</option></select></div>
          <div><label>SMTP Host</label><input data-setting="smtp_host" class="ltr"></div>
          <div><label>SMTP Port</label><input data-setting="smtp_port" type="number" min="1" max="65535"></div>
          <div><label>امنیت</label><select data-setting="smtp_tls"><option value="starttls">STARTTLS</option><option value="ssl">SSL/TLS</option><option value="none">بدون TLS</option></select></div>
          <div><label>نام کاربری</label><input data-setting="smtp_username" class="ltr"></div>
          <div><label>رمز SMTP <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="smtp_password" class="ltr" type="password" autocomplete="new-password"></div>
          <div><label>From</label><input data-setting="smtp_from" class="ltr"></div>
          <div><label>To</label><input data-setting="smtp_to" class="ltr"></div>
        </div></div>
      </div>
      <div class="row" style="margin-top:14px"><button onclick="notifyTest()">ارسال پیام تست</button><span id="notifyResult" class="muted"></span></div>
    </div>

    <div data-cmdpane="certificates" class="cmdPane hidden">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🛡 HTTPS خود پنل</h3><div class="form">
          <div><label>SSL پنل</label><select data-setting="panel_ssl_enabled"><option value="0">خاموش (HTTP)</option><option value="1">روشن (HTTPS)</option></select></div>
          <div><label>دامنه گواهی</label><input data-setting="panel_cert_domain" class="ltr" placeholder="panel.example.com"></div>
          <div class="wide"><label>مسیر گواهی (fullchain.pem)</label><input data-setting="panel_cert_path" class="ltr"></div>
          <div class="wide"><label>مسیر کلید خصوصی (privkey.pem)</label><input data-setting="panel_key_path" class="ltr"></div>
          <div><label>حداقل TLS</label><select data-setting="panel_tls_min_version"><option>1.2</option><option>1.3</option></select></div>
          <div><label>HSTS</label><select data-setting="panel_hsts"><option value="0">خاموش</option><option value="1">روشن</option></select></div>
        </div></div>
        <div class="nodeGroup"><h3>✨ صدور و تمدید</h3><div class="form">
          <div><label>ایمیل ACME</label><input data-setting="acme_email" class="ltr" placeholder="admin@example.com"></div>
          <div><label>تمدید خودکار</label><select data-setting="acme_auto_renew"><option value="1">روشن</option><option value="0">خاموش</option></select></div>
          <div><label>هشدار قبل از انقضا (روز)</label><input data-setting="cert_renew_days" type="number" min="1" max="365"></div>
          <div class="wide muted" id="certificateInfo">وضعیت گواهی: …</div>
          <div class="wide row"><button onclick="issuePanelCertificate()">صدور با Let's Encrypt</button>
          <button onclick="selfSignedPanelCertificate()">ساخت خودکار Self-Signed</button></div>
          <div class="wide muted">صدور Let's Encrypt به certbot و اشاره دامنه به همین سرور نیاز دارد. Self-Signed برای تست است و مرورگر هشدار می‌دهد.</div>
        </div></div>
      </div>
    </div>

    <div data-cmdpane="external" class="cmdPane hidden">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🌍 منبع ترافیک بیرونی</h3><div class="form">
          <div><label>فعال</label><select data-setting="external_traffic_enabled"><option value="0">خاموش</option><option value="1">روشن</option></select></div>
          <div><label>نام منبع</label><input data-setting="external_traffic_name" placeholder="مثلاً ترافیک دیتاسنتر"></div>
          <div class="wide"><label>URL JSON</label><input data-setting="external_traffic_url" class="ltr" placeholder="https://provider.example/traffic"></div>
          <div class="wide"><label>Bearer Token <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="external_traffic_token" class="ltr" type="password" autocomplete="new-password"></div>
          <div><label>اجازه نشانی خصوصی</label><select data-setting="external_traffic_allow_private"><option value="0">نه</option><option value="1">بله</option></select></div>
          <div><label>بازه همگام‌سازی (دقیقه)</label><input data-setting="external_traffic_interval_minutes" type="number" min="1"></div>
        </div></div>
        <div class="nodeGroup"><h3>📊 سقف و مقدار فعلی</h3><div class="form">
          <div><label>سقف ماهانه (GB، ۰=نامحدود)</label><input data-setting="external_traffic_quota_gb" type="number" min="0"></div>
          <div><label>روز ریست</label><input data-setting="external_traffic_reset_day" type="number" min="0" max="31"></div>
          <div><label>آپلود فعلی (بایت)</label><input data-setting="external_traffic_up" type="number" min="0"></div>
          <div><label>دانلود فعلی (بایت)</label><input data-setting="external_traffic_down" type="number" min="0"></div>
          <div class="wide muted" id="externalTrafficInfo">آخرین همگام‌سازی: —</div>
          <div class="wide row"><button onclick="syncExternalTraffic()">همگام‌سازی همین حالا</button></div>
          <div class="wide muted">پاسخ JSON می‌تواند <code>{up, down}</code> یا <code>{upload, download}</code> یا <code>{tx, rx}</code> باشد.</div>
        </div></div>
      </div>
    </div>

    <div data-cmdpane="datetime" class="cmdPane hidden">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🕒 منطقه زمانی تیزرو</h3><div class="form">
          <div><label>Timezone</label><input data-setting="panel_timezone" class="ltr" list="tizropanelTimezones" placeholder="Asia/Tehran">
            <datalist id="tizropanelTimezones"><option value="Asia/Tehran"></option><option value="UTC"></option><option value="Europe/Berlin"></option><option value="Europe/London"></option><option value="Asia/Dubai"></option><option value="Asia/Istanbul"></option><option value="Europe/Moscow"></option><option value="America/New_York"></option><option value="America/Los_Angeles"></option></datalist></div>
          <div><label>NTP Server</label><input data-setting="ntp_server" class="ltr"></div>
          <div class="wide muted">زمان فعلی پنل: <b id="panelCurrentTime">…</b></div>
          <div class="wide muted">این منطقه زمانی برای نام بکاپ و نمایش زمان پنل استفاده می‌شود؛ ساعت سیستم‌عامل سرور تغییر نمی‌کند.</div>
        </div></div>
        <div class="nodeGroup"><h3>🗓 قالب نمایش</h3><div class="form">
          <div><label>قالب تاریخ</label><select data-setting="date_format"><option>YYYY/MM/DD</option><option>DD/MM/YYYY</option><option>MM/DD/YYYY</option><option>YYYY-MM-DD</option></select></div>
          <div><label>قالب ساعت</label><select data-setting="time_format"><option value="24h">۲۴ ساعته</option><option value="12h">۱۲ ساعته</option></select></div>
          <div><label>شروع هفته</label><select data-setting="week_start"><option value="saturday">شنبه</option><option value="sunday">یکشنبه</option><option value="monday">دوشنبه</option></select></div>
        </div></div>
      </div>
    </div>

    <div data-cmdpane="ldap" class="cmdPane hidden">
      <div class="nodeGroups">
        <div class="nodeGroup"><h3>🗂 اتصال دایرکتوری</h3><div class="form">
          <div><label>LDAP فعال</label><select data-setting="ldap_enabled"><option value="0">خاموش</option><option value="1">روشن</option></select></div>
          <div><label>Host</label><input data-setting="ldap_host" class="ltr" placeholder="ldap.example.com"></div>
          <div><label>Port</label><input data-setting="ldap_port" type="number" min="1" max="65535"></div>
          <div><label>امنیت</label><select data-setting="ldap_security"><option value="starttls">StartTLS</option><option value="ldaps">LDAPS</option><option value="none">بدون TLS</option></select></div>
          <div><label>بررسی گواهی TLS</label><select data-setting="ldap_verify_tls"><option value="1">روشن</option><option value="0">خاموش</option></select></div>
          <div><label>Timeout (ثانیه)</label><input data-setting="ldap_timeout_seconds" type="number" min="1" max="60"></div>
          <div class="wide"><label>Bind DN</label><input data-setting="ldap_bind_dn" class="ltr" placeholder="cn=reader,dc=example,dc=com"></div>
          <div class="wide"><label>Bind Password <span class="muted">(خالی = حفظ قبلی)</span></label><input data-setting="ldap_bind_password" class="ltr" type="password" autocomplete="new-password"></div>
        </div></div>
        <div class="nodeGroup"><h3>👤 جستجوی مدیر</h3><div class="form">
          <div class="wide"><label>Base DN</label><input data-setting="ldap_base_dn" class="ltr" placeholder="ou=people,dc=example,dc=com"></div>
          <div class="wide"><label>User Filter</label><input data-setting="ldap_user_filter" class="ltr" placeholder="(uid={username})"></div>
          <div><label>Username Attribute</label><input data-setting="ldap_username_attribute" class="ltr"></div>
          <div class="wide"><label>Admin Group DN</label><input data-setting="ldap_admin_group_dn" class="ltr" placeholder="cn=admins,ou=groups,dc=example,dc=com"></div>
          <div><label>Group Member Attribute</label><input data-setting="ldap_group_member_attribute" class="ltr"></div>
          <div><label>ورود محلی جایگزین</label><select data-setting="ldap_allow_local_fallback"><option value="1">مجاز</option><option value="0">غیرمجاز هنگام خطای LDAP</option></select></div>
          <div class="wide row"><button onclick="testLdap()">آزمون اتصال LDAP</button><span id="ldapResult" class="muted"></span></div>
          <div class="wide muted">کاربر LDAP بعد از احراز موفق، با همان نشست مدیر وارد می‌شود. اگر Admin Group DN خالی باشد، هر کاربر یافت‌شده اجازه ورود دارد؛ برای امنیت آن را تنظیم کنید.</div>
        </div></div>
      </div>
    </div>
  </div>
<div class="card"><h2>توکن‌های API</h2>
    <div class="row"><button onclick="regenToken()">ساخت توکن اصلی جدید</button>
      <span id="tokenState" class="muted"></span></div>
    <p class="muted">توکن جدید فقط یک بار نمایش داده می‌شود: <code id="newToken"></code></p>
    <h3>توکن محدود (Scoped)</h3>
    <div class="form">
      <div><label>نام</label><input id="tokName"></div>
      <div><label>دسترسی</label><select id="tokScopes"><option value="read">فقط خواندن</option>
      <option value="read,write">خواندن و نوشتن</option><option value="read,write,admin">مدیر</option></select></div>
      <div><label>انقضا (روز، ۰=بدون)</label><input id="tokDays" type="number" min="0" value="0"></div>
      <div><label>&nbsp;</label><button onclick="createToken()">ساخت توکن</button></div>
    </div>
    <div id="tokenList"></div>
  </div>
  <div class="card"><h2>گروه‌های کاربران</h2>
    <div class="row"><input id="groupName" placeholder="نام گروه" style="flex:1">
    <button onclick="createGroup()">افزودن گروه</button></div>
    <div id="groupList"></div>
  </div>
  <div class="card"><h2>بکاپ، بازیابی، خروجی/ورودی</h2>
    <div class="row">
      <a class="btn" href="__TIZROPANEL_BASE__/api/backup">دانلود بکاپ دیتابیس</a>
      <button onclick="exportJson()">خروجی JSON</button>
      <label class="btn">بازیابی دیتابیس<input type="file" id="restoreFile" class="hidden" onchange="restoreDb(this)"></label>
      <label class="btn">ورودی JSON<input type="file" id="importFile" class="hidden" onchange="importJson(this)"></label>
    </div>
    <pre id="exportPre" class="hidden"></pre>
  </div>
  <div class="card"><h2>تغییر رمز عبور</h2>
    <form id="passForm" class="form">
      <div><label>رمز فعلی</label><input id="curPass" type="password" required></div>
      <div><label>رمز جدید</label><input id="newPass" type="password" required></div>
      <div class="wide"><button class="primary">تغییر رمز</button></div>
    </form>
  </div>
</section>
</main>
</div>
<section id="tab-api" class="hidden">
  <div class="card"><h2>مرجع API</h2>
  <p class="muted">احراز هویت با هدر <code>Authorization: Bearer TOKEN</code>؛ توکن‌های محدود فقط‌خواندن/نوشتن/مدیر با انقضا در تنظیمات ساخته می‌شوند. Ctrl+K جستجوی سریع است.</p>
  <div id="apiDocs">…</div></div>
  <div class="card"><h2>ابزارها</h2><div class="form">
    <div><label>بررسی مقصد Reality (دامنه)</label><input id="toolHost" class="ltr" placeholder="www.microsoft.com"></div>
    <div><label>پورت</label><input id="toolPort" type="number" value="443"></div>
    <div class="row"><button type="button" onclick="realityScan()">اسکن Reality</button>
    <button type="button" onclick="portCheck()">بررسی پورت</button>
    <button type="button" onclick="updateGeo()">به‌روزرسانی GeoIP/GeoSite</button>
    <button type="button" onclick="loadGeo()">دسته‌های Geo</button></div>
    <pre id="toolOut" class="wide"></pre></div></div>
  <div class="card"><h2>خروجی‌های آماده (WARP / NordVPN / PIA)</h2><div class="form">
    <div><label>نوع خروجی</label><select id="obPreset"><option>warp</option><option>nordvpn</option><option>pia</option><option>socks</option><option>http</option></select></div>
    <div><label>Tag</label><input id="obTag" class="ltr"></div>
    <div><label>Endpoint</label><input id="obEndpoint" class="ltr"></div>
    <div><label>کلید خصوصی WireGuard</label><input id="obPriv" class="ltr"></div>
    <div><label>کلید عمومی سرور</label><input id="obPub" class="ltr"></div>
    <div><label>زنجیره خروجی (Chain Tag)</label><input id="obChain" class="ltr"></div>
    <div class="row"><button type="button" class="primary" onclick="addOutboundPreset()">افزودن خروجی</button></div>
  </div><p class="muted">WARP بدون کلید هم ساخته می‌شود؛ NordVPN/PIA کلید و endpoint حساب خودتان را می‌خواهند.</p></div>
</section>
<div id="palette" class="modal hidden"><div class="box" style="text-align:right">
  <h3>جستجوی سریع (Ctrl+K)</h3>
  <input id="paletteInput" placeholder="نام کاربر، اینباند یا بخش…">
  <div id="paletteResult" style="margin-top:12px"></div>
  <div class="row" style="margin-top:12px"><button onclick="closePalette()">بستن</button></div>
</div></div>

<div id="qrModal" class="modal hidden"><div class="box">
  <h2 id="qrTitle">QR</h2><img id="qrImg" alt="QR">
  <p><code id="qrText"></code></p>
  <div class="row" style="justify-content:center">
    <button onclick="copyText(document.getElementById('qrText').textContent)">کپی لینک</button>
    <button onclick="document.getElementById('qrModal').classList.add('hidden')">بستن</button>
  </div>
</div></div>
<div id="alertModal" class="modal hidden"><div class="box" style="text-align:right;max-width:480px">
  <div class="row" style="justify-content:space-between"><h2 style="margin:0">🔔 هشدار انقضا و اتمام حجم</h2>
  <button class="small" onclick="closeAlerts()" aria-label="بستن">×</button></div>
  <div id="alertList" style="margin:8px 0"></div>
  <div class="row"><button onclick="closeAlerts();show('settings')">تنظیم هشدارها</button></div>
</div></div>
<div id="toast"></div>
<script>
let csrf = sessionStorage.getItem('tizropanel_csrf') || '';
let inbounds = [], clients = [], groups = [], nodes = [], hosts = [], settings = {};
let expandedIb = null;
const $ = id => document.getElementById(id);
function toast(msg, err){ const t=$('toast'); t.textContent=msg;
  t.className='show'+(err?' err':''); setTimeout(()=>t.className='',4000); }
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,
  c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function jsArg(s){ return esc(JSON.stringify(String(s==null?'':s))); }
function fmtBytes(n){ if(!n) return '۰'; const u=['B','KB','MB','GB','TB'];
  let i=0; while(n>=1024&&i<4){n/=1024;i++;} return n.toFixed(i?2:0)+' '+u[i]; }
async function api(path, method, body){
  const opt={method:method||'GET',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf}};
  if(body!==undefined) opt.body=JSON.stringify(body);
  const r=await fetch((path.indexOf('/api/')===0?'__TIZROPANEL_BASE__':'')+path,opt); let data={};
  try{ data=await r.json(); }catch(e){}
  if(r.status===401){ showLogin(); throw new Error('نشست منقضی شده؛ دوباره وارد شوید'); }
  if(!r.ok||data.success===false) throw new Error(data.error||('خطا '+r.status));
  return data.data;
}

function toggleMenu(){ const n=$('mainNav'); const open=n.classList.toggle('open');
  $('menuBtn').setAttribute('aria-expanded',open?'true':'false'); }
function closeMenu(){ $('mainNav').classList.remove('open');
  $('menuBtn').setAttribute('aria-expanded','false'); }
document.addEventListener('click',e=>{ const n=$('mainNav');
  if(n.classList.contains('open')&&!n.contains(e.target)&&e.target.id!=='menuBtn') closeMenu(); });
document.addEventListener('keydown',e=>{ if(e.key==='Escape'){ closeMenu(); closeAlerts(); } });
let clientAlerts=[];
async function loadAlerts(){ try{ clientAlerts=await api('/api/server/alerts'); }
  catch(e){ clientAlerts=[]; }
  const b=$('alertCount'); const n=clientAlerts.length;
  b.textContent=n; b.classList.toggle('hidden',!n); }
function openAlerts(){ renderAlerts(); $('alertModal').classList.remove('hidden'); }
function closeAlerts(){ const m=$('alertModal'); if(m) m.classList.add('hidden'); }
function goClient(id){ closeAlerts(); show('clients'); if(typeof editCl==='function') editCl(id); }
function renderAlerts(){
  const groups={}; const order=[];
  clientAlerts.forEach(a=>{ const k=a.client_id==null?'_sys':'c'+a.client_id;
    if(!groups[k]){ groups[k]={name:a.client_name||'سیستم',id:a.client_id,items:[]}; order.push(k); }
    groups[k].items.push(a); });
  $('alertList').innerHTML=order.length?order.map(k=>{ const g=groups[k];
    return '<div class="alertRow"><div class="grow"><b>'+esc(g.name)+'</b><br>'+
      g.items.map(a=>'<span class="alertChip'+(a.severity==='bad'?' bad':'')+'">'+
        esc(a.type==='expiry'?'انقضا':a.type==='usage'?'حجم':'دیسک')+'</span> '+
        '<span class="muted">'+esc(a.text)+'</span>').join('<br>')+'</div>'+
      (g.id!=null?'<button class="small" onclick="goClient('+g.id+')">کلاینت</button>':'')+
      '</div>'; }).join('')
    :'<p class="muted">هشداری نیست ✅</p>'; }
async function restartXray(){ try{ const d=await api('/api/restart-xray','POST',{});
    toast(d&&d.error?('خطا: '+d.error):'Xray ری‌استارت شد',!!(d&&d.error)); refresh();
  }catch(e){ toast(e.message,true); } }
let _logTimer=null;
async function loadLogs(){ try{ const d=await api('/api/server/logs?kind='+
      encodeURIComponent($('logKind').value)+'&lines=200');
    const lines=(d&&d.lines)||[];
    $('logPre').textContent=lines.length?lines.join('\n'):'لاگی نیست';
  }catch(e){ $('logPre').textContent='خطا: '+e.message; }
  clearTimeout(_logTimer);
  if($('logAuto')&&$('logAuto').checked&&!$('tab-logs').classList.contains('hidden'))
    _logTimer=setTimeout(loadLogs,5000); }

function showLogin(){ $('app').classList.add('hidden'); $('login').classList.remove('hidden'); }
function showApp(){ $('login').classList.add('hidden'); $('app').classList.remove('hidden'); refresh(); }
function show(tab){ closeMenu(); ['dash','inbounds','clients','xray','logs','nodes','hosts','advanced','settings','api'].forEach(t=>
  $('tab-'+t).classList.toggle('hidden',t!==tab));
  document.querySelectorAll('#mainNav button[data-tab]').forEach(b=>
    b.classList.toggle('active',b.dataset.tab===tab));
  if(tab==='xray') loadXrayTab(); if(tab==='logs') loadLogs();
  if(tab==='advanced') loadAdvanced(); if(tab==='api') loadApiDocs(); }
function toggleTheme(){ document.body.classList.toggle('light');
  localStorage.setItem('tizropanel_theme',document.body.classList.contains('light')?'light':'dark'); }
if(localStorage.getItem('tizropanel_theme')==='light') document.body.classList.add('light');
$('loginForm').onsubmit=async e=>{ e.preventDefault();
  try{ const r=await fetch('__TIZROPANEL_BASE__/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:$('liUser').value,password:$('liPass').value,totp:$('liTotp').value})});
    const d=await r.json(); if(!r.ok) throw new Error(d.error||'ورود ناموفق');
    csrf=d.data.csrf_token; sessionStorage.setItem('tizropanel_csrf',csrf); showApp();
  }catch(err){ toast(err.message,true); } };
async function logout(){ try{ await api('/api/logout','POST',{}); }catch(e){}
  csrf=''; sessionStorage.removeItem('tizropanel_csrf'); showLogin(); }
async function refresh(){
  try{
    const st=await api('/api/status');
    if(st.csrf_token){ csrf=st.csrf_token; sessionStorage.setItem('tizropanel_csrf',csrf); }
    inbounds=await api('/api/inbounds'); clients=await api('/api/clients');
    groups=await api('/api/groups'); nodes=await api('/api/nodes'); hosts=await api('/api/hosts'); try{window._outbounds=await api('/api/server/outbounds');}catch(e){window._outbounds=[];}
    settings=await api('/api/settings');
    renderDash(st); renderInbounds(); renderClients(); renderNodes(); renderHosts(); renderSettings(); loadAlerts();
    drawChart();
  }catch(e){ if(e.message.indexOf('نشست')<0) toast(e.message,true); }
}
function renderDash(st){
  $('panelTitle').textContent=st.panel_title||'پنل ایکس‌ری';
  const sys=st.system||{};
  const cards=[['اینباندها',st.inbounds+' ('+st.inbounds_enabled+' فعال)'],
    ['کاربران',st.clients+' ('+st.clients_active+' فعال)'],
    ['آنلاین',st.online_clients||0],
    ['آپلود',fmtBytes(st.traffic_up)],['دانلود',fmtBytes(st.traffic_down)],
    ['مجموع ترافیک',fmtBytes(st.traffic_up+st.traffic_down)],
    ['CPU',(sys.cpu_percent||0)+'%'],
    ['RAM',fmtBytes(sys.mem_used||0)+' / '+fmtBytes(sys.mem_total||0)],
    ['دیسک',fmtBytes(sys.disk_used||0)+' / '+fmtBytes(sys.disk_total||0)]];
  $('stats').innerHTML=cards.map(c=>'<div class="card stat"><div class="num">'+
    esc(c[1])+'</div><div class="lbl">'+esc(c[0])+'</div></div>').join('');
  const x=st.xray;
  $('xrayStatus').innerHTML='وضعیت Xray: <b>'+esc(x.state)+'</b> | نسخه: <code>'+
    esc(sys.xray_version||'—')+'</code><br>باینری: <code>'+esc(x.binary)+'</code> '+
    (x.binary_present?'✅':'⚠️ یافت نشد (حالت توسعه)')+
    '<br>سرویس: <code>'+esc(x.service||'—')+'</code> | کانفیگ: <code>'+esc(x.config_path)+'</code>'+
    '<br>سیستم: '+esc(sys.platform||'')+' | آپتایم: '+Math.floor((sys.uptime||0)/3600)+' ساعت'+
    (x.last_error?'<br><span style="color:#ff8fa3">آخرین خطا: '+esc(x.last_error)+'</span>':'');
}
async function drawChart(){
  try{ const rows=await api('/api/server/history?hours=24');
    const cv=$('trafficChart'),ctx=cv.getContext('2d');
    ctx.clearRect(0,0,cv.width,cv.height);
    const max=Math.max(1,...rows.map(r=>(r.up||0)+(r.down||0)));
    const w=cv.width/Math.max(24,rows.length);
    rows.forEach((r,i)=>{ const h=((r.up||0)+(r.down||0))/max*180;
      ctx.fillStyle='#6d5cff'; ctx.fillRect(i*w+2,cv.height-h-20,w-4,h); });
    $('trafficLegend').textContent=rows.length?'مجموع هر ساعت (آپلود+دانلود)':'داده ترافیکی هنوز ثبت نشده';
  }catch(e){}
}
async function doSearch(){
  const q=$('searchBox').value.trim(); if(!q)return;
  try{ const r=await api('/api/search?q='+encodeURIComponent(q));
    $('searchResult').innerHTML='<p class="muted">اینباندها: '+
      r.inbounds.map(i=>esc(i.remark||i.tag)).join('، ')+'<br>کاربران: '+
      r.clients.map(c=>esc(c.name)).join('، ')+'</p>';
  }catch(e){ toast(e.message,true); }
}
function clientExpiryText(c){
  if(c.expiry_ts>0){ const rem=Math.ceil((c.expiry_ts-Date.now()/1000)/86400);
    return new Date(c.expiry_ts*1000).toLocaleDateString('fa-IR')+
      '<br><span class="muted">'+(rem>0?rem+' روز مانده':'منقضی شده')+'</span>'; }
  if(c.expiry_ts<0) return Math.round(-c.expiry_ts/86400)+' روز از اولین استفاده';
  return 'نامحدود';
}
function clientRows(list,showInbound){
  return list.map(c=>{
    const _att=(c.inbound_ids&&c.inbound_ids.length?c.inbound_ids:[c.inbound_id]); const ib=ibById(_att[0]);
    const pct=c.total_bytes?Math.min(100,(c.up+c.down)/c.total_bytes*100):0;
    return '<tr><td><input type="checkbox" class="clCheck" value="'+c.id+'" style="width:auto"></td>'+
    '<td><label title="فعال/غیرفعال"><input type="checkbox" style="width:auto" '+(c.enable?'checked ':'')
    +'onchange="toggleCl('+c.id+',this.checked?1:0)"></label> '+
    (c.online?'<span class="badge on">آنلاین</span>':'')+'</td>'+
    '<td>'+esc(c.name)+(c.comment?'<br><span class="muted">'+esc(c.comment)+'</span>':'')+'</td>'+
    (showInbound?'<td>'+_att.map(id=>{const x=ibById(id);return esc(x?(x.remark||x.tag):id);}).join('، ')+'<br><span class="muted">'+
      esc(_att.map(id=>{const x=ibById(id);return x?x.protocol:'';}).join('، '))+'</span></td>':'')+
    '<td>'+fmtBytes(c.up+c.down)+' / '+(c.total_bytes?fmtBytes(c.total_bytes):'نامحدود')+
    '<div class="bar"><i style="width:'+pct+'%"></i></div>'+
    '<span class="muted">↑ '+fmtBytes(c.up)+' ↓ '+fmtBytes(c.down)+'</span></td>'+
    '<td>'+clientExpiryText(c)+'</td><td>'+
    '<button class="small" onclick="showQr('+jsArg(c.subscription_url||'')+',\'لینک اشتراک\')">QR اشتراک</button>'+
    '<button class="small" onclick="copyText('+jsArg(c.subscription_url||'')+')">کپی اشتراک</button>'+
    '<button class="small" onclick="showQr('+jsArg(c.share_link||'')+',\'لینک کانفیگ\')">QR کانفیگ</button>'+
    '<button class="small" onclick="copyText('+jsArg(c.share_link||'')+')">کپی کانفیگ</button>'+
    '<button class="small" onclick="openClModal('+c.id+')">ویرایش</button>'+
    '<button class="small" onclick="resetTraffic('+c.id+')">صفرکردن مصرف</button>'+
    '<button class="small danger" onclick="delCl('+c.id+')">حذف</button></td></tr>'; }).join('');
}
function ibClientsHtml(i){
  const list=clients.filter(c=>(c.inbound_ids||[c.inbound_id]).includes(i.id));
  return '<div class="ibClients">'+
    '<h3>👥 کلاینت‌های این اینباند ('+list.length+')</h3>'+
    (list.length?'<div style="overflow:auto;margin-top:10px"><table>'+
      '<tr><th></th><th>فعال</th><th>نام (Email)</th><th>مصرف / حجم</th><th>انقضا</th><th>عملیات</th></tr>'+
      clientRows(list,false)+'</table></div>'
      :'<p class="muted">هنوز کلاینتی روی این اینباند نیست؛ از بخش کاربران با دکمه «➕ افزودن کلاینت» بالای صفحه بسازید و این اینباند را در Attached inbounds انتخاب کنید.</p>')+
    '</div>';
}
function renderInbounds(){
  const _ibOpts=inbounds.map(i=>'<option value="'+i.id+'">'+
    esc(i.remark||i.tag)+' — '+esc(i.protocol)+':'+i.port+'</option>').join('');
  const _f=$('clFilterInbound'); if(_f){const v=_f.value;
    _f.innerHTML='<option value="">همه اینباندها</option>'+_ibOpts; _f.value=v;}
  ['bulkInbound'].forEach(id=>{ const s=$(id); if(!s)return;
    const v=s.value; s.innerHTML=_ibOpts; if(v)s.value=v; });
  const _sel=$('clInbound'); if(_sel){const v=selectedAttached();
    _sel.innerHTML=_ibOpts; setAttached(v);}
  $('ibTable').innerHTML='<tr><th>نام</th><th>پروتکل</th><th>پورت</th><th>ترنسپورت/امنیت</th>'+
    '<th>کلاینت‌ها</th><th>ترافیک</th><th>وضعیت</th><th>عملیات</th></tr>'+inbounds.map(i=>{
    const used=(i.up||0)+(i.down||0);
    const _n=clients.filter(c=>(c.inbound_ids||[c.inbound_id]).includes(i.id)).length;
    const row='<tr><td>'+esc(i.remark||'—')+'<br><span class="muted ltr">'+esc(i.tag)+
    '</span></td><td>'+esc(i.protocol)+'</td><td>'+i.port+'</td><td>'+esc(i.network)+' / '+
    esc(i.security)+'</td><td>'+_n+'</td><td>'+fmtBytes(used)+
    (i.total_bytes?' / '+fmtBytes(i.total_bytes):'')+'</td><td><span class="badge'+
    (i.enable?'':' off')+'">'+(i.enable?'فعال':'غیرفعال')+'</span></td><td>'+
    '<button class="small" onclick="showIbClients('+i.id+')">👥 کلاینت‌ها ('+_n+')</button>'+

    '<button class="small" onclick="editIb('+i.id+')">ویرایش</button>'+
    '<button class="small" onclick="toggleIb('+i.id+','+(i.enable?0:1)+')">'+(i.enable?'غیرفعال':'فعال')+'</button>'+
    '<button class="small" onclick="cloneIb('+i.id+')">کپی</button>'+
    '<button class="small" onclick="resetIbTraffic('+i.id+')">صفرکردن مصرف</button>'+
    '<button class="small danger" onclick="delIb('+i.id+')">حذف</button></td></tr>';
    return row+(expandedIb===i.id
      ?'<tr class="ibDetail"><td colspan="8">'+ibClientsHtml(i)+'</td></tr>':'');
  }).join('');
}
function ibById(id){ return inbounds.find(i=>i.id===id); }
const IB_TABS=['basics','protocol','stream','security','sniffing','advanced'];
let ibCurrentTab='basics';
function ibTab(name){ ibCurrentTab=name;
  document.querySelectorAll('[data-ibtab]').forEach(b=>b.classList.toggle('active',b.dataset.ibtab===name));
  document.querySelectorAll('[data-ibpane]').forEach(p=>p.classList.toggle('hidden',p.dataset.ibpane!==name)); }
function ibStep(d){ const i=Math.min(IB_TABS.length-1,Math.max(0,IB_TABS.indexOf(ibCurrentTab)+d)); ibTab(IB_TABS[i]); }
function syncIbForm(){ const proto=$('ibProtocol').value,net=$('ibNetwork').value,sec=$('ibSecurity').value;
  document.querySelectorAll('[data-proto]').forEach(el=>{
    el.classList.toggle('hidden',!el.dataset.proto.split(' ').includes(proto)); });
  const noStream=['wireguard','amneziawg','tuic','tun','dokodemo-door','tunnel','socks','mixed','http','mtproto','shadowsocks'].includes(proto);
  document.querySelectorAll('[data-stream]').forEach(el=>{
    el.classList.toggle('hidden',noStream||!el.dataset.stream.split(' ').includes(net)); });
  $('ibNetwork').disabled=noStream;
  $('ibStreamNote').textContent=noStream?'این پروتکل ترنسپورت انتخابی ندارد؛ تنظیماتش در تب پروتکل است.':'';
  const showTls=sec==='tls'||proto==='hysteria'||proto==='tuic';
  $('tlsBox').classList.toggle('hidden',!showTls);
  $('realityBox').classList.toggle('hidden',sec!=='reality');
  $('ibSecurityNote').textContent=sec==='none'?'بدون TLS/Reality — فقط برای شبکه داخلی یا پشت CDN/ریورس‌پروکسی امن.':
    (sec==='reality'?'REALITY فقط برای VLESS روی TCP/gRPC/XHTTP کار می‌کند.':'گواهی TLS را پایین کامل کنید یا دکمه ساخت خودکار را بزنید.');
  if(showTls&&!$('ibTlsSni').value)$('ibTlsSni').value=$('ibHost').value;
  const sniffOpts=$('ibSniffOpts'); if(sniffOpts)sniffOpts.classList.toggle('hidden',!+$('ibSniff').value);
}
function toggleTlsBox(){ syncIbForm(); }
function _jsonField(id){ try{ const v=$(id).value.trim(); return v?JSON.parse(v):{}; }catch(e){ throw new Error(id+': JSON نامعتبر است'); } }
function collectIbJsons(){ const proto=$('ibProtocol').value,net=$('ibNetwork').value;
  const settings=_jsonField('ibSettingsJson'),stream=_jsonField('ibStreamJson');
  if(proto==='vless')settings.decryption=$('ibDecryption').value||'none';
  if(proto==='vmess'){settings.alterId=+$('ibAlterId').value;settings.security=$('ibVmessSecurity').value;}
  if(proto==='shadowsocks')settings.network=$('ibSsNetwork').value;
  if(proto==='wireguard')settings.mtu=+$('ibWgMtu').value||1420;
  if(proto==='socks'||proto==='mixed'){settings.udp=!!+$('ibSocksUdp').value;settings.ip=$('ibSocksIp').value;}
  if(proto==='http')settings.allowTransparent=!!+$('ibHttpTransparent').value;
  if(proto==='dokodemo-door'||proto==='tunnel'){settings.address=$('ibDokAddress').value;settings.port=+$('ibDokPort').value;settings.network=$('ibDokNetwork').value;settings.followRedirect=!!+$('ibDokFollow').value;}
  if(proto==='tun'){settings.name=$('ibTunName').value;settings.mtu=+$('ibTunMtu').value;settings.gateway=[$('ibTunGateway').value];settings.dns=[$('ibTunDns').value];}
  if(proto==='amneziawg'){Object.assign(settings,{address:$('awgAddress').value,dns:$('awgDns').value,mtu:+$('awgMtu').value,jc:+$('awgJc').value,jmin:+$('awgJmin').value,jmax:+$('awgJmax').value,s1:+$('awgS1').value,s2:+$('awgS2').value,private_key:$('awgPriv').value,public_key:$('awgPub').value});
    ['H1','H2','H3','H4'].forEach(k=>{const v=$('awg'+k).value;if(v)settings[k.toLowerCase()]=+v;});}
  if(proto==='tuic'){Object.assign(settings,{congestion:$('tuicCongestion').value,udp_relay_mode:$('tuicUdpMode').value,alpn:$('tuicAlpn').value,zero_rtt:!!+$('tuicZeroRtt').value,heartbeat:+$('tuicHeartbeat').value,auth_timeout:+$('tuicAuthTimeout').value,max_idle_timeout:+$('tuicIdle').value});}
  if(proto==='mtproto'){Object.assign(settings,{faketls:!!+$('mtpFakeTls').value,faketls_domain:$('mtpDomain').value,adtag:$('mtpAdtag').value,secret:$('mtpSecret').value});}
  if(net==='tcp')stream.tcpSettings={header:{type:$('ibTcpHeader').value}};
  if(['tcp','ws','httpupgrade'].includes(net))stream.acceptProxyProtocol=!!+$('ibProxyProtocol').value;
  if(net==='ws'&&+$('ibWsHeartbeat').value)stream.heartbeatPeriod=+$('ibWsHeartbeat').value;
  if(net==='grpc')stream.multiMode=!!+$('ibGrpcMulti').value;
  if(net==='xhttp')stream.mode=$('ibXhttpMode').value;
  if(net==='mkcp'){Object.assign(stream,{mtu:+$('ibKcpMtu').value,tti:+$('ibKcpTti').value,uplinkCapacity:+$('ibKcpUp').value,downlinkCapacity:+$('ibKcpDown').value,congestion:!!+$('ibKcpCongestion').value,headerType:$('ibKcpHeader').value});
    if($('ibKcpSeed').value)stream.seed=$('ibKcpSeed').value;}
  if(proto==='hysteria')stream.udpIdleTimeout=+$('ibHyIdle').value||60;
  if($('ibSecurity').value==='reality'&&$('ibSpiderX').value)stream.spiderX=$('ibSpiderX').value;
  const sniff=_jsonField('ibSniffingJson');
  sniff.destOverride=[...document.querySelectorAll('.ibDestOverride:checked')].map(c=>c.value);
  sniff.metadataOnly=!!+$('ibSniffMetadata').value; sniff.routeOnly=!!+$('ibSniffRouteOnly').value;
  return {settings_json:JSON.stringify(settings),stream_json:JSON.stringify(stream),sniffing_json:JSON.stringify(sniff)};
}
syncIbForm(); ibTab('basics');
function fillIbStructured(i){ let s={},st={},sn={};
  try{s=JSON.parse(i.settings_json||'{}')}catch(e){} try{st=JSON.parse(i.stream_json||'{}')}catch(e){}
  try{sn=JSON.parse(i.sniffing_json||'{}')}catch(e){}
  const set=(id,v)=>{const el=$(id);if(el&&v!==undefined&&v!==null)el.value=v;};
  set('ibDecryption',s.decryption||'none');set('ibAlterId',s.alterId||0);set('ibVmessSecurity',s.security||'auto');
  set('ibSsNetwork',s.network||'tcp,udp');set('ibWgMtu',s.mtu||1420);set('ibWgKey',i.password||'');
  set('ibSocksUdp',s.udp===false?0:1);set('ibSocksIp',s.ip||'127.0.0.1');
  set('ibHttpTransparent',s.allowTransparent?1:0);
  set('ibDokAddress',s.address||'127.0.0.1');set('ibDokPort',s.port||80);set('ibDokNetwork',s.network||'tcp,udp');set('ibDokFollow',s.followRedirect?1:0);
  set('ibTunName',s.name||'xray0');set('ibTunMtu',s.mtu||1500);
  set('ibTunGateway',Array.isArray(s.gateway)?s.gateway[0]:s.gateway);set('ibTunDns',Array.isArray(s.dns)?s.dns[0]:s.dns);
  set('awgAddress',s.address);set('awgDns',s.dns);set('awgMtu',s.mtu);set('awgJc',s.jc);set('awgJmin',s.jmin);set('awgJmax',s.jmax);
  set('awgS1',s.s1);set('awgS2',s.s2);set('awgH1',s.h1);set('awgH2',s.h2);set('awgH3',s.h3);set('awgH4',s.h4);
  set('awgPriv',s.private_key||i.password||'');set('awgPub',s.public_key);
  set('tuicCongestion',s.congestion||'bbr');set('tuicUdpMode',s.udp_relay_mode||'quic');set('tuicAlpn',s.alpn||'h3');
  set('tuicCert',i.tls_cert||'');set('tuicKey',i.tls_key||'');
  set('mtpFakeTls',s.faketls===false?0:1);set('mtpDomain',s.faketls_domain||i.host||'www.microsoft.com');set('mtpAdtag',s.adtag);set('mtpSecret',s.secret);
  set('ibTcpHeader',(st.tcpSettings&&st.tcpSettings.header&&st.tcpSettings.header.type)||'none');
  set('ibProxyProtocol',st.acceptProxyProtocol?1:0);set('ibWsHeartbeat',st.heartbeatPeriod||0);
  set('ibGrpcMulti',st.multiMode?1:0);set('ibXhttpMode',st.mode||'auto');
  set('ibKcpMtu',st.mtu||1350);set('ibKcpTti',st.tti||50);set('ibKcpUp',st.uplinkCapacity||5);set('ibKcpDown',st.downlinkCapacity||20);
  set('ibKcpCongestion',st.congestion?1:0);set('ibKcpHeader',st.headerType||'none');set('ibKcpSeed',st.seed||'');
  set('ibHyIdle',st.udpIdleTimeout||60);set('ibSpiderX',st.spiderX||'');
  const dest=sn.destOverride||['http','tls','quic'];
  document.querySelectorAll('.ibDestOverride').forEach(c=>c.checked=dest.includes(c.value));
  set('ibSniffMetadata',sn.metadataOnly?1:0);set('ibSniffRouteOnly',sn.routeOnly?1:0);
}
function editIb(id){ const i=ibById(id); if(!i)return;
  $('ibId').value=i.id;$('ibRemark').value=i.remark;$('ibProtocol').value=i.protocol;
  $('ibPort').value=i.port;$('ibListen').value=i.listen;$('ibTag').value=i.tag;
  $('ibNetwork').value=i.network;$('ibSecurity').value=i.security;$('ibPath').value=i.path;
  $('ibHost').value=i.host;$('ibService').value=i.service_name;
  $('ibMethod').value=i.method||'aes-128-gcm';$('ibPassword').value=i.password||'';
  $('ibGb').value=i.total_bytes?(i.total_bytes/1073741824):0;
  $('ibDays').value=i.expiry_ts?Math.max(0,Math.ceil((i.expiry_ts-Date.now()/1000)/86400)):0;
  $('ibResetDay').value=i.reset_day||0;
  $('ibCert').value=i.tls_cert||'';$('ibKey').value=i.tls_key||'';$('ibTlsSni').value=i.tls_sni||i.host||'';$('ibTlsAlpn').value=i.tls_alpn||'h2,http/1.1';$('ibTlsFingerprint').value=i.tls_fingerprint||'chrome';$('ibTlsMin').value=i.tls_min_version||'1.2';$('ibTlsMax').value=i.tls_max_version||'1.3';$('ibTlsRejectSni').value=i.tls_reject_unknown_sni||0;$('ibTlsOcsp').value=i.tls_ocsp_stapling||0;$('ibCertPem').value='';$('ibKeyPem').value='';$('ibDest').value=i.reality_dest;
  $('ibNames').value=i.reality_server_names;$('ibPriv').value=i.reality_private_key;
  $('ibPub').value=i.reality_public_key;$('ibShort').value=i.reality_short_ids;
  $('ibEnable').value=i.enable;$('ibSniff').value=i.sniffing;
  $('ibSettingsJson').value=i.settings_json||'';$('ibStreamJson').value=i.stream_json||'';
  $('ibSniffingJson').value=i.sniffing_json||'';$('ibFallbacksJson').value=i.fallbacks_json||'';
  $('ibExternalJson').value=i.external_proxy_json||'';
  fillIbStructured(i); syncIbForm(); ibTab('basics');
  $('ibTitle').textContent='ویرایش اینباند'; window.scrollTo(0,0); }
function resetIb(){ $('ibForm').reset(); $('ibId').value=''; $('ibListen').value='0.0.0.0';
  $('ibPort').value=443; $('ibTitle').textContent='ساخت گذرگاه جدید'; syncIbForm(); ibTab('basics'); }
$('ibForm').onsubmit=async e=>{ e.preventDefault();
  let ibJsons; try{ ibJsons=collectIbJsons(); }catch(err){ ibTab('advanced'); toast(err.message,true); return; }
  if($('ibSecurity').value==='tls'&&!$('ibCertPem').value&&!($('ibCert').value&&$('ibKey').value)
     &&!($('tuicCert').value&&$('tuicKey').value)){ ibTab('security'); toast('برای TLS گواهی لازم است؛ مسیر cert/key را بدهید یا ساخت خودکار را بزنید',true); return; }
  if($('ibSecurity').value==='reality'&&!($('ibProtocol').value==='vless'&&['tcp','grpc','xhttp'].includes($('ibNetwork').value))){
    ibTab('security'); toast('REALITY فقط برای VLESS روی TCP/gRPC/XHTTP است',true); return; }
  const body={remark:$('ibRemark').value,protocol:$('ibProtocol').value,
    port:+$('ibPort').value,listen:$('ibListen').value,tag:$('ibTag').value,
    network:$('ibNetwork').value,security:$('ibSecurity').value,path:$('ibPath').value,
    host:$('ibHost').value,service_name:$('ibService').value,method:$('ibMethod').value,
    password:($('ibProtocol').value==='wireguard'?$('ibWgKey').value:($('ibProtocol').value==='amneziawg'?$('awgPriv').value:$('ibPassword').value)),quota_gb:+$('ibGb').value,days:+$('ibDays').value,
    reset_day:+$('ibResetDay').value,tls_cert:$('ibCert').value||$('tuicCert').value,tls_key:$('ibKey').value||$('tuicKey').value,tls_sni:$('ibTlsSni').value||$('ibHost').value,tls_alpn:$('ibTlsAlpn').value,tls_fingerprint:$('ibTlsFingerprint').value,tls_min_version:$('ibTlsMin').value,tls_max_version:$('ibTlsMax').value,tls_reject_unknown_sni:+$('ibTlsRejectSni').value,tls_ocsp_stapling:+$('ibTlsOcsp').value,tls_cert_pem:$('ibCertPem').value,tls_key_pem:$('ibKeyPem').value,
    reality_dest:$('ibDest').value,reality_server_names:$('ibNames').value,
    reality_private_key:$('ibPriv').value,reality_public_key:$('ibPub').value,
    reality_short_ids:$('ibShort').value,enable:+$('ibEnable').value,
    sniffing:+$('ibSniff').value,settings_json:ibJsons.settings_json,
    stream_json:ibJsons.stream_json,sniffing_json:ibJsons.sniffing_json,
    fallbacks_json:$('ibFallbacksJson').value,external_proxy_json:$('ibExternalJson').value};
  try{ if($('ibId').value) await api('/api/inbounds/'+$('ibId').value,'PUT',body);
    else await api('/api/inbounds','POST',body);
    toast('اینباند ذخیره شد'); resetIb(); refresh();
  }catch(err){ toast(err.message,true); } };
async function delIb(id){ if(!confirm('اینباند و کاربرانش حذف شوند؟'))return;
  try{ await api('/api/inbounds/'+id,'DELETE'); toast('حذف شد'); refresh(); }
  catch(e){ toast(e.message,true); } }
async function toggleIb(id,enable){
  try{ await api('/api/inbounds/'+id,'PUT',{enable:enable}); refresh(); }
  catch(e){ toast(e.message,true); } }
async function cloneIb(id){
  try{ await api('/api/inbounds/'+id+'/clone','POST',{copy_clients:false});
    toast('کپی اینباند ساخته شد'); refresh(); }catch(e){ toast(e.message,true); } }
async function resetIbTraffic(id){
  try{ await api('/api/inbounds/'+id+'/reset-traffic','POST',{}); refresh(); }
  catch(e){ toast(e.message,true); } }
async function genCert(){
  const domain=$('ibTlsSni').value.trim()||$('ibHost').value.trim();
  try{ const d=await api('/api/server/generate-cert','POST',{domain:domain});
    $('ibCert').value=d.tls_cert;$('ibKey').value=d.tls_key;
    if(d.sni){$('ibTlsSni').value=d.sni;$('ibHost').value=d.sni;}
    $('ibCertPem').value='';$('ibKeyPem').value='';
    toast('گواهی خودکار ساخته شد و مسیرها پر شدند ✅');
  }catch(e){ toast(e.message,true); } }
async function genReality(){
  try{ const d=await api('/api/server/generate-reality','POST',{});
    $('ibPriv').value=d.private_key;$('ibPub').value=d.public_key;$('ibShort').value=d.short_id;
    toast('کلید Reality ساخته شد'); }catch(e){ toast(e.message,true); } }
async function genWireguard(){
  try{ const d=await api('/api/server/generate-wireguard','POST',{});
    $('ibPassword').value=d.private_key; $('ibWgKey').value=d.private_key; toast('کلید WireGuard ساخته شد'); }
  catch(e){ toast(e.message,true); } }
async function genUuid(){
  try{ const d=await api('/api/server/generate-uuid','POST',{});
    $('clUuid').value=d.uuid; }catch(e){ toast(e.message,true); } }
function renderClients(){
  if($('onlineCount'))$('onlineCount').textContent=
    '('+clients.filter(c=>c.online).length+' آنلاین)';
  const _q=($('clSearch')?$('clSearch').value:'').trim().toLowerCase();
  const _fi=$('clFilterInbound')?$('clFilterInbound').value:'';
  const _fs=$('clFilterStatus')?$('clFilterStatus').value:'';
  const _now=Date.now()/1000;
  const _list=clients.filter(c=>(!_q||(c.name+' '+(c.comment||'')).toLowerCase().includes(_q))
    &&(!_fi||(c.inbound_ids||[c.inbound_id]).includes(+_fi))
    &&(!_fs||(_fs==='enable'&&c.enable)||(_fs==='disable'&&!c.enable)
      ||(_fs==='online'&&c.online)
      ||(_fs==='expired'&&((c.expiry_ts>0&&c.expiry_ts<=_now)
        ||(c.total_bytes&&(c.up+c.down)>=c.total_bytes)))));
  $('clTable').innerHTML='<tr><th></th><th>فعال</th><th>نام (Email)</th><th>اینباند</th>'+
    '<th>مصرف / حجم</th><th>انقضا</th><th>عملیات</th></tr>'+clientRows(_list,true);
}

async function genAmnezia(){
  try{ const d=await api('/api/server/generate-wireguard','POST',{});
    $('awgPriv').value=d.private_key; if(d.public_key)$('awgPub').value=d.public_key;
    ['awgH1','awgH2','awgH3','awgH4'].forEach(id=>{ if(!$('awgH1').value||true)
      $(id).value=100000000+Math.floor(Math.random()*900000000); });
    toast('کلید و پارامترهای AmneziaWG ساخته شد'); }catch(e){ toast(e.message,true); } }
function _rndHex(n){ const a=new Uint8Array(n/2); crypto.getRandomValues(a);
  return [...a].map(b=>b.toString(16).padStart(2,'0')).join(''); }
function genMtproto(){ $('mtpSecret').value=_rndHex(32); toast('Secret جدید MTProto ساخته شد'); }
function copyMtprotoLink(){ const sec=$('mtpSecret').value||_rndHex(32); $('mtpSecret').value=sec;
  const hex=s=>[...s].map(c=>c.charCodeAt(0).toString(16).padStart(2,'0')).join('');
  const full=($('mtpFakeTls').value==='1'?'ee'+sec+hex($('mtpDomain').value||'www.microsoft.com'):'dd'+sec);
  copyText('tg://proxy?server='+(location.hostname||'vpn.example.com')+'&port='+($('ibPort').value||8445)+'&secret='+full); }
async function copyText(text){ try{ await navigator.clipboard.writeText(text);
  toast('کپی شد'); }catch(e){ prompt('لینک:',text); } }
function showQr(text,title){ if(!text){toast('لینکی وجود ندارد',true);return;}
  $('qrTitle').textContent=title;$('qrText').textContent=text;
  $('qrImg').src='__TIZROPANEL_BASE__/api/qr?text='+encodeURIComponent(text);
  $('qrModal').classList.remove('hidden'); }
function syncClExpiry(){ const on=$('clStartFirst')&&$('clStartFirst').checked;
  $('clDaysWrap').classList.toggle('hidden',!on);
  $('clExpiryMode').value=on?'first':($('clExpiryDate').value?'date':'never'); }
function clTab(name){ document.querySelectorAll('[data-cltab]').forEach(b=>b.classList.toggle('primary',b.dataset.cltab===name));
  document.querySelectorAll('[data-clpane]').forEach(p=>p.classList.toggle('hidden',p.dataset.clpane!==name)); }
function selectedAttached(){ const s=$('clInbound'); if(!s)return [];
  return [...s.selectedOptions].map(o=>+o.value); }
function setAttached(ids){ const s=$('clInbound'); if(!s)return;
  const set=new Set((ids||[]).map(Number));
  [...s.options].forEach(o=>o.selected=set.has(+o.value)); }
function selectAllAttached(on){ const s=$('clInbound'); if(!s)return;
  [...s.options].forEach(o=>o.selected=!!on); }
function genEmail(){ $('clName').value=_rndHex(10); }
function renderClLinks(c){ const box=$('clLinks'); if(!box)return;
  if(!c){box.innerHTML='<p class="muted">بعد از ذخیره، لینک اشتراک و لینک هر اینباند متصل اینجا دیده می‌شود.</p>';return;}
  const links=c.share_links&&c.share_links.length?c.share_links:(c.share_link?[c.share_link]:[]);
  box.innerHTML='<p><b>لینک اشتراک (همه اینباندها)</b></p><div class="row"><code class="ltr" style="flex:1;word-break:break-all">'+esc(c.subscription_url||'')+'</code>'+
    '<button type="button" class="small" onclick="copyText('+jsArg(c.subscription_url||'')+')">کپی</button>'+
    '<button type="button" class="small" onclick="showQr('+jsArg(c.subscription_url||'')+',\'لینک اشتراک\')">QR</button></div>'+
    links.map((l,i)=>'<p><b>کانفیگ '+(i+1)+'</b></p><div class="row"><code class="ltr" style="flex:1;word-break:break-all">'+esc(l)+'</code>'+
    '<button type="button" class="small" onclick="copyText('+jsArg(l)+')">کپی</button>'+
    '<button type="button" class="small" onclick="showQr('+jsArg(l)+',\'لینک کانفیگ\')">QR</button></div>').join(''); }

function genPassword(){ $('clPassword').value=_rndHex(24); }
function genSubId(){ $('clSubId').value=_rndHex(16); }
function clContext(inboundId){ if(inboundId)setAttached([inboundId]); }
function resetCl(){ $('clForm').reset(); $('clId').value='';
  $('clEnable').value='1'; $('clGb').value=0; $('clLimitIp').value=0;
  $('clHwid').value=0; $('clExpiryMode').value='never'; $('clDays').value=30;
  $('clStartFirst').checked=false; $('clAutoRenewal').value='';
  $('clGroup').value=''; $('clHostRule').value=''; setAttached([]);
  $('clResetPeriod').value='0'; syncClExpiry(); clTab('basics'); renderClLinks(null); }
function openClModal(id){ resetCl();
  if(id){ editCl(id); return; }
  if(!inbounds.length){ toast('اول یک اینباند بسازید',true);
    show('inbounds'); return; }
  clContext(($('clFilterInbound')&&$('clFilterInbound').value)||inbounds[0].id);
  $('clTitle').textContent='افزودن کلاینت';
  genUuid(); genPassword(); genSubId();
  $('clModal').classList.remove('hidden'); }
function closeClModal(){ $('clModal').classList.add('hidden'); }
function showIbClients(id){ show('inbounds');
  expandedIb=(expandedIb===+id?null:+id); renderInbounds(); }
function openBulk(){
  if(!inbounds.length){ toast('اول یک اینباند بسازید',true);
    show('inbounds'); return; }
  if(!$('bulkInbound').value)$('bulkInbound').value=inbounds[0].id;
  show('clients'); $('clBulkCard').classList.remove('hidden');
  $('clBulkCard').scrollIntoView({behavior:'smooth'}); }
function editCl(id){ const c=clients.find(x=>x.id===id); if(!c)return;
  resetCl(); setAttached(c.inbound_ids&&c.inbound_ids.length?c.inbound_ids:[c.inbound_id]);
  $('clId').value=c.id;$('clName').value=c.name;
  $('clUuid').value=c.uuid;$('clPassword').value=c.password;$('clSubId').value=c.sub_id;
  $('clGb').value=c.total_bytes?(c.total_bytes/1073741824):0;
  if(c.expiry_ts>0){$('clExpiryDate').value=new Date(c.expiry_ts*1000).toISOString().slice(0,10);}
  else if(c.expiry_ts<0){$('clStartFirst').checked=true;
    $('clDays').value=Math.round(-c.expiry_ts/86400);}
  syncClExpiry();
  $('clLimitIp').value=c.limit_ip;$('clHwid').value=c.hwid_limit||0;
  $('clFlow').value=c.flow||'';
  const rp=String(c.reset_days||0);
  if(![...$('clResetPeriod').options].some(o=>o.value===rp))
    $('clResetPeriod').insertAdjacentHTML('beforeend',
      '<option value="'+rp+'">هر '+rp+' روز</option>');
  $('clResetPeriod').value=rp;
  $('clTgId').value=c.tg_id||'';
  $('clComment').value=c.comment||'';$('clEnable').value=c.enable;
  $('clAutoRenewal').value=c.auto_renewal||'';
  $('clHostRule').value=c.host_rule_override||'';
  const _g=groups.find(g=>g.id===c.group_id); $('clGroup').value=c.group||(_g?_g.name:'');
  renderClLinks(c);
  $('clTitle').textContent='ویرایش کلاینت';
  $('clModal').classList.remove('hidden'); }
$('clForm').onsubmit=async e=>{ e.preventDefault();
  const inboundIds=selectedAttached(); const inboundId=inboundIds[0];
  if(!inboundIds.length){ clTab('basics'); toast('حداقل یک اینباند متصل انتخاب کنید',true); return; }
  syncClExpiry(); const mode=$('clExpiryMode').value;
  const expiry_ts=mode==='date'
    ?($('clExpiryDate').value
      ?Math.floor(new Date($('clExpiryDate').value+'T23:59:59').getTime()/1000):0)
    :(mode==='first'?-(+$('clDays').value||30)*86400:0);
  const body={inbound_id:inboundId,inbound_ids:inboundIds,attached_inbounds:inboundIds,name:$('clName').value.trim(),email:$('clName').value.trim(),
    uuid:$('clUuid').value.trim(),password:$('clPassword').value,
    sub_id:$('clSubId').value.trim(),quota_gb:+$('clGb').value||0,
    expiry_ts:expiry_ts,limit_ip:+$('clLimitIp').value||0,
    hwid_limit:+$('clHwid').value||0,flow:$('clFlow').value,
    reset_days:+$('clResetPeriod').value||0,tg_id:$('clTgId').value.trim(),
    comment:$('clComment').value,group:$('clGroup').value.trim(),auto_renewal:$('clAutoRenewal').value,host_rule_override:$('clHostRule').value,enable:+$('clEnable').value};
  try{ if($('clId').value)
      await api('/api/clients/'+$('clId').value,'PUT',body);
    else
      await api('/api/inbounds/'+inboundId+'/clients','POST',body);
    expandedIb=inboundId; closeClModal();
    toast('کلاینت ذخیره شد'); refresh();
  }catch(err){ toast(err.message,true); } };
async function toggleCl(id,enable){
  try{ await api('/api/clients/'+id,'PUT',{enable:enable}); refresh(); }
  catch(e){ toast(e.message,true); refresh(); } }
async function delCl(id){ if(!confirm('این کلاینت حذف شود؟'))return;
  try{ await api('/api/clients/'+id,'DELETE'); toast('کلاینت حذف شد'); refresh(); }
  catch(e){ toast(e.message,true); } }
async function resetTraffic(id){
  try{ await api('/api/clients/'+id+'/reset-traffic','POST',{});
    toast('مصرف صفر شد'); refresh(); }catch(e){ toast(e.message,true); } }
async function bulkAction(action){
  const ids=[...document.querySelectorAll('.clCheck:checked')]
    .map(x=>+x.value);
  if(action!=='delete-depleted'&&!ids.length){
    toast('اول کلاینت‌ها را انتخاب کنید',true); return; }
  if((action==='delete'||action==='delete-depleted')
     &&!confirm('کلاینت‌های انتخاب‌شده حذف شوند؟'))return;
  try{ const d=await api('/api/clients/bulk-action','POST',
      {action:action,ids:ids});
    toast('انجام شد: '+(d.changed!=null?d.changed:ids.length)); refresh();
  }catch(e){ toast(e.message,true); } }
async function bulkCreate(){
  const inboundId=+$('bulkInbound').value;
  if(!inboundId){ toast('اینباند را انتخاب کنید',true); return; }
  try{ const d=await api('/api/clients/bulk','POST',{
      inbound_id:inboundId,prefix:$('bulkPrefix').value||'user',
      count:+$('bulkCount').value||1,quota_gb:+$('bulkGb').value||0,
      days:+$('bulkDays').value||0});
    expandedIb=inboundId;
    toast('ساخته شد: '+((d.created||[]).length)+
      ((d.errors||[]).length?' | خطا: '+d.errors.length:'')); refresh();
  }catch(e){ toast(e.message,true); } }
function nodePayload(){ return {name:$('nodeName').value,remark:$('nodeRemark').value,
  scheme:$('nodeScheme').value,address:$('nodeAddress').value.trim(),
  port:+$('nodePort').value||2087,base_path:$('nodeBasePath').value||'/',
  enable:$('nodeEnable').checked,allow_private:$('nodeAllowPrivate').checked,
  tls_verify:$('nodeTlsVerify').value,token:$('nodeToken').value,
  connection_outbound:$('nodeOutbound').value,
  inbound_import:$('nodeInboundImport').value}; }
function resetNodeForm(){ $('nodeForm').reset(); $('nodeId').value='';
  $('nodePort').value=2087; $('nodeBasePath').value='/'; $('nodeEnable').checked=true;
  $('nodeSaveBtn').textContent='افزودن گره به تیزرو';
  $('nodeCancelBtn').classList.add('hidden'); $('nodeTestResult').textContent=''; }
function toggleNodeToken(){ const i=$('nodeToken');
  i.type=i.type==='password'?'text':'password'; }
async function testNodeForm(){ $('nodeTestResult').textContent='در حال آزمون…';
  try{ const d=await api('/api/nodes/test','POST',nodePayload());
    $('nodeTestResult').textContent=d.ok?('✅ اتصال برقرار است · '+d.latency_ms+'ms')
      :('❌ '+(d.error||'اتصال برقرار نشد'));
  }catch(e){ $('nodeTestResult').textContent='❌ '+e.message; } }
$('nodeForm').onsubmit=async e=>{ e.preventDefault();
  const id=$('nodeId').value, payload=nodePayload();
  try{ const saved=await api(id?'/api/nodes/'+id:'/api/nodes',
      id?'PUT':'POST',payload);
    toast(id?'گره به‌روز شد':'گره به تیزرو اضافه شد');
    if(payload.inbound_import==='all'&&saved&&saved.id){
      try{ const pulled=await api('/api/nodes/'+saved.id+'/pull-inbounds','POST',{});
        if(pulled.imported&&pulled.imported.length)
          toast(pulled.imported.length+' اینباند از گره دریافت شد');
      }catch(err){ toast('گره ذخیره شد؛ دریافت اینباند ناموفق: '+err.message,true); }
    }
    resetNodeForm(); refresh();
  }catch(err){ toast(err.message,true); } };
function editNode(id){ const n=nodes.find(x=>x.id===id); if(!n)return;
  $('nodeId').value=n.id; $('nodeName').value=n.name||'';
  $('nodeRemark').value=n.remark||''; $('nodeScheme').value=n.scheme||'https';
  $('nodeAddress').value=n.address||''; $('nodePort').value=n.port||2087;
  $('nodeBasePath').value=n.base_path||'/'; $('nodeEnable').checked=!!n.enable;
  $('nodeAllowPrivate').checked=!!n.allow_private;
  $('nodeTlsVerify').value=n.tls_verify||'verify'; $('nodeToken').value='';
  $('nodeToken').placeholder=n.has_token?'خالی بگذارید تا توکن قبلی بماند':'توکن پنل گره';
  $('nodeOutbound').value=n.connection_outbound||'direct';
  $('nodeInboundImport').value=n.inbound_import||'all';
  $('nodeSaveBtn').textContent='ذخیره تغییرات گره';
  $('nodeCancelBtn').classList.remove('hidden');
  $('nodeForm').scrollIntoView({behavior:'smooth'}); }
async function nodeStatus(id){
  try{ const d=await api('/api/nodes/'+id+'/status');
    toast('وضعیت گره: '+d.status); refresh(); }catch(e){ toast(e.message,true); } }
async function pullNode(id){
  try{ const d=await api('/api/nodes/'+id+'/pull-inbounds','POST',{});
    toast((d.imported||[]).length+' اینباند دریافت شد'); refresh();
  }catch(e){ toast(e.message,true); } }
async function delNode(id){ if(!confirm('گره حذف شود؟'))return;
  try{ await api('/api/nodes/'+id,'DELETE'); refresh(); }
  catch(e){ toast(e.message,true); } }
function renderNodes(){
  const online=nodes.filter(n=>String(n.last_status||'').startsWith('online'));
  const lat=online.map(n=>{const m=String(n.last_status).match(/(\d+)ms/);
    return m?+m[1]:null;}).filter(x=>x!=null);
  const avg=lat.length?Math.round(lat.reduce((a,b)=>a+b,0)/lat.length)+'ms':'—';
  $('nodeStats').innerHTML=
    '<div class="nodeStat"><b>'+nodes.length+'</b><span>همه گره‌ها</span></div>'+
    '<div class="nodeStat"><b>'+online.length+'</b><span>آنلاین</span></div>'+
    '<div class="nodeStat"><b>'+(nodes.length-online.length)+'</b><span>آفلاین / بررسی‌نشده</span></div>'+
    '<div class="nodeStat"><b>'+avg+'</b><span>میانگین تأخیر</span></div>';
  $('nodeCards').innerHTML=nodes.length?nodes.map(n=>{
    const on=String(n.last_status||'').startsWith('online');
    return '<article class="nodeCard"><div class="row" style="justify-content:space-between">'+
    '<b>🌐 '+esc(n.name||'—')+'</b><span class="badge '+(on?'on':'off')+'">'+
    (n.enable?(on?'آنلاین':'آفلاین'):'غیرفعال')+'</span></div>'+
    '<div class="nodeMeta"><span class="ltr">'+esc(n.url||'')+'</span><br>'+
    esc(n.remark||'بدون برچسب')+'<br>گواهی: '+
    (n.tls_verify==='skip'?'بدون بررسی':'بررسی کامل')+' · خروجی: '+
    esc(n.connection_outbound||'direct')+' · اینباندها: '+
    (n.inbound_import==='none'?'دریافت نمی‌شود':'همه')+
    (n.allow_private?' · نشانی خصوصی مجاز':'')+'<br>آخرین وضعیت: '+
    esc(n.last_status||'بررسی نشده')+'</div>'+
    '<div class="nodeActions"><button class="small" onclick="nodeStatus('+n.id+')">📡 آزمون</button>'+
    '<button class="small" onclick="editNode('+n.id+')">ویرایش</button>'+
    (n.inbound_import==='none'?'':'<button class="small" onclick="pullNode('+n.id+')">دریافت اینباندها</button>')+
    '<button class="small danger" onclick="delNode('+n.id+')">حذف</button></div></article>';
  }).join(''):'<p class="muted">هنوز گرهی به تیزرو وصل نشده است.</p>';
  const sel=$('nodeOutbound'), current=sel.value||'direct';
  const tags=[...new Set(['direct'].concat(
    (window._outbounds||[]).map(o=>o.tag).filter(Boolean)))];
  sel.innerHTML=tags.map(t=>'<option value="'+esc(t)+'">'+
    (t==='direct'?'اتصال مستقیم':esc(t))+'</option>').join('');
  sel.value=tags.includes(current)?current:'direct';
}

function hostTab(name){ document.querySelectorAll('[data-hosttab]').forEach(b=>b.classList.toggle('active',b.dataset.hosttab===name));
  document.querySelectorAll('[data-hostpane]').forEach(p=>p.classList.toggle('hidden',p.dataset.hostpane!==name)); }
function selectedValues(id){ return [...$(id).selectedOptions].map(o=>+o.value); }
function setSelectedValues(id,values){ const set=new Set((values||[]).map(Number));
  [...$(id).options].forEach(o=>o.selected=set.has(+o.value)); }
function hostPayload(){ return {remark:$('hostRemark').value.trim(),
  description:$('hostDescription').value.trim(),
  inbound_ids:selectedValues('hostInbounds'),
  address:$('hostAddress').value.trim(),port:+$('hostPort').value||0,
  tags:$('hostTags').value,node_ids:selectedValues('hostNodes'),
  enable:$('hostEnable').checked,security:$('hostSecurity').value,
  sni:$('hostSni').value.trim(),alpn:$('hostAlpn').value.trim(),
  fingerprint:$('hostFingerprint').value,
  allow_insecure:$('hostAllowInsecure').checked,
  path:$('hostPath').value.trim(),host:$('hostHeader').value.trim(),
  service_name:$('hostService').value.trim(),
  network:$('hostNetwork').value,flow:$('hostFlow').value,
  clash_udp:$('hostClashUdp').checked,
  clash_skip_cert_verify:$('hostClashSkip').checked,
  clash_fingerprint:$('hostClashFingerprint').value,
  clash_extra_json:$('hostClashExtra').value.trim()}; }
function resetHostForm(){ $('hostForm').reset(); $('hostId').value='';
  $('hostPort').value=0; $('hostEnable').checked=true;
  $('hostClashUdp').checked=true; setSelectedValues('hostInbounds',[]);
  setSelectedValues('hostNodes',[]);
  $('hostSaveBtn').textContent='افزودن هاست';
  $('hostCancelBtn').classList.add('hidden'); hostTab('basic'); }
$('hostForm').onsubmit=async e=>{ e.preventDefault();
  const payload=hostPayload();
  if(!payload.inbound_ids.length){ hostTab('basic');
    toast('حداقل یک اینباند انتخاب کنید',true); return; }
  if(!payload.address&&!payload.node_ids.length){ hostTab('basic');
    toast('نشانی یا حداقل یک گره لازم است',true); return; }
  const id=$('hostId').value;
  try{ await api(id?'/api/hosts/'+id:'/api/hosts',id?'PUT':'POST',payload);
    toast(id?'هاست به‌روز شد':'هاست اضافه شد'); resetHostForm(); refresh();
  }catch(err){ toast(err.message,true); } };
function editHost(id){ const h=hosts.find(x=>x.id===id); if(!h)return;
  resetHostForm(); $('hostId').value=h.id;
  $('hostRemark').value=h.remark||'';
  $('hostDescription').value=h.description||'';
  setSelectedValues('hostInbounds',h.inbound_ids||[h.inbound_id]);
  $('hostAddress').value=h.address||''; $('hostPort').value=h.port||0;
  $('hostTags').value=(h.tags||[]).join(', ');
  setSelectedValues('hostNodes',h.node_ids||[]);
  $('hostEnable').checked=!!h.enable;
  $('hostSecurity').value=h.security||''; $('hostSni').value=h.sni||'';
  $('hostAlpn').value=h.alpn||'';
  $('hostFingerprint').value=h.fingerprint||'';
  $('hostAllowInsecure').checked=!!h.allow_insecure;
  $('hostPath').value=h.path||''; $('hostHeader').value=h.host||'';
  $('hostService').value=h.service_name||'';
  $('hostNetwork').value=h.network||''; $('hostFlow').value=h.flow||'';
  $('hostClashUdp').checked=h.clash_udp!==0;
  $('hostClashSkip').checked=!!h.clash_skip_cert_verify;
  $('hostClashFingerprint').value=h.clash_fingerprint||'';
  $('hostClashExtra').value=h.clash_extra_json||'';
  $('hostSaveBtn').textContent='ذخیره تغییرات هاست';
  $('hostCancelBtn').classList.remove('hidden');
  $('hostForm').scrollIntoView({behavior:'smooth'}); }
async function toggleHost(id,enable){
  try{ await api('/api/hosts/'+id,'PUT',{enable:enable}); refresh(); }
  catch(e){ toast(e.message,true); refresh(); } }
async function delHost(id){ if(!confirm('این هاست حذف شود؟'))return;
  try{ await api('/api/hosts/'+id,'DELETE');
    toast('هاست حذف شد'); refresh(); }catch(e){ toast(e.message,true); } }
function renderHosts(){
  const enabled=hosts.filter(h=>h.enable).length;
  $('hostStats').innerHTML=
    '<div class="nodeStat"><b>'+hosts.length+'</b><span>همه هاست‌ها</span></div>'+
    '<div class="nodeStat"><b>'+enabled+'</b><span>فعال</span></div>'+
    '<div class="nodeStat"><b>'+(hosts.length-enabled)+'</b><span>غیرفعال</span></div>';
  const ibSel=$('hostInbounds'), ibVal=selectedValues('hostInbounds');
  ibSel.innerHTML=inbounds.map(i=>'<option value="'+i.id+'">'+
    esc(i.remark||i.tag)+' — '+esc(i.protocol)+':'+i.port+'</option>').join('');
  setSelectedValues('hostInbounds',ibVal);
  const nodeSel=$('hostNodes'), nodeVal=selectedValues('hostNodes');
  nodeSel.innerHTML=nodes.map(n=>'<option value="'+n.id+'">'+
    esc(n.name||n.address)+' — '+esc(n.address||'')+'</option>').join('');
  setSelectedValues('hostNodes',nodeVal);
  $('hostCards').innerHTML=hosts.length?hosts.map(h=>{
    const ibNames=(h.inbound_ids||[]).map(id=>{const i=ibById(id);
      return i?(i.remark||i.tag):('#'+id);}).join('، ');
    const nodeNames=(h.node_ids||[]).map(id=>{const n=nodes.find(x=>x.id===id);
      return n?n.name:('#'+id);}).join('، ');
    return '<article class="hostCard"><div class="row" style="justify-content:space-between">'+
    '<b>🏠 '+esc(h.remark||'—')+'</b><label title="فعال/غیرفعال">'+
    '<input type="checkbox" style="width:auto" '+(h.enable?'checked ':'')+
    'onchange="toggleHost('+h.id+',this.checked)"></label></div>'+
    '<div class="nodeMeta">'+esc(h.description||'بدون توضیح')+'<br>'+
    '<span class="ltr">'+esc(h.address||'نشانی گره')+(h.port?':'+h.port:'')+'</span><br>'+
    'اینباندها: '+esc(ibNames||'—')+
    (nodeNames?'<br>گره‌ها: '+esc(nodeNames):'')+
    (h.security?'<br>امنیت: '+esc(h.security):'')+
    (h.sni?' · SNI: <span class="ltr">'+esc(h.sni)+'</span>':'')+'</div>'+
    ((h.tags||[]).length?'<div class="hostTags">'+h.tags.map(t=>
      '<span class="hostTag">'+esc(t)+'</span>').join('')+'</div>':'')+
    '<div class="nodeActions"><button class="small" onclick="editHost('+h.id+')">ویرایش</button>'+
    '<button class="small danger" onclick="delHost('+h.id+')">حذف</button></div></article>';
  }).join(''):'<p class="muted">هنوز هاستی ساخته نشده است.</p>';
}

function cmdTab(name){
  document.querySelectorAll('[data-cmdtab]').forEach(b=>b.classList.toggle('active',b.dataset.cmdtab===name));
  document.querySelectorAll('[data-cmdpane]').forEach(p=>p.classList.toggle('hidden',p.dataset.cmdpane!==name));
}
function settingFields(){ return Array.from(document.querySelectorAll('[data-setting]')); }
function renderSettings(){
  settingFields().forEach(el=>{ const key=el.dataset.setting;
    el.value=settings[key]==null?'':settings[key]; });
  const eff=settings.effective_panel||{};
  if($('effectivePanelUrl'))$('effectivePanelUrl').textContent=
    (eff.ssl_enabled?'https://':'http://')+(eff.listen_domain||eff.listen_ip||'127.0.0.1')+':'+(eff.listen_port||2087)+(eff.uri_path||'/');
  if($('detectedPublicIp'))$('detectedPublicIp').value=
    [settings.public_ipv4_detected,settings.public_ipv6_detected].filter(Boolean).join(' / ');
  if($('settingsRestartState')){
    $('settingsRestartState').textContent=settings.restart_required?
      '⚠️ تغییر ذخیره‌شده نیازمند ری‌استارت پنل است':'همه‌چیز اعمال شده';
    $('settingsRestartState').className='badge '+(settings.restart_required?'off':'on'); }
  const cert=settings.certificate_info||{};
  if($('certificateInfo'))$('certificateInfo').textContent=cert.exists?
    ('گواهی: '+(cert.subject||cert.cert_path)+' | انقضا: '+(cert.not_after||'—')+
     (cert.days_left==null?'':' | '+cert.days_left+' روز مانده')):
    'گواهی فعلی یافت نشد یا هنوز تنظیم نشده است.';
  if($('externalTrafficInfo'))$('externalTrafficInfo').textContent=
    'مصرف خارجی: '+fmtBytes((+settings.external_traffic_up||0)+(+settings.external_traffic_down||0))+
    ' | آخرین همگام‌سازی: '+(+settings.external_traffic_last_sync?
      new Date(+settings.external_traffic_last_sync*1000).toLocaleString('fa-IR'):'—')+
    (settings.external_traffic_error?' | خطا: '+settings.external_traffic_error:'');
  if($('panelCurrentTime'))$('panelCurrentTime').textContent=
    (settings.panel_current_time||'—')+' ('+(settings.panel_timezone||'UTC')+')';
  if($('tokenState'))$('tokenState').textContent=
    settings.has_api_token?'توکن API فعال است':'توکن API تنظیم نشده';
  if($('groupList'))$('groupList').innerHTML=groups.length?
    groups.map(g=>'<div class="row"><span>'+esc(g.name)+' ('+(g.client_count||0)+
      ' کاربر)</span><button class="small danger" onclick="delGroup('+g.id+')">حذف</button></div>').join('')
    :'<p class="muted">گروهی ثبت نشده.</p>';
  loadTokens();
}
function collectSettings(){ const body={};
  settingFields().forEach(el=>{ body[el.dataset.setting]=el.value; });
  return body; }
async function saveSettings(){
  try{ const d=await api('/api/settings','PUT',collectSettings());
    if(d.settings)settings=d.settings;
    toast(d.restart_required?'ذخیره شد؛ برای اعمال نشانی/گواهی پنل را ری‌استارت کنید':'تنظیمات ذخیره شد');
    refresh(); }
  catch(err){ toast(err.message,true); } }
async function restartPanel(){
  if(!confirm('پنل ری‌استارت شود؟ چند ثانیه در دسترس نیست و آدرس جدید اعمال می‌شود.'))return;
  try{ await saveSettings();
    await api('/api/settings/restart-panel','POST',{});
    toast('پنل در حال ری‌استارت است؛ با آدرس جدید دوباره باز کنید'); }
  catch(err){ toast(err.message,true); } }
async function refreshPublicIp(){
  try{ await saveSettings();
    const d=await api('/api/settings/public-ip/refresh','POST',{});
    $('publicIpResult').textContent=[d.ipv4,d.ipv6].filter(Boolean).join(' / ')||'یافت نشد';
    refresh(); }catch(err){ toast(err.message,true); } }
async function syncExternalTraffic(){
  try{ await saveSettings();
    const d=await api('/api/settings/external-traffic/sync','POST',{});
    toast('ترافیک خارجی همگام شد: '+fmtBytes(d.used||0)); refresh(); }
  catch(err){ toast(err.message,true); } }
async function issuePanelCertificate(){
  try{ await saveSettings();
    const d=await api('/api/settings/certificate/issue','POST',
      {domain:document.querySelector('[data-setting="panel_cert_domain"]').value,
       email:document.querySelector('[data-setting="acme_email"]').value});
    toast('گواهی صادر شد؛ پنل را ری‌استارت کنید'); refresh(); }
  catch(err){ toast(err.message,true); } }
async function selfSignedPanelCertificate(){
  try{ const d=await api('/api/settings/certificate/self-signed','POST',
      {domain:document.querySelector('[data-setting="panel_cert_domain"]').value});
    toast('گواهی Self-Signed ساخته شد؛ پنل را ری‌استارت کنید'); refresh(); }
  catch(err){ toast(err.message,true); } }
async function testLdap(){
  try{ await saveSettings();
    const d=await api('/api/settings/ldap/test','POST',{});
    $('ldapResult').textContent='اتصال سالم است؛ '+d.entries_seen+' ورودی دیده شد';
    toast('اتصال LDAP سالم است'); }
  catch(err){ $('ldapResult').textContent=err.message; toast(err.message,true); } }
async function notifyTest(){
  try{ await saveSettings();
    const d=await api('/api/server/notify-test','POST',{});
    if($('notifyResult'))$('notifyResult').textContent=JSON.stringify(d);
    toast('نتیجه تست: '+JSON.stringify(d)); }catch(e){ toast(e.message,true); } }
async function regenToken(){
  if(!confirm('توکن قبلی باطل می‌شود. ادامه؟'))return;
  try{ const d=await api('/api/settings','PUT',{regenerate_api_token:true});
    $('newToken').textContent=d.api_token||''; toast('توکن جدید ساخته شد'); refresh();
  }catch(e){ toast(e.message,true); } }
async function loadTokens(){
  try{ const rows=await api('/api/tokens');
    $('tokenList').innerHTML=(rows||[]).map(t=>'<div class="row"><span>'+esc(t.name||'')+' · '+esc(t.scopes||'')+'</span><button class="danger" onclick="delToken('+t.id+')">حذف</button></div>').join('')||'<p class="muted">توکنی نیست</p>';
  }catch(e){ $('tokenList').innerHTML=''; } }
async function createToken(){
  try{ const d=await api('/api/tokens','POST',{name:$('tokName').value,
      scopes:$('tokScopes').value,days:+$('tokDays').value});
    $('newToken').textContent=d.token; toast('توکن ساخته شد؛ فقط همین یک بار نمایش داده می‌شود');
    loadTokens(); }catch(e){ toast(e.message,true); } }
async function delToken(id){
  try{ await api('/api/tokens/'+id,'DELETE'); loadTokens(); }
  catch(e){ toast(e.message,true); } }
async function createGroup(){
  try{ await api('/api/groups','POST',{name:$('groupName').value});
    $('groupName').value=''; refresh(); }catch(e){ toast(e.message,true); } }
async function delGroup(id){
  try{ await api('/api/groups/'+id,'DELETE'); refresh(); }
  catch(e){ toast(e.message,true); } }
async function exportJson(){
  try{ const d=await api('/api/server/export');
    $('exportPre').textContent=JSON.stringify(d,null,2);
    $('exportPre').classList.remove('hidden');
  }catch(e){ toast(e.message,true); } }
function fileToBase64(file){ return new Promise((resolve,reject)=>{
  const reader=new FileReader();
  reader.onload=()=>resolve(String(reader.result).split(',')[1]);
  reader.onerror=reject; reader.readAsDataURL(file); }); }
async function restoreDb(input){
  if(!input.files.length)return;
  if(!confirm('دیتابیس فعلی با بکاپ جایگزین شود؟'))return;
  try{ const b64=await fileToBase64(input.files[0]);
    await api('/api/server/restore','POST',{db_base64:b64});
    toast('بازیابی انجام شد'); refresh();
  }catch(e){ toast(e.message,true); } }
async function importJson(input){
  if(!input.files.length)return;
  try{ const text=await input.files[0].text();
    const d=await api('/api/server/import','POST',JSON.parse(text));
    toast('ورودی: '+d.inbounds+' اینباند، '+d.clients+' کاربر'); refresh();
  }catch(e){ toast(e.message,true); } }

let outCurrentTab='basics';
function outTab(name){ if(name==='json'&&outCurrentTab!=='json')outJsonFromForm(true);
  outCurrentTab=name;
  document.querySelectorAll('[data-outtab]').forEach(b=>b.classList.toggle('active',b.dataset.outtab===name));
  document.querySelectorAll('[data-outpane]').forEach(p=>p.classList.toggle('hidden',p.dataset.outpane!==name)); }
function outSecurity(sec){ $('outSecurity').value=sec;
  document.querySelectorAll('[data-outsec]').forEach(b=>b.classList.toggle('active',b.dataset.outsec===sec));
  syncOutForm(); }
function syncOutForm(){ const proto=$('outProtocol').value,net=$('outTransmission').value,sec=$('outSecurity').value;
  document.querySelectorAll('[data-outproto]').forEach(el=>{
    el.classList.toggle('hidden',!el.dataset.outproto.split(' ').includes(proto)); });
  document.querySelectorAll('[data-outnet]').forEach(el=>{
    el.classList.toggle('hidden',!el.dataset.outnet.split(' ').includes(net)); });
  document.querySelectorAll('[data-outsecbox]').forEach(el=>{
    el.classList.toggle('hidden',!el.dataset.outsecbox.split(' ').includes(sec)); });
  document.querySelectorAll('[data-outsock]').forEach(el=>el.classList.toggle('hidden',!$('outSockopts').checked));
  document.querySelectorAll('[data-outmux]').forEach(el=>el.classList.toggle('hidden',!$('outMux').checked));
  const enc=$('outEncryption');
  if(proto==='vless'&&(!enc.value||enc.value==='auto'))enc.value='none';
  if(proto==='vmess'&&(!enc.value||enc.value==='none'))enc.value='auto';
  if(proto==='shadowsocks'&&(!enc.value||enc.value==='none'||enc.value==='auto'))enc.value='aes-128-gcm';
}
async function genOutUuid(){ try{ const d=await api('/api/server/generate-uuid','POST',{});
  $('outId').value=d.uuid; }catch(e){ toast(e.message,true); } }
function addOutMask(){ const preset=$('outMaskPreset').value; if(!preset)return;
  let arr=[]; try{ arr=JSON.parse($('outTcpMasks').value||'[]'); }catch(e){ toast('TCP Masks JSON معتبر نیست',true); return; }
  const masks={fragment:{type:'fragment',settings:{packets:'tlshello',length:'100-200',delay:'10-20'}},
    noise:{type:'noise',settings:{type:'rand',packet:'10-20',delay:'10-16'}},
    salamander:{type:'salamander',settings:{password:''}}};
  arr.push(masks[preset]); $('outTcpMasks').value=JSON.stringify(arr,null,2); }
function collectOutForm(){ let masks=null;
  if($('outTcpMasks').value.trim()){ try{ masks=JSON.parse($('outTcpMasks').value); }
    catch(e){ throw new Error('TCP Masks باید فهرست JSON باشد'); } }
  return {protocol:$('outProtocol').value,tag:$('outTag').value.trim(),
    send_through:$('outSendThrough').value.trim(),target_strategy:$('outTargetStrategy').value,
    chain_tag:$('outChainTag').value.trim(),address:$('outAddress').value.trim(),
    port:+$('outPort').value||443,id:$('outId').value.trim(),
    encryption:$('outEncryption').value.trim(),flow:$('outFlow').value,
    reverse_tag:$('outReverseTag').value.trim(),alter_id:+$('outAlterId').value||0,
    password:$('outPassword').value,username:$('outUsername').value.trim(),
    secret_key:$('outWgSecret').value.trim(),public_key:$('outWgPublic').value.trim(),
    local_address:$('outWgLocal').value.trim(),mtu:+$('outWgMtu').value||1420,
    response_type:$('outResponse').value,inbound_tag:$('outInboundTag').value.trim(),
    transmission:$('outTransmission').value,path:$('outPath').value.trim()||'/',
    host:$('outHost').value.trim(),service_name:$('outService').value.trim(),
    http_obfuscation:$('outHttpObfuscation').checked,security:$('outSecurity').value,
    sni:$('outSni').value.trim(),fingerprint:$('outFingerprint').value,
    allow_insecure:$('outAllowInsecure').checked,
    reality_public_key:$('outRealityPublic').value.trim(),
    reality_short_id:$('outRealityShort').value.trim(),spider_x:$('outSpiderX').value.trim()||'/',
    sockopts:$('outSockopts').checked,sockopt_mark:+$('outSockMark').value||0,
    sockopt_tproxy:$('outSockTproxy').value,sockopt_interface:$('outSockInterface').value.trim(),
    sockopt_tcp_fast_open:$('outSockFastOpen').checked,sockopt_tcp_mptcp:$('outSockMptcp').checked,
    tcp_masks:masks,mux:$('outMux').checked,mux_concurrency:+$('outMuxConcurrency').value,
    mux_xudp_concurrency:+$('outMuxXudp').value,mux_xudp_proxy_udp443:$('outMuxUdp443').value}; }
function outJsonFromForm(quiet){ try{ const d=collectOutForm();
    $('outJson').value=JSON.stringify({tag:d.tag||'out-1',protocol:d.protocol,
      sendThrough:d.send_through||undefined,
      settings:{_form:d}},null,2);
    if(!quiet)toast('JSON از فرم ساخته شد؛ برای ذخیره دقیق، تب JSON را ذخیره کنید');
  }catch(e){ if(!quiet)toast(e.message,true); } }
function outFormFromJson(){ try{ const o=JSON.parse($('outJson').value||'{}');
    fillOutForm(o); outTab('basics'); toast('فرم از JSON پر شد');
  }catch(e){ toast('JSON معتبر نیست',true); } }
function outAddr(o){ const s=o.settings||{};
  const v=(s.vnext||[])[0]||(s.servers||[])[0]||{};
  if(o.protocol==='wireguard')return ((s.peers||[])[0]||{}).endpoint||'';
  if(o.protocol==='freedom')return s.redirect||'مستقیم';
  if(o.protocol==='loopback')return s.inboundTag||'';
  return v.address?(v.address+(v.port?':'+v.port:'')):''; }
function renderOutbounds(){ const list=window._outbounds||[];
  const secs=list.filter(o=>(o.streamSettings||{}).security&&o.streamSettings.security!=='none').length;
  $('outboundStats').innerHTML=[['همه خروجی‌ها',list.length],
    ['پروتکل‌ها',new Set(list.map(o=>o.protocol)).size],['با TLS/Reality',secs]]
    .map(x=>'<div class="nodeStat"><b>'+esc(x[1])+'</b><span>'+esc(x[0])+'</span></div>').join('');
  $('outboundsJson').value=JSON.stringify(list,null,2);
  $('outboundList').innerHTML=list.length?list.map((o,i)=>{
    const st=o.streamSettings||{};
    return '<div class="nodeCard"><h3 class="ltr">'+esc(o.tag)+'</h3>'+
    '<span class="badge">'+esc(o.protocol)+'</span> '+
    (st.network?'<span class="badge">'+esc(st.network==='tcp'?'RAW':st.network)+'</span> ':'')+
    (st.security&&st.security!=='none'?'<span class="badge">'+esc(st.security)+'</span>':'')+
    '<div class="nodeMeta ltr">'+esc(outAddr(o))+
    (o.sendThrough?'<br>sendThrough: '+esc(o.sendThrough):'')+
    ((o.proxySettings||{}).tag?'<br>chain → '+esc(o.proxySettings.tag):'')+
    (o.mux&&o.mux.enabled?'<br>mux ×'+esc(o.mux.concurrency):'')+'</div>'+
    '<div class="nodeActions"><button class="small" onclick="editOutbound('+i+')">ویرایش</button>'+
    ((o.tag==='direct'||o.tag==='block')?'':'<button class="small danger" onclick="delOutbound('+i+')">حذف</button>')+
    '</div></div>'; }).join('')
    :'<p class="muted">هنوز خروجی‌ای نیست.</p>'; }
function fillOutForm(o){ const s=o.settings||{},st=o.streamSettings||{};
  const v=(s.vnext||[])[0]||{},srv=(s.servers||[])[0]||{},user=(v.users||srv.users||[])[0]||{};
  const set=(id,val)=>{ if(val!==undefined&&val!==null)$(id).value=val; };
  $('outOriginalTag').value=o.tag||''; set('outProtocol',o.protocol||'vless');
  set('outTag',o.tag); set('outSendThrough',o.sendThrough||'');
  set('outTargetStrategy',s.targetStrategy||s.domainStrategy||'');
  set('outChainTag',(o.proxySettings||{}).tag||'');
  set('outAddress',v.address||srv.address||s.address||
    (((s.peers||[])[0]||{}).endpoint||'').replace(/:\d+$/,''));
  set('outPort',v.port||srv.port||s.port||443);
  set('outId',user.id||''); set('outEncryption',user.encryption||user.security||srv.method||'none');
  set('outFlow',user.flow||srv.flow||''); set('outReverseTag',(s.reverse||{}).tag||'');
  set('outAlterId',user.alterId||0); set('outPassword',srv.password||user.pass||'');
  set('outUsername',user.user||'');
  set('outWgSecret',s.secretKey||''); set('outWgPublic',((s.peers||[])[0]||{}).publicKey||'');
  set('outWgLocal',(s.address||[])[0]||'10.5.0.2/32'); set('outWgMtu',s.mtu||1420);
  set('outResponse',(s.response||{}).type||'none'); set('outInboundTag',s.inboundTag||'');
  set('outTransmission',st.network==='tcp'||!st.network?'raw':st.network);
  const net=st.wsSettings||st.httpupgradeSettings||st.xhttpSettings||{};
  set('outPath',net.path||'/'); set('outHost',net.host||((net.headers||{}).Host)||'');
  set('outService',(st.grpcSettings||{}).serviceName||'grpc');
  $('outHttpObfuscation').checked=(((st.tcpSettings||{}).header||{}).type==='http');
  outSecurity(st.security||'none');
  const tls=st.tlsSettings||st.realitySettings||{};
  set('outSni',tls.serverName||''); set('outFingerprint',tls.fingerprint||'chrome');
  $('outAllowInsecure').checked=!!tls.allowInsecure;
  set('outRealityPublic',tls.publicKey||''); set('outRealityShort',tls.shortId||'');
  set('outSpiderX',tls.spiderX||'/');
  const so=st.sockopt||{}; $('outSockopts').checked=!!st.sockopt;
  set('outSockMark',so.mark||0); set('outSockTproxy',so.tproxy||'');
  set('outSockInterface',so.interface||'');
  $('outSockFastOpen').checked=!!so.tcpFastOpen; $('outSockMptcp').checked=!!so.tcpMptcp;
  $('outTcpMasks').value=(st.finalmask&&st.finalmask.tcp)?JSON.stringify(st.finalmask.tcp,null,2):'';
  $('outMux').checked=!!(o.mux&&o.mux.enabled);
  set('outMuxConcurrency',(o.mux||{}).concurrency??8);
  set('outMuxXudp',(o.mux||{}).xudpConcurrency??16);
  set('outMuxUdp443',(o.mux||{}).xudpProxyUDP443||'reject');
  $('outJson').value=JSON.stringify(o,null,2);
  $('outSaveBtn').textContent=o.tag?'ذخیره تغییرات خروجی':'ساخت خروجی';
  $('outCancelBtn').classList.toggle('hidden',!o.tag);
  syncOutForm(); }
function resetOutForm(){ fillOutForm({protocol:'vless',settings:{},streamSettings:{}});
  $('outOriginalTag').value=''; $('outTag').value=''; $('outAddress').value='';
  $('outId').value=''; $('outPassword').value=''; $('outResult').textContent='';
  $('outSaveBtn').textContent='ساخت خروجی'; $('outCancelBtn').classList.add('hidden');
  outTab('basics'); }
function editOutbound(i){ const o=(window._outbounds||[])[i]; if(!o)return;
  fillOutForm(JSON.parse(JSON.stringify(o))); outTab('basics');
  $('outboundForm').scrollIntoView({behavior:'smooth'}); }
async function delOutbound(i){ const o=(window._outbounds||[])[i]; if(!o)return;
  if(!confirm('خروجی '+o.tag+' حذف شود؟'))return;
  try{ await api('/api/server/outbounds/'+encodeURIComponent(o.tag),'DELETE');
    toast('خروجی حذف شد'); loadXrayTab(); refresh();
  }catch(e){ toast(e.message,true); } }
async function loadXrayTab(){ try{
    window._outbounds=await api('/api/server/outbounds'); renderOutbounds();
    const r=await api('/api/server/routing'); $('routingJson').value=JSON.stringify(r,null,2);
    await loadRoutingBasic();
    const t=await api('/api/server/xray-template'); $('templateJson').value=JSON.stringify(t,null,2);
  }catch(e){ toast(e.message,true); } }
function routeTab(name){ ['basic','rules','test','balancers'].forEach(n=>{
  $('routePane'+n[0].toUpperCase()+n.slice(1)).classList.toggle('hidden',n!==name);
  $('routeTab'+n[0].toUpperCase()+n.slice(1)).classList.toggle('active',n===name); }); }
function routeTargets(state){ return (state.outbounds||[]).concat(
  (state.balancers||[]).map(b=>b+' (Balancer)')); }
function fillRouteSelect(id,state,current,allowEmpty){ const sel=$(id); if(!sel)return;
  const opts=(allowEmpty?['']:[]).concat(state.outbounds||[],
    (state.balancers||[]).filter(b=>!(state.outbounds||[]).includes(b)));
  sel.innerHTML=opts.map(t=>'<option value="'+esc(t)+'">'+
    esc(t?(t+((state.balancers||[]).includes(t)&&!(state.outbounds||[]).includes(t)?' (Balancer)':'')):'خاموش')+'</option>').join('');
  sel.value=opts.includes(current)?current:(allowEmpty?'':(opts[0]||'')); }
async function loadRoutingBasic(){ const s=await api('/api/server/routing/basic');
  window._routeState=s; window._routeRules=s.rules||[]; const b=s.basic||{};
  fillRouteSelect('routeDefault',s,b.default_outbound||'direct',false);
  fillRouteSelect('routeIpv4',s,b.ipv4_outbound||'',true);
  fillRouteSelect('ruleOutbound',s,'direct',false);
  $('routeBlockTorrent').checked=!!b.block_bittorrent;
  $('routeBlockIps').value=(b.block_ips||[]).join(', ');
  $('routeBlockDomains').value=(b.block_domains||[]).join(', ');
  $('routeDirectIps').value=(b.direct_ips||[]).join(', ');
  $('routeDirectDomains').value=(b.direct_domains||[]).join(', ');
  $('routeDomainStrategy').value=b.domain_strategy||'IPIfNonMatch';
  renderRouteRules(); renderBalancers(); }
function routePreset(id,value){ const el=$(id); const cur=el.value.split(/[,\s]+/).filter(Boolean);
  if(!cur.includes(value))cur.push(value); el.value=cur.join(', '); }
async function saveRoutingBasic(){ try{ const r=await api('/api/server/routing/basic','PUT',{basic:{
    default_outbound:$('routeDefault').value,
    block_bittorrent:$('routeBlockTorrent').checked,
    block_ips:$('routeBlockIps').value, block_domains:$('routeBlockDomains').value,
    direct_ips:$('routeDirectIps').value, direct_domains:$('routeDirectDomains').value,
    ipv4_outbound:$('routeIpv4').value, domain_strategy:$('routeDomainStrategy').value}});
    $('routeBasicResult').textContent=(r.warnings||[]).join(' ');
    toast('مسیریابی پایه ذخیره و روی Xray اعمال شد'); loadXrayTab();
  }catch(e){ toast(e.message,true); } }
function ruleSummary(r){ const bits=[];
  if(r.domain)bits.push('دامنه: '+r.domain.join(', '));
  if(r.ip)bits.push('IP: '+r.ip.join(', '));
  if(r.port)bits.push('پورت: '+r.port);
  if(r.network)bits.push('شبکه: '+(Array.isArray(r.network)?r.network.join(','):r.network));
  if(r.protocol)bits.push('پروتکل: '+r.protocol.join(', '));
  if(r.inboundTag)bits.push('اینباند: '+r.inboundTag.join(', '));
  if(r.user)bits.push('کاربر: '+r.user.join(', '));
  return bits.join(' · ')||'همه ترافیک'; }
function renderRouteRules(){ const list=window._routeRules||[];
  $('routeRuleList').innerHTML=list.length?list.map((r,i)=>
    '<div class="nodeCard"><b>'+(i+1)+'. '+esc(r.ruleTag||'قانون بدون نام')+'</b>'+
    '<span class="muted">'+esc(ruleSummary(r))+'</span>'+
    '<span>← '+esc(r.outboundTag||r.balancerTag||'')+'</span>'+
    '<div class="nodeActions"><button class="small" onclick="moveRouteRule('+i+',-1)">↑</button>'+
    '<button class="small" onclick="moveRouteRule('+i+',1)">↓</button>'+
    '<button class="small" onclick="editRouteRule('+i+')">ویرایش</button>'+
    '<button class="small danger" onclick="delRouteRule('+i+')">حذف</button></div></div>').join('')
    :'<p class="muted">هنوز قانون سفارشی‌ای نیست.</p>'; }
function collectRouteRule(){ const rule={type:'field',outboundTag:$('ruleOutbound').value};
  const tag=$('ruleTag').value.trim(); if(tag)rule.ruleTag=tag;
  const put=(k,id)=>{ const v=$(id).value.trim(); if(v)rule[k]=v; };
  put('domain','ruleDomains'); put('ip','ruleIps'); put('port','rulePort');
  put('network','ruleNetwork'); put('protocol','ruleProtocol');
  put('inboundTag','ruleInbounds'); put('user','ruleUsers'); return rule; }
function resetRuleForm(){ window._ruleEdit=-1;
  ['ruleTag','ruleDomains','ruleIps','rulePort','ruleProtocol','ruleInbounds','ruleUsers']
    .forEach(id=>$(id).value=''); $('ruleNetwork').value='';
  $('ruleAddBtn').textContent='افزودن قانون'; $('ruleCancelBtn').classList.add('hidden'); }
function addRouteRule(){ const rule=collectRouteRule();
  if(window._ruleEdit>=0)window._routeRules[window._ruleEdit]=rule;
  else window._routeRules.push(rule);
  resetRuleForm(); renderRouteRules(); toast('قانون در لیست نشست؛ «ذخیره قوانین» را بزنید'); }
function editRouteRule(i){ const r=window._routeRules[i]; if(!r)return; window._ruleEdit=i;
  $('ruleTag').value=r.ruleTag||''; $('ruleOutbound').value=r.outboundTag||r.balancerTag||'direct';
  $('ruleDomains').value=(r.domain||[]).join(', '); $('ruleIps').value=(r.ip||[]).join(', ');
  $('rulePort').value=r.port||'';
  $('ruleNetwork').value=Array.isArray(r.network)?r.network.join(','):(r.network||'');
  $('ruleProtocol').value=(r.protocol||[]).join(', ');
  $('ruleInbounds').value=(r.inboundTag||[]).join(', ');
  $('ruleUsers').value=(r.user||[]).join(', ');
  $('ruleAddBtn').textContent='ثبت ویرایش قانون'; $('ruleCancelBtn').classList.remove('hidden'); }
function delRouteRule(i){ window._routeRules.splice(i,1); renderRouteRules(); }
function moveRouteRule(i,dir){ const j=i+dir, list=window._routeRules;
  if(j<0||j>=list.length)return; const t=list[i]; list[i]=list[j]; list[j]=t; renderRouteRules(); }
function balancerStrategyLabel(t){ return {random:'Random',roundRobin:'Round Robin',
  leastPing:'Least Ping',leastLoad:'Least Load'}[t]||t||'Random'; }
function renderBalancerSelectors(selected){ const state=window._routeState||{};
  const sel=selected||[];
  $('balancerSelector').innerHTML=(state.outbounds||[]).map(t=>
    '<label class="row" style="gap:6px"><input type="checkbox" class="balancerSel" value="'+
    esc(t)+'" style="width:auto"'+(sel.includes(t)?' checked':'')+'> '+esc(t)+'</label>').join('')
    ||'<span class="muted">اول یک خروجی بسازید.</span>';
  const original=$('balancerOriginalTag').value;
  const opts=[''].concat(state.outbounds||[],
    (state.balancers||[]).filter(b=>b!==original&&!(state.outbounds||[]).includes(b)));
  const cur=$('balancerFallback').value;
  $('balancerFallback').innerHTML=opts.map(t=>'<option value="'+esc(t)+'">'+
    esc(t?(t+((state.balancers||[]).includes(t)?' (Balancer)':'')):'(هیچ)')+'</option>').join('');
  $('balancerFallback').value=opts.includes(cur)?cur:''; }
function renderBalancers(){ const state=window._routeState||{};
  const list=state.balancer_details||[];
  renderBalancerSelectors([...document.querySelectorAll('.balancerSel:checked')].map(c=>c.value));
  $('balancerList').innerHTML=list.length?list.map((b,i)=>
    '<div class="nodeCard"><b>⚖️ '+esc(b.tag)+'</b>'+
    '<span class="muted">'+esc(balancerStrategyLabel(b.strategy&&b.strategy.type))+
    ' · انتخاب‌گر: '+esc((b.selector||[]).join(', '))+'</span>'+
    '<span>Fallback: '+esc(b.fallbackTag||'(هیچ)')+'</span>'+
    '<div class="nodeActions"><button class="small" onclick="editBalancer('+i+')">ویرایش</button>'+
    '<button class="small danger" onclick="delBalancer('+i+')">حذف</button></div></div>').join('')
    :'<p class="muted">هنوز بالانسری ساخته نشده است.</p>'; }
function resetBalancerForm(){ $('balancerOriginalTag').value=''; $('balancerTag').value='';
  $('balancerStrategy').value='random'; $('balancerSelectorPrefix').value='';
  $('balancerFallback').value=''; $('balancerResult').textContent='';
  $('balancerSaveBtn').textContent='ایجاد بالانسر';
  $('balancerCancelBtn').classList.add('hidden'); renderBalancerSelectors([]); }
function editBalancer(i){ const b=((window._routeState||{}).balancer_details||[])[i];
  if(!b)return; $('balancerOriginalTag').value=b.tag; $('balancerTag').value=b.tag;
  $('balancerStrategy').value=(b.strategy&&b.strategy.type)||'random';
  const outs=(window._routeState||{}).outbounds||[];
  $('balancerSelectorPrefix').value=(b.selector||[]).filter(s=>!outs.includes(s)).join(', ');
  renderBalancerSelectors((b.selector||[]).filter(s=>outs.includes(s)));
  $('balancerFallback').value=b.fallbackTag||'';
  $('balancerSaveBtn').textContent='ذخیره بالانسر';
  $('balancerCancelBtn').classList.remove('hidden');
  $('routePaneBalancers').scrollIntoView({behavior:'smooth'}); }
async function saveBalancer(){ try{
    const selector=[...document.querySelectorAll('.balancerSel:checked')].map(c=>c.value)
      .concat($('balancerSelectorPrefix').value.split(/[,\s]+/).filter(Boolean));
    const body={tag:$('balancerTag').value.trim(),strategy:$('balancerStrategy').value,
      selector:[...new Set(selector)],fallbackTag:$('balancerFallback').value};
    const original=$('balancerOriginalTag').value;
    if(original)await api('/api/server/routing/balancers/'+encodeURIComponent(original),'PUT',body);
    else await api('/api/server/routing/balancers','POST',body);
    toast('بالانسر ذخیره و روی Xray اعمال شد'); resetBalancerForm(); loadXrayTab();
  }catch(e){ toast(e.message,true); } }
async function delBalancer(i){ const b=((window._routeState||{}).balancer_details||[])[i];
  if(!b||!confirm('بالانسر '+b.tag+' حذف شود؟'))return;
  try{ await api('/api/server/routing/balancers/'+encodeURIComponent(b.tag),'DELETE');
    toast('بالانسر حذف شد'); resetBalancerForm(); loadXrayTab();
  }catch(e){ toast(e.message,true); } }
async function saveRoutingRules(){ try{
    await api('/api/server/routing/rules','PUT',{rules:window._routeRules||[]});
    toast('قوانین مسیریابی ذخیره و روی Xray اعمال شد'); loadXrayTab();
  }catch(e){ toast(e.message,true); } }
async function testRouting(){ try{ const r=await api('/api/server/routing/test','POST',{
    domain:$('routeTestDomain').value, ip:$('routeTestIp').value,
    port:+$('routeTestPort').value||0, network:$('routeTestNetwork').value,
    protocol:$('routeTestProtocol').value, inbound_tag:$('routeTestInbound').value,
    user:$('routeTestUser').value});
    const pre=$('routeTestResult'); pre.classList.remove('hidden');
    pre.textContent='خروجی: '+(r.target||'-')+
      (r.balancer_tag?' (Balancer)':'')+'\nقانون: '+
      (r.matched?((r.rule_tag||('#'+(r.rule_index+1)))):'بدون قانون منطبق')+
      '\n'+r.reason+
      ((r.maybe&&r.maybe.length)?'\nاحتمالی (Geo): '+
        r.maybe.map(m=>(m.rule_tag||('#'+(m.rule_index+1)))+' ← '+m.target).join('، '):'');
  }catch(e){ toast(e.message,true); } }
async function saveOutbounds(){ try{ const arr=JSON.parse($('outboundsJson').value||'[]');
    await api('/api/server/outbounds','PUT',{outbounds:arr});
    toast('خروجی‌ها ذخیره شد'); loadXrayTab(); refresh();
  }catch(e){ toast(e.message,true); } }
async function addOutboundLink(){ const link=$('outboundLink').value.trim(); if(!link)return;
  try{ await api('/api/server/outbounds','POST',{link:link});
    $('outboundLink').value=''; toast('خروجی از لینک اضافه شد'); loadXrayTab(); refresh();
  }catch(e){ toast(e.message,true); } }
async function saveRouting(){ try{ const r=JSON.parse($('routingJson').value||'{}');
    await api('/api/server/routing','PUT',{routing:r}); toast('مسیریابی ذخیره شد');
  }catch(e){ toast(e.message,true); } }
async function saveTemplate(){ try{ const t=JSON.parse($('templateJson').value||'{}');
    await api('/api/server/xray-template','PUT',{template:t});
    toast('قالب ذخیره شد'); loadXrayTab();
  }catch(e){ toast(e.message,true); } }
async function loadXrayConfig(){ try{ const c=await api('/api/server/xray-config');
    const pre=$('xrayConfigPre'); pre.classList.remove('hidden');
    pre.textContent=JSON.stringify(c,null,2);
  }catch(e){ toast(e.message,true); } }
$('outboundForm').onsubmit=async e=>{ e.preventDefault();
  try{ const original=$('outOriginalTag').value;
    let body;
    if(outCurrentTab==='json'){ const o=JSON.parse($('outJson').value||'{}'); body=(o.settings&&o.settings._form)?o.settings._form:{outbound:o}; }
    else body=collectOutForm();
    const r=original?await api('/api/server/outbounds/'+encodeURIComponent(original),'PUT',body)
                    :await api('/api/server/outbounds','POST',body);
    $('outResult').textContent='ذخیره شد: '+(r.outbound?r.outbound.tag:'');
    toast('خروجی ذخیره و روی Xray اعمال شد'); resetOutForm(); loadXrayTab(); refresh();
  }catch(err){ toast(err.message,true); } };
syncOutForm();
async function loadAdvanced(){
  const opts=inbounds.map(i=>'<option value="'+i.id+'">'+esc(i.remark||i.tag)+
    ' ('+esc(i.protocol)+':'+i.port+')</option>').join('');
  $('tplInbound').innerHTML=opts; $('csvInbound').innerHTML=opts;
  loadDoctor(); loadAnalytics(); loadPresets(); loadTemplates();
  loadBackups(); loadTotp(); loadAudit(); loadSubAccess();
}
async function loadDoctor(){
  try{ const d=await api('/api/server/doctor');
    $('doctorScore').textContent='امتیاز سلامت: '+d.score+' از ۱۰۰';
    const icon={ok:'✅',warn:'⚠️',error:'⛔'};
    $('doctorList').innerHTML=d.checks.map(c=>'<div class="row"><span>'+
      (icon[c.level]||'')+' '+esc(c.message)+'</span>'+
      (c.fix?'<span class="muted">'+esc(c.fix)+'</span>':'')+'</div>').join('');
  }catch(e){ toast(e.message,true); } }
async function loadAnalytics(){
  try{ const d=await api('/api/server/analytics?days=30');
    $('analyticsSummary').textContent='کاربران فعال: '+d.active+
      ' | آنلاین: '+d.online+' | انقضا تا ۷ روز: '+d.expiring_7d.length;
    $('forecastTable').innerHTML='<tr><th>کاربر</th><th>مصرف</th><th>باقی‌مانده</th>'+
      '<th>میانگین روزانه</th><th>روز تا اتمام (پیش‌بینی)</th><th>ریسک</th></tr>'+
      d.forecast.slice(0,20).map(f=>'<tr><td>'+esc(f.name)+'</td><td>'+
        fmtBytes(f.used)+'</td><td>'+(f.remaining===null?'نامحدود':fmtBytes(f.remaining))+
        '</td><td>'+fmtBytes(f.avg_daily_bytes)+'</td><td>'+
        (f.days_left_estimate===null?'—':f.days_left_estimate)+'</td><td>'+
        esc(f.risk)+'</td></tr>').join('');
    $('topClients').textContent='پرمصرف‌ترین‌ها: '+d.top_clients.map(
      c=>c.name+' ('+fmtBytes(c.used)+')').join('، ');
  }catch(e){ toast(e.message,true); } }
async function loadPresets(){
  try{ const presets=await api('/api/server/presets');
    $('presetList').innerHTML=presets.map(pr=>'<div class="card" style="margin:0">'+
      '<b>'+esc(pr.title)+'</b><p class="muted">'+esc(pr.description)+'</p>'+
      '<button class="primary small" onclick="createPreset(\''+pr.key+'\')">ساخت اینباند</button></div>').join('');
  }catch(e){ toast(e.message,true); } }
async function createPreset(key){
  const body={};
  if($('presetPort').value) body.port=+$('presetPort').value;
  if($('presetHost').value) body.host=$('presetHost').value;
  if($('presetCert').value) body.tls_cert=$('presetCert').value;
  if($('presetKey').value) body.tls_key=$('presetKey').value;
  try{ const d=await api('/api/server/presets/'+key,'POST',body);
    toast('اینباند ساخته شد: '+(d.remark||d.tag)+' پورت '+d.port); refresh();
  }catch(e){ toast(e.message,true); } }
async function loadTemplates(){
  try{ const templates=await api('/api/templates');
    $('templateList').innerHTML=templates.length?templates.map(t=>
      '<div class="row"><span><b>'+esc(t.name)+'</b> — '+t.quota_gb+'GB / '+
      t.days+' روز</span><button class="small primary" onclick="applyTemplate('+t.id+
      ')">ساخت کاربر با این قالب</button><button class="small danger" onclick="delTemplate('+
      t.id+')">حذف قالب</button></div>').join(''):'<span class="muted">قالبی نیست</span>';
  }catch(e){ toast(e.message,true); } }
$('templateForm').onsubmit=async e=>{ e.preventDefault();
  try{ await api('/api/templates','POST',{name:$('tplName').value,
      quota_gb:+$('tplGb').value,days:+$('tplDays').value,
      limit_ip:+$('tplLimitIp').value,flow:$('tplFlow').value,
      reset_days:+$('tplResetDays').value});
    toast('قالب ساخته شد'); loadTemplates();
  }catch(err){ toast(err.message,true); } };
async function applyTemplate(id){
  const name=$('tplClientName').value.trim();
  if(!name){ toast('نام کاربر جدید را وارد کنید',true); return; }
  try{ const d=await api('/api/templates/'+id+'/apply','POST',
      {inbound_id:+$('tplInbound').value,name:name});
    toast('کاربر ساخته شد: '+d.name); refresh();
  }catch(e){ toast(e.message,true); } }
async function delTemplate(id){
  try{ await api('/api/templates/'+id,'DELETE'); loadTemplates(); }
  catch(e){ toast(e.message,true); } }
async function loadBackups(){
  try{ const backups=await api('/api/server/backups');
    $('backupList').innerHTML=backups.length?backups.map(b=>
      '<div class="row"><span class="ltr">'+esc(b.name)+'</span><span class="muted">'+
      fmtBytes(b.size)+' — '+new Date(b.ts*1000).toLocaleString('fa-IR')+
      '</span><a class="btn small" href="__TIZROPANEL_BASE__/api/server/backups/'+encodeURIComponent(b.name)+
      '">دانلود</a><button class="small danger" onclick="delBackup(\''+b.name+
      '\')">حذف</button></div>').join(''):'<span class="muted">بکاپ خودکاری نیست</span>';
  }catch(e){ toast(e.message,true); } }
async function delBackup(name){
  try{ await api('/api/server/backups/'+encodeURIComponent(name),'DELETE');
    loadBackups(); }catch(e){ toast(e.message,true); } }
async function runAutomation(force){
  try{ const d=await api('/api/server/automation/run','POST',
      {force_backup:!!force});
    $('automationResult').textContent=(d.backup?'بکاپ ساخته شد: '+d.backup+' | ':'')+
      (d.backup_telegram&&d.backup_telegram.sent?'به تلگرام ارسال شد ✅ | ':'')+
      (d.backup_telegram&&d.backup_telegram.error?'ارسال تلگرام ناموفق: '+d.backup_telegram.error+' | ':'')+
      'هشدارها: '+d.alerts.length;
    loadBackups(); loadAlerts();
  }catch(e){ toast(e.message,true); } }
async function loadTotp(){
  try{ const d=await api('/api/server/totp');
    $('totpState').textContent=d.enabled?
      'ورود دومرحله‌ای فعال است ✅':'ورود دومرحله‌ای خاموش است';
  }catch(e){} }
async function totpSetup(){
  try{ const d=await api('/api/server/totp/setup','POST',{});
    $('totpSecret').textContent=d.secret;
    showQr(d.uri,'QR ورود دومرحله‌ای');
    toast('کلید را در اپ Authenticator ثبت و کد را وارد کنید');
  }catch(e){ toast(e.message,true); } }
async function totpEnable(){
  try{ await api('/api/server/totp/enable','POST',{code:$('totpCode').value});
    toast('2FA فعال شد'); loadTotp();
  }catch(e){ toast(e.message,true); } }
async function totpDisable(){
  try{ await api('/api/server/totp/disable','POST',
      {password:$('totpPass').value,code:$('totpCode').value});
    toast('2FA غیرفعال شد'); loadTotp();
  }catch(e){ toast(e.message,true); } }
async function importCsv(){
  try{ const d=await api('/api/clients/import-csv','POST',
      {csv:$('csvText').value,inbound_id:+$('csvInbound').value||null});
    $('csvResult').textContent='ساخته شد: '+d.created.length+
      (d.errors.length?' | خطاها: '+d.errors.join('؛ '):'');
    refresh();
  }catch(e){ toast(e.message,true); } }
async function loadAudit(){
  try{ const rows=await api('/api/server/audit?limit=100');
    $('auditTable').innerHTML='<tr><th>زمان</th><th>کاربر</th><th>اقدام</th><th>IP</th></tr>'+
      rows.map(r=>'<tr><td>'+new Date(r.ts*1000).toLocaleString('fa-IR')+
        '</td><td>'+esc(r.actor)+'</td><td class="ltr">'+esc(r.action)+
        '</td><td class="ltr">'+esc(r.ip)+'</td></tr>').join('');
  }catch(e){ toast(e.message,true); } }
async function loadSubAccess(){
  try{ const rows=await api('/api/server/sub-access?limit=100');
    $('subAccessTable').innerHTML='<tr><th>زمان</th><th>Sub ID</th><th>IP</th><th>فرمت</th><th>برنامه</th></tr>'+
      rows.map(r=>'<tr><td>'+new Date(r.ts*1000).toLocaleString('fa-IR')+
        '</td><td class="ltr">'+esc(r.sub_id)+'</td><td class="ltr">'+esc(r.ip)+
        '</td><td>'+esc(r.format)+'</td><td class="ltr">'+esc(r.user_agent)+
        '</td></tr>').join('');
  }catch(e){ toast(e.message,true); } }
async function checkAllNodes(){
  try{ const rows=await api('/api/nodes/check-all','POST',{});
    $('nodeCheckResult').textContent=rows.map(r=>r.name+': '+r.status).join(' | ');
    refresh();
  }catch(e){ toast(e.message,true); } }
$('passForm').onsubmit=async e=>{ e.preventDefault();
  try{ await api('/api/settings','PUT',{current_password:$('curPass').value,
    new_password:$('newPass').value}); toast('رمز تغییر کرد'); e.target.reset();
  }catch(err){ toast(err.message,true); } };
const BASE='__TIZROPANEL_BASE__';
async function loadApiDocs(){ try{ const rows=await api('/api/docs');
  $('apiDocs').innerHTML='<table><tr><th>Method</th><th>Path</th></tr>'+rows.map(r=>'<tr><td class="ltr">'+esc(r.method)+'</td><td class="ltr"><code>'+esc(r.path)+'</code></td></tr>').join('')+'</table>';
}catch(e){ toast(e.message,true); } }
async function realityScan(){ try{ const d=await api('/api/server/reality-scan','POST',{host:$('toolHost').value,port:+$('toolPort').value});
  $('toolOut').textContent=JSON.stringify(d,null,2); }catch(e){ toast(e.message,true); } }
async function portCheck(){ try{ const d=await api('/api/server/port-check','POST',{host:$('toolHost').value,port:+$('toolPort').value});
  $('toolOut').textContent=JSON.stringify(d,null,2); }catch(e){ toast(e.message,true); } }
async function updateGeo(){ try{ const d=await api('/api/server/update-geo','POST',{});
  $('toolOut').textContent=JSON.stringify(d,null,2); toast('Geo به‌روز شد'); }catch(e){ toast(e.message,true); } }
async function loadGeo(){ try{ const d=await api('/api/server/geo-categories');
  $('toolOut').textContent=JSON.stringify(d,null,2); }catch(e){ toast(e.message,true); } }
async function addOutboundPreset(){ try{ await api('/api/server/outbounds/preset','POST',
  {key:$('obPreset').value,tag:$('obTag').value,endpoint:$('obEndpoint').value,
   private_key:$('obPriv').value,public_key:$('obPub').value,chain_tag:$('obChain').value});
  toast('خروجی اضافه شد'); }catch(e){ toast(e.message,true); } }
function closePalette(){ $('palette').classList.add('hidden'); }
document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){ e.preventDefault();
    $('palette').classList.remove('hidden'); $('paletteInput').focus(); }
  if(e.key==='Escape') closePalette(); });
$('paletteInput').addEventListener('input',async e=>{
  const q=e.target.value.trim(); if(!q){ $('paletteResult').innerHTML=''; return; }
  const tabs=[['dash','داشبورد'],['inbounds','اینباندها'],['clients','کاربران'],['xray','کانفیگ Xray'],['logs','لاگ‌ها'],['nodes','نودها'],['hosts','هاست‌ها'],['advanced','پیشرفته'],['settings','تنظیمات'],['api','API']];
  let html=tabs.filter(t=>t[1].indexOf(q)>=0||t[0].indexOf(q.toLowerCase())>=0)
    .map(t=>'<button class="small" onclick="closePalette();show(\''+t[0]+'\')">'+t[1]+'</button>').join('');
  try{ const r=await api('/api/search?q='+encodeURIComponent(q));
    html+='<p class="muted">اینباندها: '+r.inbounds.map(i=>esc(i.remark||i.tag)).join('، ')+
      '<br>کاربران: '+r.clients.map(c=>esc(c.name)).join('، ')+'</p>'; }catch(err){}
  $('paletteResult').innerHTML=html; });
const I18N={dash:'Dashboard',inbounds:'Inbounds',clients:'Clients',xray:'Xray Config',logs:'Logs',nodes:'Nodes',hosts:'Hosts',advanced:'Advanced',settings:'Settings',api:'API'};
function applyLang(lang){ document.documentElement.lang=lang;
  document.documentElement.dir=lang==='en'?'ltr':'rtl';
  document.querySelectorAll('#mainNav button[data-tab]').forEach(b=>{
    if(!b.dataset.fa) b.dataset.fa=b.textContent;
    b.textContent=lang==='en'?(I18N[b.dataset.tab]||b.dataset.fa):b.dataset.fa; });
  $('langBtn').textContent=lang==='en'?'فا':'EN';
  localStorage.setItem('tizropanel_lang',lang); }
function toggleLang(){ applyLang(localStorage.getItem('tizropanel_lang')==='en'?'fa':'en'); }
applyLang(localStorage.getItem('tizropanel_lang')||'fa');
if('serviceWorker' in navigator){ navigator.serviceWorker.register(BASE+'/sw.js').catch(()=>{}); }

(async()=>{ try{ const st=await api('/api/status');
  if(st.csrf_token){ csrf=st.csrf_token; sessionStorage.setItem('tizropanel_csrf',csrf); }
  showApp(); }catch(e){ showLogin(); } })();
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------
def make_handler(panel):
    # The embedded UI is ~200 KB; build its bytes, ETag and gzip form
    # once per process instead of re-encoding/re-compressing per hit.
    _index_cache = {}

    def index_payload():
        if "body" not in _index_cache:
            body = INDEX_HTML.replace(
                "__TIZROPANEL_BASE__", panel.config.base_path).encode("utf-8")
            _index_cache["body"] = body
            _index_cache["gzip"] = gzip.compress(
                body, compresslevel=6, mtime=0)
            _index_cache["etag"] = '"%s"' % hashlib.sha256(
                body).hexdigest()[:32]
        return (_index_cache["body"], _index_cache["gzip"],
                _index_cache["etag"])

    class Handler(BaseHTTPRequestHandler):
        server_version = "TizroPanel/1.0"
        protocol_version = "HTTP/1.1"
        # Free threads stuck on slow/idle clients instead of letting
        # them pile up on a small server.
        timeout = 30

        def setup(self):
            BaseHTTPRequestHandler.setup(self)
            try:
                self.connection.setsockopt(
                    socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

        def log_message(self, fmt, *args):
            # Successful requests are already in the panel audit log;
            # writing every one to stderr floods journald on Ubuntu.
            # Errors always log; TIZROPANEL_ACCESS_LOG=1 restores full logs.
            status = getattr(self, "_status", 0) or 0
            if not panel.config.access_log and 200 <= status < 400:
                return
            sys.stderr.write("%s - %s\n" % (self.address_string(),
                                            fmt % args))

        # ----- plumbing ----------------------------------------------------
        def _send(self, status, body, content_type="application/json",
                  extra_headers=None, _gzip_body=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            extra_headers = dict(extra_headers or {})
            compressible = content_type.startswith(
                ("text/", "application/json", "application/manifest",
                 "image/svg+xml"))
            if (status == 200 and len(body) >= 1024 and compressible
                    and "Content-Encoding" not in extra_headers
                    and "gzip" in (self.headers.get(
                        "Accept-Encoding") or "").lower()):
                body = (_gzip_body if _gzip_body is not None else
                        gzip.compress(body, compresslevel=6, mtime=0))
                extra_headers["Content-Encoding"] = "gzip"
                extra_headers.setdefault("Vary", "Accept-Encoding")
            self._status = status
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if panel.config.ssl_cert and panel.get_setting(
                    "panel_hsts") in ("1", "true"):
                self.send_header(
                    "Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains")
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status, data, extra_headers=None):
            self._send(status, json.dumps(data, ensure_ascii=False),
                       "application/json; charset=utf-8", extra_headers)

        def _ok(self, data, status=200, extra_headers=None):
            self._json(status, {"success": True, "data": data},
                       extra_headers)

        def _error(self, status, message):
            self._json(status, {"success": False, "error": message})

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise ApiError(400, "invalid Content-Length")
            if length < 0:
                raise ApiError(400, "invalid Content-Length")
            limit = MAX_BODY * 64 if "/api/server/restore" in (self.path or "") else MAX_BODY
            if length > limit:
                raise ApiError(413, "request body too large")
            raw = self.rfile.read(length) if length else b""
            if not raw:
                return {}
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/x-www-form-urlencoded" in ctype:
                parsed = parse_qs(raw.decode("utf-8", "replace"))
                return {k: v[0] for k, v in parsed.items()}
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise ApiError(400, "invalid JSON body")
            if not isinstance(data, dict):
                raise ApiError(400, "JSON body must be an object")
            return data

        def _cookie(self, name):
            header = self.headers.get("Cookie") or ""
            for part in header.split(";"):
                if "=" in part:
                    key, value = part.strip().split("=", 1)
                    if key == name:
                        return value
            return ""

        def _peer_ip(self):
            return self.client_address[0] if self.client_address else ""

        def _trusted_proxy(self):
            return _ip_in_cidrs(
                self._peer_ip(),
                panel.panel_settings().get("trusted_proxy_cidrs"))

        def _client_ip(self):
            if self._trusted_proxy():
                forwarded = self.headers.get("X-Forwarded-For") or ""
                first = forwarded.split(",")[0].strip()
                if first:
                    return first
                real = self.headers.get("X-Real-IP") or ""
                if real:
                    return real.strip()
            return self._peer_ip()

        def _forwarded_proto(self):
            if self._trusted_proxy():
                return (self.headers.get("X-Forwarded-Proto")
                        or "").strip().lower()
            return ""

        def _auth(self):
            """Returns ('bearer', None) | ('cookie', payload) | None.
            Mutating cookie requests must carry the CSRF token."""
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
                scopes = panel.check_api_token(supplied)
                if scopes:
                    return ("bearer", {"scopes": scopes})
                return None
            payload = panel.parse_session(self._cookie("session"))
            if payload:
                return ("cookie", payload)
            return None

        def _require_auth(self):
            auth = self._auth()
            if not auth:
                raise ApiError(401, "unauthorized")
            kind, payload = auth
            if kind == "bearer" and self.command not in ("GET", "HEAD"):
                scopes = (payload or {}).get("scopes") or []
                if "write" not in scopes and "admin" not in scopes:
                    raise ApiError(403, "API token is read-only")
            if kind == "bearer":
                scopes = (payload or {}).get("scopes") or []
                path = (self.path or "").split("?")[0]
                # strip base path prefix for matching
                admin_prefixes = ("/api/backup", "/api/settings",
                                  "/api/tokens", "/api/server/export",
                                  "/api/server/backups",
                                  "/api/server/xray-config",
                                  "/api/server/restore",
                                  "/api/server/import",
                                  "/api/server/generate-cert",
                                  "/api/server/sidecars")
                if "admin" not in scopes and any(
                        admin_prefixes[i] in path
                        for i in range(len(admin_prefixes))):
                    raise ApiError(403, "API token lacks admin scope")
                if self.command in ("GET", "HEAD") and "read" not in scopes \
                        and "admin" not in scopes:
                    raise ApiError(403, "API token lacks read scope")
            if kind == "cookie" and self.command not in ("GET", "HEAD"):
                supplied = self.headers.get("X-CSRF-Token") or ""
                if not hmac.compare_digest(supplied,
                                           payload.get("csrf", "")):
                    raise ApiError(403, "invalid CSRF token")
            self._auth_info = auth
            return auth

        def _enrich_client(self, client):
            out = dict(client)
            host = self.headers.get("Host") or "127.0.0.1"
            scheme = "https" if self._forwarded_proto() == "https" \
                or panel.config.ssl_cert else "http"
            out["subscription_url"] = "%s://%s/sub/%s" % (
                scheme, host, client["sub_id"])
            public = panel.resolve_public_host(host)
            out["share_links"] = []
            out["attached_inbound_details"] = []
            for iid in client.get("inbound_ids") or [client["inbound_id"]]:
                inbound = panel.get_inbound(iid)
                if not inbound:
                    continue
                link = panel.share_link(client, inbound, public)
                out["attached_inbound_details"].append({
                    "id": inbound["id"],
                    "remark": inbound.get("remark") or inbound.get("tag"),
                    "protocol": inbound.get("protocol"),
                    "port": inbound.get("port"), "share_link": link})
                if link:
                    out["share_links"].append(link)
            out["share_link"] = out["share_links"][0] \
                if out["share_links"] else ""
            now = int(time.time())
            out["online"] = bool(client.get("last_online")
                                 and now - client["last_online"] <= 180)
            out["used"] = client["up"] + client["down"]
            return out

        def _enrich_inbound(self, inbound):
            out = dict(inbound)
            clients = panel.list_clients(inbound["id"])
            out["client_count"] = len(clients)
            out["clients_up"] = sum(c["up"] for c in clients)
            out["clients_down"] = sum(c["down"] for c in clients)
            return out

        # ----- routing -----------------------------------------------------
        def do_GET(self):
            self._dispatch()

        def do_POST(self):
            self._dispatch()

        def do_PUT(self):
            self._dispatch()

        def do_DELETE(self):
            self._dispatch()

        def _dispatch(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = parse_qs(parsed.query)
            base = panel.config.base_path
            if base:
                if path == base:
                    path = "/"
                elif path.startswith(base + "/"):
                    path = path[len(base):]
                elif path.startswith("/sub/") or path.startswith("/clash/") \
                        or path == "/healthz":
                    pass  # subscription stays reachable at root too
                else:
                    self._error(404, "not found")
                    return
            self._status = None
            self._auth_info = None
            listen_domain = getattr(panel.config, "listen_domain", "")
            if listen_domain and not (
                    path.startswith("/sub/")
                    or path.startswith("/clash/")
                    or path == "/healthz"):
                host_name = (self.headers.get("Host") or "").split(":")[0]
                if host_name.lower().rstrip(".") != listen_domain:
                    self._error(404, "not found")
                    return
            try:
                self._route(path, query)
                if self.command not in ("GET", "HEAD") \
                        and path.startswith("/api/") \
                        and path != "/api/login" \
                        and self._status and 200 <= self._status < 300:
                    actor = "api-token"
                    if self._auth_info and self._auth_info[0] == "cookie":
                        actor = self._auth_info[1].get("u", "admin")
                    panel.audit("%s %s" % (self.command, path),
                                actor=actor,
                                ip=self._client_ip())
            except ApiError as exc:
                # Body may be unread (auth errors); close to avoid
                # poisoning the keep-alive connection.
                self.close_connection = True
                self._error(exc.status, exc.message)
            except BrokenPipeError:
                pass
            except Exception as exc:  # never leak a stack trace
                sys.stderr.write("TizroPanel error: %r\n" % (exc,))
                try:
                    self._error(500, "internal error")
                except Exception:
                    pass

        def _route(self, path, query):
            method = self.command
            if path in ("/", "/login") and method == "GET":
                body, gz_body, etag = index_payload()
                headers = {"ETag": etag,
                           "Cache-Control": "private, no-cache"}
                if (self.headers.get("If-None-Match") or "").strip() \
                        in (etag, "*"):
                    return self._send(304, b"",
                                      "text/html; charset=utf-8", headers)
                return self._send(200, body,
                                  "text/html; charset=utf-8", headers,
                                  _gzip_body=gz_body)
            if path == "/manifest.webmanifest" and method == "GET":
                base = panel.config.base_path
                return self._send(200, json.dumps({
                    "name": "TizroPanel", "short_name": "TizroPanel",
                    "start_url": base + "/", "scope": base + "/",
                    "display": "standalone",
                    "background_color": "#08131a",
                    "theme_color": "#2ee6a8",
                    "icons": [{"src": base + "/icon.svg",
                               "sizes": "any",
                               "type": "image/svg+xml",
                               "purpose": "any"}]}),
                    "application/manifest+json; charset=utf-8")
            if path == "/icon.svg" and method == "GET":
                return self._send(
                    200,
                    "<svg xmlns='http://www.w3.org/2000/svg' "
                    "viewBox='0 0 100 100'><rect width='100' "
                    "height='100' rx='26' fill='#08131a'/>"
                    "<circle cx='50' cy='50' r='15' fill='#2ee6a8'/>"
                    "<ellipse cx='50' cy='50' rx='40' ry='17' fill='none' "
                    "stroke='#0e7c86' stroke-width='5' "
                    "transform='rotate(-24 50 50)'/>"
                    "<circle cx='84' cy='34' r='6' fill='#2ee6a8'/></svg>",
                    "image/svg+xml")
            if path == "/sw.js" and method == "GET":
                return self._send(
                    200,
                    "self.addEventListener('install',e=>"
                    "self.skipWaiting());"
                    "self.addEventListener('activate',e=>"
                    "e.waitUntil(clients.claim()));"
                    "self.addEventListener('fetch',e=>{"
                    "if(e.request.method!=='GET')return;"
                    "e.respondWith(fetch(e.request).catch(()=>"
                    "caches.match(e.request)));});",
                    "application/javascript; charset=utf-8")
            m = re.match(r"^/sub/([^/]+)/hwid-status$", path)
            if m and method == "GET":
                return self._ok(panel.hwid_status(unquote(m.group(1))))
            if path.startswith("/clash/") and method == "GET":
                query = dict(query)
                query["format"] = ["clash"]
                return self._subscription(unquote(path[7:]), query)
            if path == "/healthz" and method == "GET":
                return self._ok({"status": "ok"})
            if path.startswith("/sub/") and method == "GET":
                return self._subscription(unquote(path[5:]), query)
            if path == "/api/login" and method == "POST":
                return self._login()
            if not path.startswith("/api/"):
                raise ApiError(404, "not found")
            auth = self._require_auth()
            if path == "/api/logout" and method == "POST":
                return self._ok({"logged_out": True}, extra_headers={
                    "Set-Cookie": "session=; Path=/; HttpOnly; "
                                  "SameSite=Lax; Max-Age=0"})
            if path == "/api/status" and method == "GET":
                data = panel.status()
                if auth[0] == "cookie":
                    data["csrf_token"] = auth[1].get("csrf", "")
                return self._ok(data)
            if path == "/api/backup" and method == "GET":
                return self._send(
                    200, panel.backup_bytes(), "application/octet-stream",
                    {"Content-Disposition":
                     'attachment; filename="tizropanel-backup.db"'})
            if path == "/api/restart-xray" and method == "POST":
                self._body()
                return self._ok(panel.apply_changes())
            if path == "/api/server/status" and method == "GET":
                return self._ok(panel.status())
            if path == "/api/server/history" and method == "GET":
                hours = query.get("hours", ["24"])[0]
                return self._ok(panel.traffic_history(
                    _int(hours, "hours", default=24, minimum=1,
                         maximum=24 * 90)))
            if path == "/api/server/logs" and method == "GET":
                kind = query.get("kind", ["panel"])[0]
                lines = query.get("lines", ["200"])[0]
                return self._ok({"kind": kind, "lines": panel.tail_log(
                    kind, _int(lines, "lines", default=200))})
            if path == "/api/server/xray-config" and method == "GET":
                return self._ok(panel.build_xray_config())
            if path == "/api/server/xray-template":
                if method == "GET":
                    raw = panel.panel_settings().get(
                        "xray_template_json") or ""
                    return self._ok(_json_obj(raw, "xray_template_json")
                                    if raw else {})
                if method == "PUT":
                    body = self._body()
                    template = body.get("template", body)
                    panel.update_panel_settings(
                        {"xray_template_json": json.dumps(template)})
                    return self._ok({"saved": True,
                                     "xray": panel.apply_changes()})
                raise ApiError(405, "method not allowed")
            if path == "/api/server/outbounds":
                if method == "GET":
                    return self._ok(panel.list_outbounds())
                if method == "PUT":
                    body = self._body()
                    outbounds = body.get("outbounds", body)
                    if not isinstance(outbounds, list):
                        raise ApiError(400, "outbounds must be a list")
                    outbounds = [panel.validate_outbound(o)
                                 for o in outbounds]
                    tags = [o["tag"] for o in outbounds]
                    if len(tags) != len(set(tags)):
                        raise ApiError(400, "duplicate outbound tag")
                    return self._ok({"saved": True,
                                     "xray": panel._store_outbounds(
                                         outbounds)})
                if method == "POST":
                    outbound, result = panel.save_outbound(self._body())
                    return self._ok({"outbound": outbound, "xray": result},
                                    status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/server/outbounds/([^/]+)$", path)
            if m and method in ("PUT", "DELETE"):
                tag = unquote(m.group(1))
                if method == "DELETE":
                    return self._ok(panel.delete_outbound(tag))
                outbound, result = panel.save_outbound(
                    self._body(), original_tag=tag)
                return self._ok({"outbound": outbound, "xray": result})
            if path == "/api/server/routing/basic":
                if method == "GET":
                    return self._ok(panel.routing_state())
                if method == "PUT":
                    body = self._body()
                    return self._ok(panel.save_routing_basic(
                        body.get("basic", body)))
                raise ApiError(405, "method not allowed")
            if path == "/api/server/routing/rules":
                if method == "GET":
                    return self._ok(panel.routing_state()["rules"])
                if method == "PUT":
                    body = self._body()
                    return self._ok(panel.save_routing_rules(
                        body.get("rules", body)))
                raise ApiError(405, "method not allowed")
            if path == "/api/server/routing/balancers":
                if method == "GET":
                    return self._ok(
                        panel.routing_state()["balancer_details"])
                if method == "POST":
                    balancer, result = panel.save_balancer(self._body())
                    return self._ok({"balancer": balancer,
                                     "xray": result}, status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/server/routing/balancers/([^/]+)$",
                         path)
            if m and method in ("PUT", "DELETE"):
                tag = unquote(m.group(1))
                if method == "DELETE":
                    return self._ok(panel.delete_balancer(tag))
                balancer, result = panel.save_balancer(
                    self._body(), original_tag=tag)
                return self._ok({"balancer": balancer, "xray": result})
            if path == "/api/server/routing/test" and method == "POST":
                return self._ok(panel.test_routing(self._body()))
            if path == "/api/server/routing":
                template = {}
                raw = panel.panel_settings().get("xray_template_json")
                if raw:
                    template = _json_obj(raw, "xray_template_json")
                if method == "GET":
                    return self._ok(template.get("routing") or {
                        "domainStrategy": "AsIs", "rules": []})
                if method == "PUT":
                    body = self._body()
                    routing = body.get("routing", body)
                    if not isinstance(routing, dict):
                        raise ApiError(400, "routing must be an object")
                    template["routing"] = routing
                    panel.update_panel_settings(
                        {"xray_template_json": json.dumps(template)})
                    # Raw JSON replaces the compiled basic rules; do not
                    # keep a stale basic form claiming they still apply.
                    if not any(isinstance(r, dict) and _str(
                            r.get("ruleTag")).startswith("tizropanel-")
                            for r in routing.get("rules") or []):
                        panel.set_setting("routing_basic_json", "")
                    return self._ok({"saved": True,
                                     "xray": panel.apply_changes()})
                raise ApiError(405, "method not allowed")
            if path == "/api/server/backup" and method == "GET":
                return self._send(
                    200, panel.backup_bytes(), "application/octet-stream",
                    {"Content-Disposition":
                     'attachment; filename="tizropanel-backup.db"'})
            if path == "/api/server/restore" and method == "POST":
                body = self._body()
                raw = base64.b64decode(body.get("db_base64") or "")
                return self._ok({"restored": True,
                                 "xray": panel.restore_db(raw)})
            if path == "/api/server/export" and method == "GET":
                secrets_flag = query.get("secrets", ["1"])[0] != "0"
                return self._ok(panel.export_json(secrets_flag))
            if path == "/api/server/import" and method == "POST":
                return self._ok(panel.import_json(self._body()))
            if path == "/api/server/notify-test" and method == "POST":
                self._body()
                return self._ok(panel.notify(
                    "TizroPanel test notification / پیام تست پنل",
                    event="test"))
            if path == "/api/server/generate-reality" and \
                    method in ("GET", "POST"):
                if method == "POST":
                    self._body()
                priv, pub = x25519_keypair()
                return self._ok({"private_key": priv, "public_key": pub,
                                 "short_id": secrets.token_hex(4)})
            if path == "/api/server/generate-cert" and \
                    method in ("GET", "POST"):
                body = self._body() if method == "POST" else {}
                return self._ok(panel.generate_self_signed_cert(
                    body.get("domain") or body.get("sni")
                    or query.get("domain", [""])[0],
                    body.get("days") or 3650))
            if path == "/api/server/generate-wireguard" and \
                    method in ("GET", "POST"):
                if method == "POST":
                    self._body()
                priv, pub = wireguard_keypair()
                return self._ok({"private_key": priv, "public_key": pub})
            if path == "/api/server/generate-uuid" and \
                    method in ("GET", "POST"):
                if method == "POST":
                    self._body()
                return self._ok({"uuid": str(uuid_mod.uuid4())})
            if path == "/api/docs" and method == "GET":
                return self._ok(panel.api_reference())
            if path == "/api/hosts":
                if method == "GET":
                    return self._ok(panel.list_hosts())
                if method == "POST":
                    return self._ok(panel.create_host(self._body()))
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/hosts/(\d+)$", path)
            if m and method == "PUT":
                return self._ok(panel.update_host(
                    int(m.group(1)), self._body()))
            if m and method == "DELETE":
                return self._ok(panel.delete_host(int(m.group(1))))
            if path == "/api/server/outbounds/preset" and \
                    method == "POST":
                body = self._body()
                outbound, result = panel.add_outbound_preset(
                    body.get("key"), body)
                return self._ok({"outbound": outbound, "xray": result})
            if path == "/api/server/geo-categories" and method == "GET":
                return self._ok(panel.geo_categories())
            if path == "/api/server/update-geo" and method == "POST":
                self._body()
                return self._ok(panel.update_geo_files())
            if path == "/api/server/reality-scan" and method == "POST":
                body = self._body()
                return self._ok(panel.reality_scan(
                    body.get("host"), body.get("port") or 443))
            if path == "/api/server/port-check" and method == "POST":
                body = self._body()
                return self._ok(panel.port_check(
                    body.get("host"), body.get("port")))
            if path == "/api/server/fail2ban" and method == "GET":
                return self._ok(panel.fail2ban_files())
            if path == "/api/server/tunnel-health" and method == "POST":
                self._body()
                return self._ok(panel.check_tunnel_health(force=True))
            if path == "/api/server/sidecars" and method == "GET":
                return self._ok(panel.write_sidecar_configs())
            m = re.match(r"^/api/nodes/(\d+)/pull-inbounds$", path)
            if m and method == "POST":
                self._body()
                return self._ok(panel.pull_node_inbounds(
                    int(m.group(1))))
            m = re.match(r"^/api/clients/(\d+)/renew$", path)
            if m and method == "POST":
                body = self._body()
                client, result = panel.renew_client(
                    int(m.group(1)), days=body.get("days") or 0,
                    quota_gb=body.get("quota_gb") or 0,
                    reset_traffic=_bool(body.get("reset_traffic"),
                                        False))
                return self._ok({"client": self._enrich_client(client),
                                 "xray": result})
            m = re.match(r"^/api/clients/(\d+)/hwid$", path)
            if m:
                client = panel.get_client(int(m.group(1)))
                if not client:
                    raise ApiError(404, "client not found")
                if method == "GET":
                    return self._ok(panel.hwid_status(client["sub_id"]))
                if method == "DELETE":
                    return self._ok(panel.reset_hwid(int(m.group(1))))
                raise ApiError(405, "method not allowed")
            if path == "/api/server/doctor" and method == "GET":
                return self._ok(panel.doctor())
            if path == "/api/server/analytics" and method == "GET":
                return self._ok(panel.analytics(_int(
                    query.get("days", ["30"])[0], "days", default=30,
                    minimum=1, maximum=90)))
            if path == "/api/server/audit" and method == "GET":
                return self._ok(panel.list_audit(_int(
                    query.get("limit", ["200"])[0], "limit",
                    default=200, minimum=1, maximum=1000)))
            if path == "/api/server/sub-access" and method == "GET":
                return self._ok(panel.list_sub_access(_int(
                    query.get("limit", ["100"])[0], "limit",
                    default=100, minimum=1, maximum=1000)))
            if path == "/api/server/alerts" and method == "GET":
                return self._ok(panel.client_alerts())
            if path == "/api/server/automation/run" and method == "POST":
                body = self._body()
                return self._ok(panel.run_automation(
                    force_backup=_bool(body.get("force_backup"), False)))
            if path == "/api/server/backups" and method == "GET":
                return self._ok(panel.list_backups())
            m = re.match(r"^/api/server/backups/([A-Za-z0-9_.-]+)$", path)
            if m and method == "GET":
                full = panel.backup_file_path(m.group(1))
                with open(full, "rb") as fh:
                    return self._send(
                        200, fh.read(), "application/octet-stream",
                        {"Content-Disposition":
                         'attachment; filename="%s"' % m.group(1)})
            if m and method == "DELETE":
                os.remove(panel.backup_file_path(m.group(1)))
                return self._ok({"deleted": m.group(1)})
            if path == "/api/server/totp" and method == "GET":
                return self._ok(panel.totp_status())
            if path == "/api/server/totp/setup" and method == "POST":
                self._body()
                return self._ok(panel.totp_setup())
            if path == "/api/server/totp/enable" and method == "POST":
                body = self._body()
                return self._ok(panel.totp_enable(
                    body.get("code") or body.get("totp")))
            if path == "/api/server/totp/disable" and method == "POST":
                body = self._body()
                return self._ok(panel.totp_disable(
                    body.get("password"),
                    body.get("code") or body.get("totp")))
            if path == "/api/server/presets" and method == "GET":
                return self._ok(panel.inbound_presets())
            m = re.match(r"^/api/server/presets/([a-z0-9-]+)$", path)
            if m and method == "POST":
                inbound, result, preset = panel.create_preset(
                    m.group(1), self._body())
                data = self._enrich_inbound(inbound)
                data["xray"] = result
                data["preset"] = preset["key"]
                return self._ok(data, status=201)
            if path == "/api/templates":
                if method == "GET":
                    return self._ok(panel.list_templates())
                if method == "POST":
                    return self._ok(panel.create_template(self._body()),
                                    status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/templates/(\d+)/apply$", path)
            if m and method == "POST":
                client, result = panel.apply_template(
                    int(m.group(1)), self._body())
                data = self._enrich_client(client)
                data["xray"] = result
                return self._ok(data, status=201)
            m = re.match(r"^/api/templates/(\d+)$", path)
            if m and method == "DELETE":
                panel.delete_template(int(m.group(1)))
                return self._ok({"deleted": int(m.group(1))})
            if path == "/api/clients/export.csv" and method == "GET":
                return self._send(
                    200, panel.export_clients_csv(),
                    "text/csv; charset=utf-8",
                    {"Content-Disposition":
                     'attachment; filename="tizropanel-clients.csv"'})
            if path == "/api/clients/import-csv" and method == "POST":
                body = self._body()
                created, errors = panel.import_clients_csv(
                    body.get("csv") or body.get("text"),
                    body.get("inbound_id"))
                return self._ok({
                    "created": [self._enrich_client(c) for c in created],
                    "errors": errors}, status=201)
            if path == "/api/nodes/check-all" and method == "POST":
                self._body()
                return self._ok(panel.check_all_nodes())
            if path == "/api/qr" and method == "GET":
                text = query.get("text", [""])[0]
                if not text:
                    raise ApiError(400, "text is required")
                return self._send(200, panel.qr_svg(text),
                                  "image/svg+xml")
            if path == "/api/search" and method == "GET":
                result = panel.search(query.get("q", [""])[0])
                result["inbounds"] = [self._enrich_inbound(i)
                                      for i in result["inbounds"]]
                result["clients"] = [self._enrich_client(c)
                                     for c in result["clients"]]
                return self._ok(result)
            if path == "/api/groups":
                if method == "GET":
                    return self._ok(panel.list_groups())
                if method == "POST":
                    return self._ok(panel.create_group(self._body()),
                                    status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/groups/(\d+)$", path)
            if m and method == "DELETE":
                panel.delete_group(int(m.group(1)))
                return self._ok({"deleted": int(m.group(1))})
            if path == "/api/tokens":
                if method == "GET":
                    return self._ok(panel.list_api_tokens())
                if method == "POST":
                    body = self._body()
                    return self._ok(panel.create_api_token(
                        body.get("name"), body.get("scopes"),
                        body.get("days") or 0), status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/tokens/(\d+)$", path)
            if m and method == "DELETE":
                panel.delete_api_token(int(m.group(1)))
                return self._ok({"deleted": int(m.group(1))})
            if path == "/api/nodes/test" and method == "POST":
                return self._ok(panel.test_node(self._body()))
            if path == "/api/nodes":
                if method == "GET":
                    return self._ok(panel.list_nodes())
                if method == "POST":
                    return self._ok(panel.create_node(self._body()),
                                    status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/nodes/(\d+)/status$", path)
            if m and method == "GET":
                return self._ok(panel.node_status(int(m.group(1))))
            m = re.match(r"^/api/nodes/(\d+)$", path)
            if m and method == "PUT":
                return self._ok(panel.update_node(
                    int(m.group(1)), self._body()))
            if m and method == "DELETE":
                panel.delete_node(int(m.group(1)))
                return self._ok({"deleted": int(m.group(1))})
            if path == "/api/clients/online" and method == "GET":
                return self._ok([self._enrich_client(c)
                                 for c in panel.online_clients()])
            if path == "/api/clients/bulk" and method == "POST":
                body = self._body()
                created, errors = panel.bulk_create_clients(body)
                return self._ok({
                    "created": [self._enrich_client(c) for c in created],
                    "errors": errors}, status=201)
            if path == "/api/clients/bulk-action" and method == "POST":
                body = self._body()
                changed = panel.bulk_clients(body.get("action"),
                                             body.get("ids"))
                return self._ok({"changed": changed})
            if path == "/api/settings":
                if method == "GET":
                    data = panel.panel_settings()
                    data["xray_service"] = panel.config.xray_service
                    data["xray_config"] = panel.config.xray_config
                    data["outbound_traffic"] = panel.outbound_traffic()
                    data["certificate_info"] = \
                        panel.panel_certificate_info()
                    return self._ok(data)
                if method == "PUT":
                    return self._put_settings(self._body())
                raise ApiError(405, "method not allowed")
            if path == "/api/settings/restart-panel" \
                    and method == "POST":
                self._body()
                return self._ok(panel.restart_panel())
            if path == "/api/settings/public-ip/refresh" \
                    and method == "POST":
                self._body()
                return self._ok(panel.refresh_public_ips(force=True))
            if path == "/api/settings/external-traffic/sync" \
                    and method == "POST":
                self._body()
                return self._ok(panel.sync_external_traffic(force=True))
            if path == "/api/settings/ldap/test" and method == "POST":
                body = self._body()
                if body:
                    panel.update_panel_settings(body)
                return self._ok(panel.test_ldap())
            if path == "/api/settings/certificate/issue" \
                    and method == "POST":
                body = self._body()
                return self._ok(panel.issue_panel_certificate(
                    body.get("domain"), body.get("email")))
            if path == "/api/settings/certificate/self-signed" \
                    and method == "POST":
                body = self._body()
                domain = _valid_hostname(
                    body.get("domain")
                    or panel.panel_settings().get("panel_cert_domain")
                    or panel.panel_settings().get(
                        "panel_listen_domain"), "panel_cert_domain")
                if not domain:
                    raise ApiError(400, "certificate domain is required")
                cert = panel.generate_self_signed_cert(domain)
                panel.update_panel_settings({
                    "panel_ssl_enabled": "1",
                    "panel_cert_path": cert["tls_cert"],
                    "panel_key_path": cert["tls_key"],
                    "panel_cert_domain": domain})
                return self._ok(dict(cert, restart_required=True))
            if path == "/api/inbounds":
                if method == "GET":
                    return self._ok([self._enrich_inbound(i)
                                     for i in panel.list_inbounds()])
                if method == "POST":
                    inbound, result = panel.create_inbound(self._body())
                    data = self._enrich_inbound(inbound)
                    data["xray"] = result
                    return self._ok(data, status=201)
                raise ApiError(405, "method not allowed")
            if path == "/api/clients":
                if method == "GET":
                    inbound_id = query.get("inbound_id", [None])[0]
                    clients = panel.list_clients(
                        _int(inbound_id, "inbound_id", minimum=1)
                        if inbound_id else None)
                    return self._ok([self._enrich_client(c)
                                     for c in clients])
                if method == "POST":
                    client, result = panel.create_client(self._body())
                    data = self._enrich_client(client)
                    data["xray"] = result
                    return self._ok(data, status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/inbounds/(\d+)/clone$", path)
            if m and method == "POST":
                inbound, result = panel.clone_inbound(
                    int(m.group(1)), self._body())
                data = self._enrich_inbound(inbound)
                data.update(result)
                return self._ok(data, status=201)
            m = re.match(r"^/api/inbounds/(\d+)/clone-to-node$", path)
            if m and method == "POST":
                body = self._body()
                return self._ok(panel.clone_inbound_to_node(
                    int(m.group(1)), _int(body.get("node_id"), "node_id",
                                          minimum=1)))
            m = re.match(r"^/api/inbounds/(\d+)/reset-traffic$", path)
            if m and method == "POST":
                self._body()
                return self._ok({"reset": int(m.group(1)),
                                 "xray": panel.reset_inbound_traffic(
                                     int(m.group(1)))})
            m = re.match(r"^/api/inbounds/(\d+)/clients$", path)
            if m:
                inbound_id = int(m.group(1))
                if method == "GET":
                    return self._ok([self._enrich_client(c) for c in
                                     panel.list_clients(inbound_id)])
                if method == "POST":
                    body = self._body()
                    body["inbound_id"] = inbound_id
                    client, result = panel.create_client(body)
                    data = self._enrich_client(client)
                    data["xray"] = result
                    return self._ok(data, status=201)
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/inbounds/(\d+)$", path)
            if m:
                inbound_id = int(m.group(1))
                if method == "GET":
                    inbound = panel.get_inbound(inbound_id)
                    if not inbound:
                        raise ApiError(404, "inbound not found")
                    return self._ok(self._enrich_inbound(inbound))
                if method == "PUT":
                    inbound, result = panel.update_inbound(
                        inbound_id, self._body())
                    data = self._enrich_inbound(inbound)
                    data["xray"] = result
                    return self._ok(data)
                if method == "DELETE":
                    return self._ok({"deleted": inbound_id,
                                     "xray": panel.delete_inbound(
                                         inbound_id)})
                raise ApiError(405, "method not allowed")
            m = re.match(r"^/api/clients/(\d+)/traffic$", path)
            if m and method == "GET":
                client = panel.get_client(int(m.group(1)))
                if not client:
                    raise ApiError(404, "client not found")
                used = client["up"] + client["down"]
                return self._ok({
                    "id": client["id"], "name": client["name"],
                    "up": client["up"], "down": client["down"],
                    "used": used, "total_bytes": client["total_bytes"],
                    "remaining": (max(0, client["total_bytes"] - used)
                                  if client["total_bytes"] else None),
                    "expiry_ts": client["expiry_ts"],
                    "enable": client["enable"],
                })
            m = re.match(r"^/api/clients/(\d+)/reset-traffic$", path)
            if m and method == "POST":
                self._body()
                client, result = panel.reset_traffic(int(m.group(1)))
                data = self._enrich_client(client)
                data["xray"] = result
                return self._ok(data)
            m = re.match(r"^/api/clients/(\d+)/links$", path)
            if m and method == "GET":
                client = panel.get_client(int(m.group(1)))
                if not client:
                    raise ApiError(404, "client not found")
                data = self._enrich_client(client)
                return self._ok({
                    "share_link": data.get("share_link"),
                    "share_links": data.get("share_links") or [],
                    "inbound_ids": data.get("inbound_ids") or [],
                    "attached_inbounds":
                        data.get("attached_inbound_details") or [],
                    "subscription_url": data.get("subscription_url")})
            m = re.match(r"^/api/clients/(\d+)$", path)
            if m:
                client_id = int(m.group(1))
                if method == "GET":
                    client = panel.get_client(client_id)
                    if not client:
                        raise ApiError(404, "client not found")
                    return self._ok(self._enrich_client(client))
                if method == "PUT":
                    client, result = panel.update_client(client_id,
                                                         self._body())
                    data = self._enrich_client(client)
                    data["xray"] = result
                    return self._ok(data)
                if method == "DELETE":
                    return self._ok({"deleted": client_id,
                                     "xray": panel.delete_client(client_id)})
                raise ApiError(405, "method not allowed")
            raise ApiError(404, "not found")

        def _login(self):
            ip = self._client_ip() or "?"
            if not panel.check_login_rate(ip):
                raise ApiError(429, "too many failed login attempts; "
                                    "try again later")
            body = self._body()
            user = _str(body.get("username") or body.get("user"))
            password = str(body.get("password") or "")
            admin_user = panel.get_setting("admin_user", "admin")
            stored = panel.get_setting("admin_password_hash")
            user_ok = hmac.compare_digest(user, admin_user)
            pass_ok = verify_password(password, stored) if stored else False
            ldap_user = None
            settings_now = panel.panel_settings()
            if not (user_ok and pass_ok) and settings_now.get(
                    "ldap_enabled") in ("1", "true"):
                try:
                    ldap_user = panel.ldap_authenticate(
                        user, password, settings_now)
                except ApiError:
                    if settings_now.get(
                            "ldap_allow_local_fallback") not in (
                            "1", "true"):
                        raise
                if ldap_user:
                    user_ok = pass_ok = True
            if not (user_ok and pass_ok):
                panel.record_login_failure(ip)
                panel.audit("login.failed", actor=user or "?",
                            ip=ip)
                raise ApiError(401, "invalid username or password")
            if panel.totp_status()["enabled"]:
                code = body.get("totp") or body.get("code") or ""
                if not code:
                    raise ApiError(401, "totp code required")
                if not verify_totp(panel.get_setting("totp_secret"),
                                   code):
                    panel.record_login_failure(ip)
                    panel.audit("login.totp_failed", actor=admin_user,
                                ip=ip)
                    raise ApiError(401, "invalid totp code")
            actor = ldap_user or admin_user
            panel.audit("login.success", actor=actor, ip=ip)
            if "login" in _split_list(settings_now.get("notify_events")):
                panel.notify("ورود مدیر %s از %s" % (actor, ip),
                             event="login")
            token, csrf = panel.make_session(admin_user)
            cookie = ("session=%s; Path=/; HttpOnly; SameSite=Lax; "
                      "Max-Age=%d" % (token,
                                      panel.session_ttl_seconds()))
            if self._forwarded_proto() == "https" \
                    or panel.config.ssl_cert:
                cookie += "; Secure"
            return self._ok({"user": actor, "csrf_token": csrf},
                            extra_headers={"Set-Cookie": cookie})

        def _put_settings(self, body):
            body = {k: v for k, v in body.items()
                    if k != "totp_enabled"}
            result = {}
            if body.get("new_password"):
                stored = panel.get_setting("admin_password_hash")
                if not verify_password(
                        str(body.get("current_password") or ""), stored):
                    raise ApiError(403, "current password is incorrect")
                if len(str(body["new_password"])) < 6:
                    raise ApiError(400, "new password must be >= 6 chars")
            changed = panel.update_panel_settings(body)
            result.update(changed)
            if changed:
                panel.apply_changes()
            if "public_host" in body:
                host = _str(body.get("public_host"))
                panel.set_setting("public_host", host)
                result["public_host"] = host
            if _bool(body.get("regenerate_api_token"), False):
                token = secrets.token_urlsafe(32)
                panel.set_setting("api_token", token)
                result["api_token"] = token  # shown once
            elif "api_token" in body:
                panel.set_setting("api_token", _str(body.get("api_token")))
            if body.get("new_password"):
                stored = panel.get_setting("admin_password_hash")
                if not verify_password(
                        str(body.get("current_password") or ""), stored):
                    raise ApiError(403, "current password is incorrect")
                if len(str(body["new_password"])) < 6:
                    raise ApiError(400, "new password must be >= 6 chars")
                panel.set_admin(panel.get_setting("admin_user", "admin"),
                                str(body["new_password"]))
                result["password_changed"] = True
            result["public_host"] = panel.public_host()
            result["has_api_token"] = bool(panel.api_token())
            result["restart_required"] = panel.panel_restart_required()
            result["settings"] = panel.panel_settings()
            return self._ok(result)

        def _subscription(self, sub_id, query):
            settings = panel.panel_settings()
            if settings.get("sub_enable") in ("0", "false"):
                return self._send(404, "subscription disabled\n",
                                  "text/plain; charset=utf-8")
            hwid = (self.headers.get("X-HWID")
                    or self.headers.get("x-hwid") or "")
            allowed, used_slots, hwid_limit = panel.check_hwid(
                sub_id, hwid, self.headers.get("User-Agent") or "")
            if not allowed:
                return self._send(
                    403, "HWID device limit reached (%d/%d)\n"
                    % (used_slots, hwid_limit),
                    "text/plain; charset=utf-8",
                    {"X-HWID-Limit": str(hwid_limit),
                     "X-HWID-Used": str(used_slots)})
            links, info = panel.subscription(
                sub_id, self.headers.get("Host") or "")
            if not links:
                return self._send(404, "subscription not found\n",
                                  "text/plain; charset=utf-8")
            fmt = (query.get("format", [""])[0] or "").lower()
            if fmt == "sing-box":
                fmt = "singbox"
            ua = (self.headers.get("User-Agent") or "").lower()
            if not fmt:
                if any(k in ua for k in ("clash", "mihomo", "stash")):
                    fmt = "clash"
                elif any(k in ua for k in ("sing-box", "hiddify")):
                    fmt = "singbox"
            panel.record_sub_access(
                sub_id, self._client_ip(),
                self.headers.get("User-Agent") or "", fmt or "base64")
            title = settings.get("sub_title") or "TizroPanel"
            if any(ord(c) > 127 for c in title):
                title = "base64:" + base64.b64encode(
                    title.encode("utf-8")).decode("ascii")
            expire_header = info["expire"]
            if settings.get("sub_month_end_expiry") in ("1", "true") \
                    and expire_header:
                import datetime as _dt
                moment = _dt.datetime.fromtimestamp(expire_header)
                if moment.month == 12:
                    end = moment.replace(year=moment.year + 1, month=1,
                                         day=1)
                else:
                    end = moment.replace(month=moment.month + 1, day=1)
                expire_header = int(end.timestamp()) - 1
            headers = {
                "X-HWID-Limit": str(hwid_limit),
                "X-HWID-Used": str(used_slots),
                "Subscription-Userinfo":
                    "upload=%d; download=%d; total=%d; expire=%d" % (
                        info["upload"], info["download"], info["total"],
                        expire_header),
                "Profile-Title": _header_safe(title),
                "Profile-Update-Interval": str(
                    settings.get("sub_update_interval") or "12"),
                "Cache-Control": "no-store",
            }
            if settings.get("sub_support_url"):
                headers["Support-URL"] = _header_safe(settings["sub_support_url"])
            if settings.get("sub_announce"):
                announce = settings["sub_announce"]
                headers["Announce"] = "base64:" + base64.b64encode(
                    announce.encode("utf-8")).decode("ascii")
            if settings.get("sub_routing"):
                headers["Routing"] = _header_safe(settings["sub_routing"])
            host_header = self.headers.get("Host") or ""
            if fmt == "singbox":
                data = panel.subscription_singbox(sub_id, host_header)
                if data is None:
                    return self._send(404, "no sing-box proxies\n",
                                      "text/plain; charset=utf-8")
                return self._send(
                    200, json.dumps(data, ensure_ascii=False),
                    "application/json; charset=utf-8", headers)
            if fmt == "json":
                data = panel.subscription_json(sub_id, host_header)
                return self._send(
                    200, json.dumps(data, ensure_ascii=False),
                    "application/json; charset=utf-8", headers)
            if fmt in ("clash", "mihomo", "yaml"):
                text = panel.subscription_clash(sub_id, host_header)
                if text is None:
                    return self._send(404, "no clash proxies\n",
                                      "text/plain; charset=utf-8")
                headers["Content-Disposition"] = \
                    'attachment; filename="tizropanel.yaml"'
                return self._send(200, text,
                                  "text/yaml; charset=utf-8", headers)
            if fmt == "html":
                template = settings.get("sub_template_html") or ""
                if template:
                    page = template
                    for key, value in (
                            ("{{title}}", _html_escape(
                                settings.get("sub_title") or "TizroPanel")),
                            ("{{used}}", str(info["upload"]
                                             + info["download"])),
                            ("{{total}}", str(info["total"])),
                            ("{{expire}}", str(info["expire"])),
                            ("{{links}}", "\n".join(links))):
                        page = page.replace(key, value)
                    return self._send(200, page,
                                      "text/html; charset=utf-8",
                                      headers)
                entries = panel.subscription_entries(sub_id, host_header)
                rows = "".join(
                    "<li><b>%s</b><br><code>%s</code></li>" % (
                        _html_escape("%s-%s" % (
                            ib["remark"] or ib["tag"], c["name"])),
                        _html_escape(link))
                    for c, ib, link in entries)
                page = ("<!DOCTYPE html><html lang='fa' dir='rtl'>"
                        "<meta charset='utf-8'><title>%s</title>"
                        "<body style='font-family:Tahoma;background:"
                        "#0b0f1a;color:#eef1f8;padding:24px'>"
                        "<h1>%s</h1><p>مصرف: %d / %d بایت</p><ul>%s</ul>"
                        "</body></html>" % (
                            _html_escape(settings.get("sub_title")
                                         or "TizroPanel"),
                            _html_escape(settings.get("sub_title")
                                         or "TizroPanel"),
                            info["upload"] + info["download"],
                            info["total"], rows))
                return self._send(200, page,
                                  "text/html; charset=utf-8", headers)
            plain = "\n".join(links) + "\n"
            body = plain if fmt == "plain" else base64.b64encode(
                plain.encode("utf-8")).decode("ascii")
            return self._send(200, body, "text/plain; charset=utf-8",
                              headers)

    return Handler


class PanelHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # socketserver's default listen backlog is 5, which drops panel
    # connections under a burst (dashboard + subscription clients).
    request_queue_size = 128


def serve(config):
    panel = Panel(config)
    panel.apply_saved_panel_config()
    created = panel.ensure_admin()
    if created:
        print("TizroPanel: created initial admin %r with password %r "
              "(change it in Settings)" % created, flush=True)
    result = panel.apply_changes()  # sync config + restart xray if configured
    if result["error"]:
        print("TizroPanel: xray config warning: %s" % result["error"],
              flush=True)
    panel.start_polling()
    panel.start_telegram_bot()
    server = PanelHTTPServer((config.host, config.port),
                             make_handler(panel))
    scheme = "http"
    if config.ssl_cert and config.ssl_key:
        context = ssl_mod.SSLContext(ssl_mod.PROTOCOL_TLS_SERVER)
        if panel.panel_settings().get("panel_tls_min_version") == "1.3":
            context.minimum_version = ssl_mod.TLSVersion.TLSv1_3
        else:
            context.minimum_version = ssl_mod.TLSVersion.TLSv1_2
        context.load_cert_chain(config.ssl_cert, config.ssl_key)
        server.socket = context.wrap_socket(server.socket,
                                            server_side=True)
        scheme = "https"
    print("TizroPanel listening on %s://%s:%d%s (data: %s, config: %s)"
          % (scheme, config.host, config.port, config.base_path,
             config.data_dir, config.xray_config), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        panel.stop_polling()
        server.server_close()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="panel.py",
                                     description="TizroPanel - Xray panel")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the web panel")
    p_init = sub.add_parser("init-admin", help="create/reset admin")
    p_init.add_argument("user")
    p_init.add_argument("password")
    sub.add_parser("gen-config", help="generate xray config and exit")
    p_hash = sub.add_parser("hash-password", help="print PBKDF2 hash")
    p_hash.add_argument("password")
    args = parser.parse_args(argv)
    if args.command == "hash-password":
        print(hash_password(args.password))
        return 0
    config = Config()
    if args.command == "init-admin":
        panel = Panel(config)
        panel.set_admin(args.user, args.password)
        print("admin %r saved" % args.user)
        return 0
    if args.command == "gen-config":
        panel = Panel(config)
        panel.write_xray_config()
        error = panel.validate_xray_config()
        print("wrote %s" % config.xray_config)
        if error:
            print(error, file=sys.stderr)
            return 1
        return 0
    # default / serve
    return serve(config)


if __name__ == "__main__":
    sys.exit(main())
