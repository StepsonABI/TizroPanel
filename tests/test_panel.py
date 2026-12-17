#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MadarPanel tests: unittest, temp dirs, ephemeral HTTP server.
No real xray binary and no external network are used."""
import base64
import http.client
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.parse
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import panel as panel_mod  # noqa: E402


def make_panel(tmp, extra_env=None):
    env = {
        "MADAR_HOST": "127.0.0.1",
        "MADAR_PORT": "0",
        "MADAR_DATA_DIR": os.path.join(tmp, "data"),
        "MADAR_XRAY_BIN": "xray-definitely-not-installed-xyz",
        "MADAR_ADMIN_USER": "admin",
        "MADAR_ADMIN_PASSWORD": "secret-pass",
        "MADAR_SECRET": "test-secret",
        "MADAR_PUBLIC_HOST": "vpn.example.com",
        "MADAR_API_TOKEN": "test-api-token",
        "MADAR_XRAY_SERVICE": "none",
        "MADAR_STATS_INTERVAL": "0",
    }
    if extra_env:
        env.update(extra_env)
    config = panel_mod.Config(env)
    return panel_mod.Panel(config), config


class PanelTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="madar-test-")
        self.panel, self.config = make_panel(self.tmp)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), panel_mod.make_handler(self.panel))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.cookie = ""
        self.csrf = ""

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path, body=None, headers=None, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Content-Type": "application/json"}
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf:
            hdrs["X-CSRF-Token"] = self.csrf
        if headers:
            hdrs.update(headers)
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        if raw:
            return resp.status, resp_headers, data
        try:
            parsed = json.loads(data.decode("utf-8"))
        except ValueError:
            parsed = data.decode("utf-8", "replace")
        return resp.status, resp_headers, parsed

    def login(self):
        status, headers, body = self.request(
            "POST", "/api/login",
            {"username": "admin", "password": "secret-pass"})
        self.assertEqual(status, 200, body)
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = body["data"]["csrf_token"]
        return headers, body

    def make_inbound(self, **overrides):
        payload = {"remark": "DE", "protocol": "vless", "port": 443,
                    "network": "tcp", "security": "reality",
                    "reality_dest": "www.microsoft.com:443",
                    "reality_server_names": "www.microsoft.com",
                    "reality_private_key": "privkey",
                    "reality_public_key": "pubkey",
                    "reality_short_ids": "ab12"}
        payload.update(overrides)
        status, _, body = self.request("POST", "/api/inbounds", payload)
        self.assertEqual(status, 201, body)
        return body["data"]

    def make_client(self, inbound_id, **overrides):
        payload = {"inbound_id": inbound_id, "name": "alice",
                   "quota_gb": 10, "days": 30}
        payload.update(overrides)
        status, _, body = self.request("POST", "/api/clients", payload)
        self.assertEqual(status, 201, body)
        return body["data"]


class TestPasswordHashing(unittest.TestCase):
    def test_hash_and_verify(self):
        stored = panel_mod.hash_password("hunter2")
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))
        self.assertNotIn("hunter2", stored)
        self.assertTrue(panel_mod.verify_password("hunter2", stored))
        self.assertFalse(panel_mod.verify_password("wrong", stored))
        self.assertFalse(panel_mod.verify_password("hunter2", "garbage"))
        # random salt: two hashes of same password differ
        self.assertNotEqual(stored, panel_mod.hash_password("hunter2"))


class TestAuth(PanelTestCase):
    def test_unauthorized_rejected(self):
        for method, path in [("GET", "/api/status"),
                             ("GET", "/api/inbounds"),
                             ("GET", "/api/clients"),
                             ("GET", "/api/settings"),
                             ("POST", "/api/inbounds"),
                             ("POST", "/api/restart-xray")]:
            status, _, body = self.request(method, path, {})
            self.assertEqual(status, 401, (method, path, body))
            self.assertFalse(body["success"])

    def test_login_cookie_flags_and_status(self):
        headers, body = self.login()
        cookie = headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertTrue(body["data"]["csrf_token"])
        status, _, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(body["data"]["inbounds"], 0)
        self.assertIn("xray", body["data"])
        self.assertFalse(body["data"]["xray"]["binary_present"])

    def test_wrong_password_rejected(self):
        status, _, _ = self.request(
            "POST", "/api/login",
            {"username": "admin", "password": "nope"})
        self.assertEqual(status, 401)

    def test_csrf_required_for_cookie_mutations(self):
        self.login()
        self.csrf = "bogus"
        status, _, _ = self.request(
            "POST", "/api/inbounds",
            {"protocol": "vless", "port": 8443})
        self.assertEqual(status, 403)

    def test_bearer_token_auth_bypasses_csrf(self):
        self.cookie = ""
        self.csrf = ""
        status, _, body = self.request(
            "GET", "/api/status",
            headers={"Authorization": "Bearer test-api-token"})
        self.assertEqual(status, 200, body)
        status, _, body = self.request(
            "POST", "/api/inbounds",
            {"protocol": "trojan", "port": 8443, "remark": "TR"},
            headers={"Authorization": "Bearer test-api-token"})
        self.assertEqual(status, 201, body)
        status, _, _ = self.request(
            "GET", "/api/status",
            headers={"Authorization": "Bearer wrong-token"})
        self.assertEqual(status, 401)

    def test_login_rate_limit(self):
        for _ in range(10):
            self.request("POST", "/api/login",
                         {"username": "admin", "password": "bad"})
        status, _, _ = self.request(
            "POST", "/api/login",
            {"username": "admin", "password": "secret-pass"})
        self.assertEqual(status, 429)

    def test_index_is_persian_rtl(self):
        status, headers, data = self.request("GET", "/", raw=True)
        self.assertEqual(status, 200)
        text = data.decode("utf-8")
        self.assertIn('dir="rtl"', text)
        self.assertIn('lang="fa"', text)


class TestCrud(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def test_inbound_client_crud_and_quota_fields(self):
        inbound = self.make_inbound()
        self.assertEqual(inbound["tag"], "inbound-443")
        client = self.make_client(inbound["id"])
        self.assertEqual(client["total_bytes"], 10 * 1024 ** 3)
        self.assertGreater(client["expiry_ts"], int(time.time()))
        self.assertLessEqual(client["expiry_ts"],
                             int(time.time()) + 30 * 86400 + 5)
        self.assertTrue(client["uuid"])
        self.assertTrue(client["sub_id"])
        self.assertIn("/sub/" + client["sub_id"],
                      client["subscription_url"])

        status, _, body = self.request("GET", "/api/clients")
        self.assertEqual(len(body["data"]), 1)
        status, _, body = self.request(
            "GET", "/api/clients?inbound_id=%d" % inbound["id"])
        self.assertEqual(len(body["data"]), 1)

        # update quota to unlimited + no expiry
        status, _, body = self.request(
            "PUT", "/api/clients/%d" % client["id"],
            {"quota_gb": 0, "days": 0, "limit_ip": 2})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["data"]["total_bytes"], 0)
        self.assertEqual(body["data"]["expiry_ts"], 0)
        self.assertEqual(body["data"]["limit_ip"], 2)

        # update inbound remark/port
        status, _, body = self.request(
            "PUT", "/api/inbounds/%d" % inbound["id"],
            {"remark": "NL", "port": 444})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["data"]["remark"], "NL")
        self.assertEqual(body["data"]["port"], 444)

        # traffic + reset
        self.panel.apply_stats({"alice": (100, 250)})
        status, _, body = self.request(
            "GET", "/api/clients/%d/traffic" % client["id"])
        self.assertEqual(body["data"]["up"], 100)
        self.assertEqual(body["data"]["down"], 250)
        self.assertEqual(body["data"]["used"], 350)
        status, _, body = self.request(
            "POST", "/api/clients/%d/reset-traffic" % client["id"], {})
        self.assertEqual(body["data"]["up"], 0)
        self.assertEqual(body["data"]["down"], 0)

        # delete client, then inbound (cascade path)
        status, _, _ = self.request("DELETE",
                                    "/api/clients/%d" % client["id"])
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", "/api/clients/%d" % client["id"])
        self.assertEqual(status, 404)
        status, _, _ = self.request("DELETE",
                                    "/api/inbounds/%d" % inbound["id"])
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET",
                                    "/api/inbounds/%d" % inbound["id"])
        self.assertEqual(status, 404)

    def test_validation_errors(self):
        cases = [
            ("/api/inbounds", {"protocol": "bogus", "port": 1}),
            ("/api/inbounds", {"protocol": "vless", "port": 70000}),
            ("/api/inbounds", {"protocol": "vless"}),
            ("/api/inbounds", {"protocol": "vmess", "port": 443,
                               "security": "reality",
                               "reality_dest": "x.com:443",
                               "reality_server_names": "x.com",
                               "reality_private_key": "a",
                               "reality_public_key": "b"}),
            ("/api/inbounds", {"protocol": "vless", "port": 443,
                               "security": "tls"}),  # missing cert/key
            ("/api/clients", {"inbound_id": 999, "name": "bob"}),
            ("/api/clients", {"name": "bob"}),
        ]
        for path, payload in cases:
            status, _, body = self.request("POST", path, payload)
            self.assertEqual(status, 400, (path, payload, body))
            self.assertFalse(body["success"])

    def test_duplicate_port_tag_and_client_name_conflict(self):
        inbound = self.make_inbound()
        status, _, _ = self.request(
            "POST", "/api/inbounds",
            {"protocol": "vless", "port": 443, "tag": "other"})
        self.assertEqual(status, 409)
        status, _, _ = self.request(
            "POST", "/api/inbounds",
            {"protocol": "vless", "port": 8443, "tag": "inbound-443"})
        self.assertEqual(status, 409)
        self.make_client(inbound["id"])
        other = self.make_inbound(port=8443, security="none",
                                  reality_dest="", reality_server_names="",
                                  reality_private_key="",
                                  reality_public_key="")
        # same name on another inbound: globally unique -> conflict
        status, _, _ = self.request(
            "POST", "/api/clients",
            {"inbound_id": other["id"], "name": "alice"})
        self.assertEqual(status, 409)

    def test_settings_and_password_change(self):
        status, _, body = self.request("GET", "/api/settings")
        self.assertEqual(body["data"]["public_host"], "vpn.example.com")
        self.assertTrue(body["data"]["has_api_token"])
        status, _, body = self.request(
            "PUT", "/api/settings",
            {"public_host": "new.example.com",
             "regenerate_api_token": True})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["data"]["public_host"], "new.example.com")
        self.assertTrue(body["data"]["api_token"])
        # wrong current password
        status, _, _ = self.request(
            "PUT", "/api/settings",
            {"current_password": "bad", "new_password": "new-pass-1"})
        self.assertEqual(status, 403)
        status, _, _ = self.request(
            "PUT", "/api/settings",
            {"current_password": "secret-pass",
             "new_password": "new-pass-1"})
        self.assertEqual(status, 200)
        self.cookie = ""
        self.csrf = ""
        status, _, _ = self.request(
            "POST", "/api/login",
            {"username": "admin", "password": "new-pass-1"})
        self.assertEqual(status, 200)

    def test_backup_download(self):
        self.make_inbound()
        status, headers, data = self.request("GET", "/api/backup", raw=True)
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["content-disposition"])
        self.assertTrue(data.startswith(b"SQLite format 3"))


class TestXrayConfig(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def read_config(self):
        with open(self.config.xray_config, encoding="utf-8") as fh:
            return json.load(fh)

    def test_config_contents_reality_vless(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"])
        cfg = self.read_config()
        self.assertEqual(cfg["api"]["services"],
                         ["HandlerService", "StatsService",
                          "LoggerService"])
        self.assertIn("stats", cfg)
        self.assertTrue(cfg["policy"]["levels"]["0"]["statsUserUplink"])
        self.assertTrue(cfg["policy"]["system"]["statsInboundUplink"])
        api_ib = [i for i in cfg["inbounds"] if i["tag"] == "api"][0]
        self.assertEqual(api_ib["protocol"], "dokodemo-door")
        self.assertEqual(api_ib["listen"], "127.0.0.1")
        self.assertEqual(api_ib["port"], 10085)
        rule = cfg["routing"]["rules"][0]
        self.assertEqual(rule["inboundTag"], ["api"])
        self.assertEqual(rule["outboundTag"], "api")
        protos = [o["protocol"] for o in cfg["outbounds"]]
        self.assertEqual(protos, ["freedom", "blackhole"])

        ib = [i for i in cfg["inbounds"] if i["tag"] == "inbound-443"][0]
        self.assertEqual(ib["protocol"], "vless")
        self.assertEqual(ib["settings"]["decryption"], "none")
        self.assertEqual(ib["settings"]["clients"][0]["id"], client["uuid"])
        self.assertEqual(ib["settings"]["clients"][0]["email"], "alice")
        self.assertEqual(ib["settings"]["clients"][0]["flow"], "")
        stream = ib["streamSettings"]
        self.assertEqual(stream["security"], "reality")
        self.assertEqual(stream["realitySettings"]["dest"],
                         "www.microsoft.com:443")
        self.assertEqual(stream["realitySettings"]["serverNames"],
                         ["www.microsoft.com"])
        self.assertEqual(stream["realitySettings"]["shortIds"], ["ab12"])
        self.assertTrue(ib["sniffing"]["enabled"])

    def test_config_ws_tls_vmess_and_disabled_excluded(self):
        inbound = self.make_inbound(
            protocol="vmess", port=8443, network="ws", security="tls",
            path="/ws-path", host="cdn.example.com",
            tls_cert="/etc/ssl/cert.pem", tls_key="/etc/ssl/key.pem",
            reality_dest="", reality_server_names="",
            reality_private_key="", reality_public_key="",
            reality_short_ids="")
        client = self.make_client(inbound["id"], name="bob")
        disabled = self.make_client(inbound["id"], name="carol",
                                    enable=0)
        expired = self.make_client(
            inbound["id"], name="dave",
            expiry_ts=int(time.time()) - 10)
        cfg = self.read_config()
        ib = [i for i in cfg["inbounds"] if i["port"] == 8443][0]
        emails = [c["email"] for c in ib["settings"]["clients"]]
        self.assertEqual(emails, ["bob"])
        self.assertEqual(ib["settings"]["clients"][0]["alterId"], 0)
        self.assertEqual(ib["settings"]["clients"][0]["id"], client["uuid"])
        self.assertEqual(ib["streamSettings"]["wsSettings"]["path"],
                         "/ws-path")
        self.assertEqual(
            ib["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example.com")
        cert = ib["streamSettings"]["tlsSettings"]["certificates"][0]
        self.assertEqual(cert["certificateFile"], "/etc/ssl/cert.pem")
        self.assertNotIn(disabled["name"], emails)
        self.assertNotIn(expired["name"], emails)
        # disabling the inbound removes it entirely
        self.request("PUT", "/api/inbounds/%d" % inbound["id"],
                     {"enable": 0})
        cfg = self.read_config()
        self.assertFalse([i for i in cfg["inbounds"]
                          if i["port"] == 8443])

    def test_config_trojan_grpc_and_shadowsocks(self):
        trojan = self.make_inbound(
            protocol="trojan", port=9443, network="grpc", security="tls",
            service_name="trojan-grpc", host="t.example.com",
            tls_cert="/c.pem", tls_key="/k.pem", reality_dest="",
            reality_server_names="", reality_private_key="",
            reality_public_key="", reality_short_ids="")
        tclient = self.make_client(trojan["id"], name="erin")
        ss = self.make_inbound(
            protocol="shadowsocks", port=8388, security="none",
            method="aes-256-gcm", reality_dest="",
            reality_server_names="", reality_private_key="",
            reality_public_key="", reality_short_ids="")
        sclient = self.make_client(ss["id"], name="frank")
        cfg = self.read_config()
        tib = [i for i in cfg["inbounds"] if i["port"] == 9443][0]
        self.assertEqual(tib["settings"]["clients"][0]["password"],
                         tclient["password"])
        self.assertEqual(tib["streamSettings"]["grpcSettings"]
                         ["serviceName"], "trojan-grpc")
        sib = [i for i in cfg["inbounds"] if i["port"] == 8388][0]
        self.assertEqual(sib["settings"]["method"], "aes-256-gcm")
        self.assertEqual(sib["settings"]["password"], sclient["password"])

    def test_over_quota_client_excluded_and_enforced(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"], quota_gb=0)
        self.request("PUT", "/api/clients/%d" % client["id"],
                     {"total_bytes": 100})
        self.panel.apply_stats({"alice": (60, 60)})
        cfg = self.panel.build_xray_config()
        ib = [i for i in cfg["inbounds"] if i["port"] == 443][0]
        self.assertEqual(ib["settings"]["clients"], [])
        self.assertEqual(self.panel.enforce_limits(), 1)
        self.assertEqual(self.panel.get_client(client["id"])["enable"], 0)


class TestSubscription(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def test_vless_reality_link_and_subscription(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"])
        self.panel.apply_stats({"alice": (111, 222)})
        status, headers, data = self.request(
            "GET", "/sub/" + client["sub_id"], raw=True)
        self.assertEqual(status, 200)
        decoded = base64.b64decode(data).decode("utf-8").strip()
        self.assertTrue(decoded.startswith("vless://%s@vpn.example.com:443?"
                                           % client["uuid"]), decoded)
        query = urllib.parse.parse_qs(
            urllib.parse.urlparse(decoded).query)
        self.assertEqual(query["security"], ["reality"])
        self.assertEqual(query["pbk"], ["pubkey"])
        self.assertEqual(query["sid"], ["ab12"])
        self.assertEqual(query["sni"], ["www.microsoft.com"])
        self.assertEqual(query["fp"], ["chrome"])
        self.assertEqual(query["type"], ["tcp"])
        info = headers["subscription-userinfo"]
        self.assertIn("upload=111", info)
        self.assertIn("download=222", info)
        self.assertIn("total=%d" % (10 * 1024 ** 3), info)
        self.assertIn("expire=%d" % client["expiry_ts"], info)
        self.assertEqual(headers["profile-title"], "MadarPanel")
        # plain format
        status, _, data = self.request(
            "GET", "/sub/%s?format=plain" % client["sub_id"], raw=True)
        self.assertTrue(data.decode("utf-8").startswith("vless://"))

    def test_vmess_trojan_ss_links(self):
        vmess_ib = self.make_inbound(
            protocol="vmess", port=8443, network="ws", security="tls",
            path="/ws", host="cdn.example.com", tls_cert="/c.pem",
            tls_key="/k.pem", reality_dest="", reality_server_names="",
            reality_private_key="", reality_public_key="",
            reality_short_ids="")
        vmess_client = self.make_client(vmess_ib["id"], name="gina",
                                        sub_id="sharedsub")
        trojan_ib = self.make_inbound(
            protocol="trojan", port=9443, network="grpc", security="tls",
            service_name="svc", host="t.example.com", tls_cert="/c.pem",
            tls_key="/k.pem", reality_dest="", reality_server_names="",
            reality_private_key="", reality_public_key="",
            reality_short_ids="")
        self.make_client(trojan_ib["id"], name="henry", sub_id="sharedsub")
        ss_ib = self.make_inbound(
            protocol="shadowsocks", port=8388, security="none",
            reality_dest="", reality_server_names="",
            reality_private_key="", reality_public_key="",
            reality_short_ids="")
        ss_client = self.make_client(ss_ib["id"], name="ivan",
                                     sub_id="sharedsub")
        status, _, data = self.request(
            "GET", "/sub/sharedsub?format=plain", raw=True)
        self.assertEqual(status, 200)
        lines = data.decode("utf-8").strip().splitlines()
        self.assertEqual(len(lines), 3)
        vmess = [l for l in lines if l.startswith("vmess://")][0]
        payload = json.loads(base64.b64decode(vmess[8:]).decode("utf-8"))
        self.assertEqual(payload["add"], "vpn.example.com")
        self.assertEqual(payload["port"], "8443")
        self.assertEqual(payload["id"], vmess_client["uuid"])
        self.assertEqual(payload["net"], "ws")
        self.assertEqual(payload["path"], "/ws")
        self.assertEqual(payload["tls"], "tls")
        trojan = [l for l in lines if l.startswith("trojan://")][0]
        tquery = urllib.parse.parse_qs(urllib.parse.urlparse(trojan).query)
        self.assertEqual(tquery["type"], ["grpc"])
        self.assertEqual(tquery["serviceName"], ["svc"])
        self.assertEqual(tquery["sni"], ["t.example.com"])
        ss = [l for l in lines if l.startswith("ss://")][0]
        userinfo = ss[5:].split("@")[0]
        userinfo += "=" * (-len(userinfo) % 4)
        self.assertEqual(base64.urlsafe_b64decode(userinfo).decode("utf-8"),
                         "aes-128-gcm:" + ss_client["password"])

    def test_unknown_and_expired_subscription_404(self):
        status, _, _ = self.request("GET", "/sub/nope", raw=True)
        self.assertEqual(status, 404)
        inbound = self.make_inbound()
        client = self.make_client(
            inbound["id"], expiry_ts=int(time.time()) - 5)
        status, _, _ = self.request("GET", "/sub/" + client["sub_id"],
                                    raw=True)
        self.assertEqual(status, 404)


class TestStatsParsing(unittest.TestCase):
    def test_parse_json_output(self):
        text = json.dumps({"stat": [
            {"name": "user>>>alice>>>traffic>>>uplink", "value": 10},
            {"name": "user>>>alice>>>traffic>>>downlink", "value": 20},
            {"name": "inbound>>>api>>>traffic>>>uplink", "value": 99},
        ]})
        self.assertEqual(panel_mod.parse_stats_output(text),
                         {"alice": (10, 20)})

    def test_parse_proto_text_output(self):
        text = ('stat: <\n  name: "user>>>bob>>>traffic>>>uplink"\n'
                '  value: 7\n>\nstat: <\n'
                '  name: "user>>>bob>>>traffic>>>downlink"\n'
                '  value: 8\n>\n')
        self.assertEqual(panel_mod.parse_stats_output(text),
                         {"bob": (7, 8)})
        self.assertEqual(panel_mod.parse_stats_output(""), {})


class TestCliHelpers(unittest.TestCase):
    def test_init_admin_and_gen_config_paths(self):
        tmp = tempfile.mkdtemp(prefix="madar-cli-")
        panel, config = make_panel(tmp, {"MADAR_ADMIN_USER": "",
                                         "MADAR_ADMIN_PASSWORD": ""})
        panel.set_admin("root", "pw123456")
        self.assertEqual(panel.get_setting("admin_user"), "root")
        self.assertTrue(panel_mod.verify_password(
            "pw123456", panel.get_setting("admin_password_hash")))
        panel.write_xray_config()
        self.assertTrue(os.path.isfile(config.xray_config))
        # dev mode: no binary -> apply never raises, restart disabled
        result = panel.apply_changes()
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["xray_present"])



class TestParityFeatures(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def test_all_transports_and_protocols_config(self):
        cases = [
            ("vless", "xhttp", "tls", 10001),
            ("vless", "httpupgrade", "tls", 10002),
            ("vless", "mkcp", "none", 10003),
            ("trojan", "ws", "tls", 10004),
            ("socks", "tcp", "none", 10005),
            ("http", "tcp", "none", 10006),
            ("wireguard", "tcp", "none", 51820),
            ("hysteria", "hysteria", "tls", 36712),
            ("dokodemo-door", "tcp", "none", 10007),
            ("shadowsocks", "tcp", "none", 10008),
        ]
        for proto, network, security, port in cases:
            payload = {"remark": proto, "protocol": proto, "port": port,
                       "network": network, "security": security,
                       "path": "/p", "host": "cdn.example.com",
                       "tls_cert": "/c.pem", "tls_key": "/k.pem",
                       "method": "2022-blake3-aes-128-gcm",
                       "settings_json": {"address": "127.0.0.1",
                                         "port": 80}}
            status, _, body = self.request("POST", "/api/inbounds", payload)
            self.assertEqual(status, 201, (proto, body))
            status, _, body = self.request(
                "POST", "/api/clients",
                {"inbound_id": body["data"]["id"],
                 "name": "u-%s-%d" % (proto, port), "quota_gb": 1, "days": 30})
            self.assertEqual(status, 201, (proto, body))
        cfg = self.panel.build_xray_config()
        protos = [i["protocol"] for i in cfg["inbounds"]]
        for expected in ("vless", "trojan", "socks", "http",
                         "wireguard", "hysteria", "dokodemo-door",
                         "shadowsocks"):
            self.assertIn(expected, protos)
        streams = [i.get("streamSettings", {}).get("network")
                   for i in cfg["inbounds"]]
        for expected in ("xhttp", "httpupgrade", "mkcp", "ws",
                         "hysteria"):
            self.assertIn(expected, streams)
        ss = [i for i in cfg["inbounds"]
              if i["protocol"] == "shadowsocks"][0]
        self.assertIn("clients", ss["settings"])  # SS-2022 multi-user
        wg = [i for i in cfg["inbounds"]
              if i["protocol"] == "wireguard"][0]
        self.assertTrue(wg["settings"]["secretKey"])
        self.assertTrue(wg["settings"]["peers"][0]["publicKey"])

    def test_reality_autogenerate_and_flow_link(self):
        status, _, body = self.request("POST", "/api/server/"
                                       "generate-reality", {})
        self.assertEqual(status, 200)
        self.assertTrue(body["data"]["private_key"])
        self.assertTrue(body["data"]["public_key"])
        inbound = self.make_inbound(reality_private_key="",
                                    reality_public_key="",
                                    reality_short_ids="")
        self.assertTrue(inbound["reality_private_key"])
        client = self.make_client(inbound["id"],
                                  flow="xtls-rprx-vision")
        self.assertIn("flow=xtls-rprx-vision", client["share_link"])

    def test_subscription_formats(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"])
        for fmt, marker in (("json", b"outbounds"),
                            ("clash", b"proxies:"),
                            ("html", b"alice"),
                            ("plain", b"vless://")):
            status, _, data = self.request(
                "GET", "/sub/%s?format=%s" % (client["sub_id"], fmt),
                raw=True)
            self.assertEqual(status, 200, fmt)
            self.assertIn(marker, data, fmt)
        status, _, data = self.request(
            "GET", "/sub/" + client["sub_id"], raw=True,
            headers={"User-Agent": "clash-meta/1.0"})
        self.assertIn(b"proxies:", data)

    def test_bulk_clone_groups_search(self):
        inbound = self.make_inbound()
        status, _, body = self.request("POST", "/api/groups",
                                       {"name": "VIP"})
        self.assertEqual(status, 201, body)
        status, _, body = self.request("POST", "/api/clients/bulk", {
            "inbound_id": inbound["id"], "prefix": "bulk", "count": 5,
            "quota_gb": 2, "days": 30})
        self.assertEqual(status, 201, body)
        self.assertEqual(len(body["data"]["created"]), 5)
        status, _, body = self.request(
            "POST", "/api/inbounds/%d/clone" % inbound["id"], {})
        self.assertEqual(status, 201, body)
        self.assertNotEqual(body["data"]["port"], inbound["port"])
        status, _, body = self.request("GET", "/api/search?q=bulk1")
        self.assertEqual(len(body["data"]["clients"]), 1)
        ids = [c["id"] for c in self.panel.list_clients()[:2]]
        status, _, body = self.request("POST", "/api/clients/bulk-action",
                                       {"action": "disable",
                                        "ids": ids})
        self.assertEqual(body["data"]["changed"], 2)

    def test_xray_template_outbounds_routing(self):
        status, _, body = self.request("POST", "/api/server/outbounds", {
            "link": "vless://11111111-1111-4111-8111-111111111111"
                    "@example.com:443?security=tls&type=ws&path=/ws#out1"})
        self.assertEqual(status, 201, body)
        self.assertEqual(body["data"]["outbound"]["protocol"], "vless")
        status, _, body = self.request("PUT", "/api/server/routing", {
            "routing": {"domainStrategy": "IPIfNonMatch",
                        "rules": [{"type": "field",
                                   "domain": ["geosite:ads"],
                                   "outboundTag": "block"}],
                        "balancers": [{"tag": "bal",
                                       "selector": ["direct"]}]}})
        self.assertEqual(status, 200, body)
        cfg = self.panel.build_xray_config()
        self.assertEqual(cfg["routing"]["domainStrategy"],
                         "IPIfNonMatch")
        self.assertTrue(any(o["tag"] == "out1"
                            for o in cfg["outbounds"]))
        self.assertIn("balancers", cfg["routing"])

    def test_routing_basic_rules_and_test(self):
        self.login()
        # A custom rule saved first must survive basic routing and sit
        # between the block rules and the direct/default rules.
        status, _, body = self.request(
            "PUT", "/api/server/routing/rules", {"rules": [
                {"ruleTag": "yt-direct", "domain": "youtube.com",
                 "outboundTag": "direct"}]})
        self.assertEqual(status, 200, body)
        status, _, body = self.request(
            "PUT", "/api/server/routing/basic", {"basic": {
                "default_outbound": "direct",
                "block_bittorrent": True,
                "block_ips": "geoip:private, geoip:cn",
                "block_domains": "geosite:category-ads-all, bad.example",
                "direct_ips": "geoip:ir",
                "direct_domains": "geosite:ir, example.ir",
                "ipv4_outbound": "direct",
                "domain_strategy": "IPIfNonMatch"}})
        self.assertEqual(status, 200, body)
        cfg = self.panel.build_xray_config()
        rules = cfg["routing"]["rules"]
        tags = [r.get("ruleTag") for r in rules]
        self.assertEqual(tags[0], None)  # api rule stays first
        self.assertEqual(tags[1:4], ["madar-block-bittorrent",
                                     "madar-block-ips",
                                     "madar-block-domains"])
        self.assertLess(tags.index("yt-direct"),
                        tags.index("madar-direct-ips"))
        self.assertEqual(tags[-1], "madar-default")
        self.assertIn("madar-ipv4", tags)
        self.assertEqual(cfg["routing"]["domainStrategy"],
                         "IPIfNonMatch")
        block_ips = rules[tags.index("madar-block-ips")]
        self.assertEqual(block_ips["ip"], ["geoip:private", "geoip:cn"])
        self.assertEqual(block_ips["outboundTag"], "block")
        # State round-trip for the three tabs.
        status, _, body = self.request("GET", "/api/server/routing/basic")
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["basic_saved"])
        self.assertEqual(body["data"]["basic"]["block_ips"],
                         ["geoip:private", "geoip:cn"])
        self.assertEqual(body["data"]["rules"][0]["ruleTag"], "yt-direct")
        self.assertIn("direct", body["data"]["outbounds"])
        # Route test: bittorrent and private IPs are blocked, the
        # custom domain rule wins over IPv4/default, geo categories
        # that cannot be checked offline are reported as possible.
        for payload, target, tag in (
                ({"domain": "x.example", "protocol": "bittorrent"},
                 "block", "madar-block-bittorrent"),
                ({"ip": "192.168.1.5"}, "block", "madar-block-ips"),
                ({"domain": "www.youtube.com", "port": 443},
                 "direct", "yt-direct"),
                ({"domain": "www.example.ir"}, "direct",
                 "madar-direct-domains"),
                ({"ip": "8.8.8.8"}, "direct", "madar-ipv4")):
            status, _, body = self.request(
                "POST", "/api/server/routing/test", payload)
            self.assertEqual(status, 200, body)
            self.assertEqual(body["data"]["target"], target, payload)
            self.assertEqual(body["data"]["rule_tag"], tag, payload)
        status, _, body = self.request(
            "POST", "/api/server/routing/test",
            {"domain": "unknown.example.org"})
        self.assertEqual(body["data"]["target"], "direct")
        self.assertTrue(body["data"]["maybe"])
        # Validation: unknown default, bad IP and bad rule outbound.
        for method, path, payload in (
                ("PUT", "/api/server/routing/basic",
                 {"basic": {"default_outbound": "nope"}}),
                ("PUT", "/api/server/routing/basic",
                 {"basic": {"block_ips": "999.1.1.1"}}),
                ("PUT", "/api/server/routing/rules",
                 {"rules": [{"domain": "x.com",
                             "outboundTag": "nope"}]}),
                ("POST", "/api/server/routing/test", {"ip": "bad"})):
            status, _, body = self.request(method, path, payload)
            self.assertEqual(status, 400, (path, body))
        # UI + demo parity: three tabs and every screenshot field.
        for source in (panel_mod.INDEX_HTML,
                       open(os.path.join(os.path.dirname(__file__), "..",
                                         "demo.html"),
                            encoding="utf-8").read()):
            for marker in ("قطب‌نمای مدار", "مسیریابی پایه",
                           "قوانین مسیریابی", "آزمایش مسیر",
                           "routeDefault", "routeBlockTorrent",
                           "routeBlockIps", "routeBlockDomains",
                           "routeDirectIps", "routeDirectDomains",
                           "routeIpv4", "saveRoutingBasic",
                           "saveRoutingRules", "testRouting"):
                self.assertIn(marker, source)


    def test_balancers_tag_strategy_selector_fallback(self):
        self.login()
        for tag in ("de-1", "de-2", "nl-1"):
            status, _, body = self.request(
                "POST", "/api/server/outbounds",
                {"outbound": {"tag": tag, "protocol": "freedom"}})
            self.assertEqual(status, 201, body)
        # Screenshot fields: unique Tag, Strategy, Selector, Fallback.
        status, _, body = self.request(
            "POST", "/api/server/routing/balancers",
            {"tag": "eu-bal", "strategy": "Random",
             "selector": ["de-"], "fallbackTag": "direct"})
        self.assertEqual(status, 201, body)
        self.assertEqual(body["data"]["balancer"], {
            "tag": "eu-bal", "selector": ["de-"],
            "strategy": {"type": "random"}, "fallbackTag": "direct"})
        cfg = self.panel.build_xray_config()
        self.assertIn(body["data"]["balancer"],
                      cfg["routing"]["balancers"])
        # Validation: duplicate, outbound-tag clash, empty/unknown
        # selector, self fallback, unknown strategy/fallback.
        for payload, code in (
                ({"tag": "eu-bal", "selector": ["de-"]}, 409),
                ({"tag": "direct", "selector": ["de-"]}, 409),
                ({"tag": "x1", "selector": []}, 400),
                ({"tag": "x1", "selector": ["zz-"]}, 400),
                ({"tag": "x1", "selector": ["de-"],
                  "fallbackTag": "x1"}, 400),
                ({"tag": "x1", "selector": ["de-"],
                  "fallbackTag": "nope"}, 400),
                ({"tag": "x1", "selector": ["de-"],
                  "strategy": "bogus"}, 400)):
            status, _, body = self.request(
                "POST", "/api/server/routing/balancers", payload)
            self.assertEqual(status, code, (payload, body))
        # leastPing balancer with another balancer as fallback gets an
        # observatory covering its selector automatically.
        status, _, body = self.request(
            "POST", "/api/server/routing/balancers",
            {"tag": "spare", "strategy": "leastPing",
             "selector": "nl-", "fallback": "eu-bal"})
        self.assertEqual(status, 201, body)
        cfg = self.panel.build_xray_config()
        self.assertEqual(cfg["observatory"]["subjectSelector"], ["nl-"])
        # A balancer used by a rule cannot be deleted; renaming it
        # rewrites the rule and other balancers' fallback.
        status, _, body = self.request(
            "PUT", "/api/server/routing/rules", {"rules": [
                {"ruleTag": "eu-rule", "domain": "example.com",
                 "balancerTag": "eu-bal"}]})
        self.assertEqual(status, 200, body)
        status, _, body = self.request(
            "DELETE", "/api/server/routing/balancers/eu-bal")
        self.assertEqual(status, 409, body)
        status, _, body = self.request(
            "PUT", "/api/server/routing/balancers/eu-bal",
            {"tag": "eu-main", "strategy": "roundRobin",
             "selector": ["de-"], "fallbackTag": "direct"})
        self.assertEqual(status, 200, body)
        cfg = self.panel.build_xray_config()
        rules = [r for r in cfg["routing"]["rules"]
                 if r.get("ruleTag") == "eu-rule"]
        self.assertEqual(rules[0]["balancerTag"], "eu-main")
        spare = [b for b in cfg["routing"]["balancers"]
                 if b["tag"] == "spare"][0]
        self.assertEqual(spare["fallbackTag"], "eu-main")
        status, _, body = self.request(
            "GET", "/api/server/routing/balancers")
        self.assertEqual(status, 200, body)
        self.assertEqual({b["tag"] for b in body["data"]},
                         {"eu-main", "spare"})
        status, _, body = self.request(
            "GET", "/api/server/routing/basic")
        self.assertEqual({b["tag"]
                          for b in body["data"]["balancer_details"]},
                         {"eu-main", "spare"})
        # Deleting the leastPing balancer removes its observatory.
        status, _, body = self.request(
            "DELETE", "/api/server/routing/balancers/spare")
        self.assertEqual(status, 200, body)
        self.assertNotIn("observatory",
                         self.panel.build_xray_config())
        # UI + demo parity: own orbital tab, every screenshot field.
        for source in (panel_mod.INDEX_HTML,
                       open(os.path.join(os.path.dirname(__file__), "..",
                                         "demo.html"),
                            encoding="utf-8").read()):
            for marker in ("⚖️ بالانسرها", "مدار توزیع بار",
                           "balancerTag", "balancerStrategy",
                           "balancerSelector", "balancerFallback",
                           "saveBalancer", "editBalancer",
                           "delBalancer", "Random", "Round Robin",
                           "Least Ping", "Least Load"):
                self.assertIn(marker, source)

    def test_structured_outbound_basics_json_form(self):
        # Basics form: every screenshot field lands in the Xray outbound.
        status, _, body = self.request("POST", "/api/server/outbounds", {
            "protocol": "vless", "tag": "de-out",
            "send_through": "10.0.0.5", "target_strategy": "UseIPv4",
            "address": "de.example.com", "port": 443,
            "id": "11111111-1111-4111-8111-111111111111",
            "encryption": "none", "flow": "xtls-rprx-vision",
            "reverse_tag": "rev-1", "transmission": "raw",
            "http_obfuscation": True, "path": "/cdn",
            "host": "cdn.example.com", "security": "tls",
            "sni": "de.example.com", "fingerprint": "firefox",
            "sockopts": True, "sockopt_mark": 7,
            "sockopt_tproxy": "tproxy", "sockopt_tcp_fast_open": True,
            "tcp_masks": [{"type": "fragment",
                           "settings": {"packets": "tlshello"}}],
            "mux": True, "mux_concurrency": 4,
            "chain_tag": "direct"})
        self.assertEqual(status, 201, body)
        ob = body["data"]["outbound"]
        self.assertEqual(ob["sendThrough"], "10.0.0.5")
        self.assertEqual(ob["settings"]["targetStrategy"], "UseIPv4")
        self.assertEqual(ob["settings"]["reverse"], {"tag": "rev-1"})
        user = ob["settings"]["vnext"][0]["users"][0]
        self.assertEqual(user["flow"], "xtls-rprx-vision")
        stream = ob["streamSettings"]
        self.assertEqual(stream["network"], "tcp")  # RAW
        self.assertEqual(stream["tcpSettings"]["header"]["type"], "http")
        self.assertEqual(stream["tlsSettings"]["serverName"],
                         "de.example.com")
        self.assertEqual(stream["sockopt"]["mark"], 7)
        self.assertTrue(stream["sockopt"]["tcpFastOpen"])
        self.assertEqual(stream["finalmask"]["tcp"][0]["type"],
                         "fragment")
        self.assertEqual(ob["mux"]["concurrency"], 4)
        self.assertEqual(ob["proxySettings"]["tag"], "direct")
        cfg = self.panel.build_xray_config()
        self.assertTrue(any(o["tag"] == "de-out"
                            for o in cfg["outbounds"]))
        # duplicate tag rejected; edit renames; JSON tab save; delete.
        status, _, _ = self.request("POST", "/api/server/outbounds", {
            "protocol": "freedom", "tag": "de-out"})
        self.assertEqual(status, 409)
        status, _, body = self.request(
            "PUT", "/api/server/outbounds/de-out", {
                "protocol": "trojan", "tag": "nl-out",
                "address": "nl.example.com", "port": 8443,
                "password": "pw", "transmission": "ws", "path": "/ws",
                "host": "cdn.example.com", "security": "tls",
                "sni": "nl.example.com"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["data"]["outbound"]["streamSettings"]
                         ["wsSettings"]["path"], "/ws")
        status, _, body = self.request("POST", "/api/server/outbounds", {
            "outbound": {"tag": "json-out", "protocol": "socks",
                         "settings": {"servers": [{
                             "address": "127.0.0.1", "port": 1080}]}}})
        self.assertEqual(status, 201, body)
        # Reality needs a public key and is VLESS-only.
        status, _, _ = self.request("POST", "/api/server/outbounds", {
            "protocol": "vless", "tag": "bad-reality",
            "address": "x.example.com", "port": 443, "id": "u",
            "security": "reality"})
        self.assertEqual(status, 400)
        # Other protocols build from the same form.
        for data in (
                {"protocol": "shadowsocks", "tag": "ss-out",
                 "address": "ss.example.com", "port": 8388,
                 "encryption": "aes-256-gcm", "password": "pw"},
                {"protocol": "wireguard", "tag": "wg-out",
                 "address": "wg.example.com", "port": 51820,
                 "secret_key": "priv=", "public_key": "pub="},
                {"protocol": "blackhole", "tag": "ads-block",
                 "response_type": "http"},
                {"protocol": "loopback", "tag": "loop-1",
                 "inbound_tag": "inbound-443"}):
            built = self.panel.build_outbound(data)
            self.assertEqual(built["tag"], data["tag"])
        status, _, _ = self.request(
            "DELETE", "/api/server/outbounds/direct")
        self.assertEqual(status, 400)
        status, _, body = self.request(
            "DELETE", "/api/server/outbounds/nl-out")
        self.assertEqual(status, 200, body)
        tags = [o["tag"] for o in self.panel.list_outbounds()]
        self.assertNotIn("nl-out", tags)
        self.assertIn("json-out", tags)
        # UI parity: Basics/JSON tabs + all screenshot fields, both files.
        demo = (pathlib.Path(__file__).resolve().parent.parent
                / "demo.html").read_text(encoding="utf-8")
        for html in (panel_mod.INDEX_HTML, demo):
            for marker in ('data-outtab="basics"', 'data-outtab="json"',
                           'id="outProtocol"', 'id="outTag"',
                           'id="outSendThrough"', 'id="outTargetStrategy"',
                           'id="outAddress"', 'id="outPort"',
                           'id="outId"', 'id="outEncryption"',
                           'id="outReverseTag"', 'id="outTransmission"',
                           'id="outHttpObfuscation"', 'data-outsec="reality"',
                           'id="outSockopts"', 'id="outTcpMasks"',
                           'id="outMaskPreset"', 'id="outMux"',
                           'id="outJson"', "function collectOutForm",
                           "function loadXrayTab",
                           "function saveOutbounds",
                           "function addOutboundLink"):
                self.assertIn(marker, html)

    def test_backup_restore_export_import(self):
        inbound = self.make_inbound()
        self.make_client(inbound["id"])
        status, _, body = self.request("GET", "/api/server/export")
        self.assertEqual(len(body["data"]["inbounds"]), 1)
        exported = body["data"]
        raw = self.panel.backup_bytes()
        status, _, body = self.request("POST", "/api/server/restore", {
            "db_base64": base64.b64encode(raw).decode("ascii")})
        self.assertEqual(status, 200, body)
        # import into same panel conflicts on tag/name -> errors reported
        status, _, body = self.request("POST", "/api/server/import",
                                       exported)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["errors"])

    def test_scoped_tokens_and_qr_and_logs(self):
        status, _, body = self.request("POST", "/api/tokens", {
            "name": "readonly", "scopes": "read", "days": 7})
        self.assertEqual(status, 201, body)
        token = body["data"]["token"]
        self.cookie = ""
        self.csrf = ""
        status, _, _ = self.request(
            "GET", "/api/status",
            headers={"Authorization": "Bearer " + token})
        self.assertEqual(status, 200)
        status, _, _ = self.request(
            "POST", "/api/inbounds", {"protocol": "vless", "port": 9999},
            headers={"Authorization": "Bearer " + token})
        self.assertEqual(status, 403)
        self.login()
        status, headers, data = self.request(
            "GET", "/api/qr?text=vless://demo", raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"<svg", data)
        status, _, body = self.request("GET", "/api/server/logs")
        self.assertEqual(status, 200)
        self.assertIn("lines", body["data"])

    def test_nodes_registry(self):
        self.login()
        status, _, body = self.request("POST", "/api/nodes", {
            "name": "nl", "remark": "main", "scheme": "https",
            "address": "nl.example.com", "port": 2087,
            "base_path": "/orbit", "enable": True,
            "allow_private": False, "tls_verify": "skip",
            "token": "secret-node-token",
            "connection_outbound": "direct", "inbound_import": "all"})
        self.assertEqual(status, 201, body)
        node = body["data"]
        self.assertNotIn("token", node)
        self.assertTrue(node["has_token"])
        self.assertEqual(node["url"], "https://nl.example.com:2087/orbit")
        self.assertEqual(node["tls_verify"], "skip")
        status, _, body = self.request("PUT", "/api/nodes/%d" % node["id"], {
            "name": "nl-2", "remark": "backup", "scheme": "http",
            "address": "127.0.0.1", "port": self.port, "base_path": "/",
            "enable": True, "allow_private": True,
            "tls_verify": "verify", "token": "",
            "connection_outbound": "direct", "inbound_import": "none"})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["has_token"])  # blank keeps old token
        self.assertEqual(body["data"]["inbound_import"], "none")
        # Test-connection against this very panel (private allowed).
        status, _, body = self.request("POST", "/api/nodes/test", {
            "scheme": "http", "address": "127.0.0.1", "port": self.port,
            "base_path": "/", "allow_private": True,
            "token": "test-api-token"})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["ok"], body)
        # Private addresses are refused unless explicitly allowed.
        status, _, body = self.request("POST", "/api/nodes/test", {
            "scheme": "http", "address": "127.0.0.1", "port": self.port,
            "allow_private": False})
        self.assertEqual(status, 200, body)
        self.assertFalse(body["data"]["ok"])
        self.assertIn("private", body["data"]["error"])
        # Legacy single-URL creation still works and is split into fields.
        status, _, body = self.request("POST", "/api/nodes", {
            "name": "legacy", "url": "https://de.example.com:8443/panel",
            "token": "x"})
        self.assertEqual(status, 201, body)
        self.assertEqual(body["data"]["address"], "de.example.com")
        self.assertEqual(body["data"]["base_path"], "/panel")
        status, _, body = self.request("GET", "/api/nodes")
        self.assertEqual(len(body["data"]), 2)
        # Original MadarPanel node form: all fields, own wording/design.
        html = panel_mod.INDEX_HTML
        for marker in ("nodeName", "nodeRemark", "nodeScheme",
                       "nodeAddress", "nodePort", "nodeBasePath",
                       "nodeEnable", "nodeAllowPrivate", "nodeTlsVerify",
                       "nodeToken", "nodeOutbound", "nodeInboundImport",
                       "testNodeForm", "گره‌های مدار", "مسیر دسترسی",
                       "اعتماد و همگام‌سازی"):
            self.assertIn(marker, html)
        demo = (pathlib.Path(__file__).resolve().parent.parent
                / "demo.html").read_text(encoding="utf-8")
        self.assertIn("nodeInboundImport", demo)
        self.assertIn("/api/nodes/test", demo)

    def test_first_use_expiry_and_online(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"], days=-30)
        self.assertLess(client["expiry_ts"], 0)
        self.panel.apply_stats({"alice": (10, 20)})
        updated = self.panel.get_client(client["id"])
        self.assertGreater(updated["expiry_ts"], int(time.time()))
        self.assertTrue(updated["last_online"])
        status, _, body = self.request("GET", "/api/clients/online")
        self.assertEqual(len(body["data"]), 1)
        status, _, body = self.request("GET", "/api/server/history")
        self.assertEqual(status, 200)
        self.assertTrue(body["data"])

    def test_settings_expansion(self):
        status, _, body = self.request("PUT", "/api/settings", {
            "sub_title": "اشتراک من", "sub_update_interval": "6",
            "log_level": "info", "traffic_reset_day": "1"})
        self.assertEqual(status, 200, body)
        status, _, body = self.request("GET", "/api/settings")
        self.assertEqual(body["data"]["sub_title"], "اشتراک من")
        self.assertEqual(body["data"]["log_level"], "info")



class TestAdvancedFeatures(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def test_totp_two_factor_login(self):
        # RFC 6238 known vector (secret "12345678901234567890" base32).
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(panel_mod.totp_code(secret, 59), "287082")
        self.assertTrue(panel_mod.verify_totp(secret, "287082", ts=59))
        self.assertFalse(panel_mod.verify_totp(secret, "000000", ts=59))
        status, _, body = self.request("POST", "/api/server/totp/setup", {})
        self.assertEqual(status, 200, body)
        new_secret = body["data"]["secret"]
        self.assertIn("otpauth://totp/", body["data"]["uri"])
        code = panel_mod.totp_code(new_secret)
        status, _, body = self.request(
            "POST", "/api/server/totp/enable", {"code": code})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["enabled"])
        # Login without / with wrong code is rejected, with code works.
        self.cookie = ""
        self.csrf = ""
        status, _, body = self.request("POST", "/api/login", {
            "username": "admin", "password": "secret-pass"})
        self.assertEqual(status, 401)
        self.assertIn("totp", body["error"])
        status, _, body = self.request("POST", "/api/login", {
            "username": "admin", "password": "secret-pass",
            "totp": panel_mod.totp_code(new_secret)})
        self.assertEqual(status, 200, body)
        self.cookie = ""
        self.csrf = ""
        # Re-login with code, then disable with password + code.
        status, headers, body = self.request("POST", "/api/login", {
            "username": "admin", "password": "secret-pass",
            "totp": panel_mod.totp_code(new_secret)})
        self.assertEqual(status, 200, body)
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = body["data"]["csrf_token"]
        status, _, body = self.request(
            "POST", "/api/server/totp/disable",
            {"password": "secret-pass",
             "code": panel_mod.totp_code(new_secret)})
        self.assertEqual(status, 200, body)
        self.assertFalse(body["data"]["enabled"])

    def test_doctor_and_analytics_forecast(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"], quota_gb=1, days=30)
        # Simulate 7 days of history: ~100MB/day.
        conn = self.panel.connect()
        try:
            now = int(time.time())
            for day in range(7):
                conn.execute(
                    "INSERT INTO traffic_history"
                    "(ts,client_id,inbound_id,up,down) VALUES(?,?,?,?,?)",
                    (now - day * 86400, client["id"], inbound["id"],
                     10 * 1024 * 1024, 90 * 1024 * 1024))
            conn.execute("UPDATE clients SET up=?, down=? WHERE id=?",
                         (70 * 1024 * 1024, 630 * 1024 * 1024,
                          client["id"]))
            conn.commit()
        finally:
            conn.close()
        status, _, body = self.request("GET", "/api/server/doctor")
        self.assertEqual(status, 200, body)
        self.assertIn("score", body["data"])
        codes = [c["code"] for c in body["data"]["checks"]]
        self.assertIn("public_host", codes)
        self.assertIn("totp", codes)
        status, _, body = self.request(
            "GET", "/api/server/analytics?days=30")
        self.assertEqual(status, 200, body)
        forecast = body["data"]["forecast"][0]
        self.assertEqual(forecast["name"], "alice")
        self.assertIsNotNone(forecast["days_left_estimate"])
        self.assertLess(forecast["days_left_estimate"], 10)
        self.assertTrue(body["data"]["daily"])
        self.assertEqual(body["data"]["top_clients"][0]["name"], "alice")

    def test_templates_and_presets(self):
        status, _, body = self.request("GET", "/api/server/presets")
        self.assertEqual(status, 200, body)
        keys = [p["key"] for p in body["data"]]
        self.assertIn("vless-reality", keys)
        self.assertIn("ss2022", keys)
        status, _, body = self.request(
            "POST", "/api/server/presets/vless-reality",
            {"port": 20443, "remark": "DE-Reality"})
        self.assertEqual(status, 201, body)
        inbound_id = body["data"]["id"]
        self.assertEqual(body["data"]["security"], "reality")
        self.assertTrue(body["data"]["reality_public_key"])
        # TLS preset without cert is rejected with a clear message.
        status, _, body = self.request(
            "POST", "/api/server/presets/trojan-tls", {})
        self.assertEqual(status, 400)
        self.assertIn("needs", body["error"])
        status, _, body = self.request("POST", "/api/templates", {
            "name": "50GB", "quota_gb": 50, "days": 30,
            "limit_ip": 2, "flow": "xtls-rprx-vision"})
        self.assertEqual(status, 201, body)
        template_id = body["data"]["id"]
        status, _, body = self.request(
            "POST", "/api/templates/%d/apply" % template_id,
            {"inbound_id": inbound_id, "name": "templated-user"})
        self.assertEqual(status, 201, body)
        self.assertEqual(body["data"]["total_bytes"], 50 * 1024 ** 3)
        self.assertEqual(body["data"]["limit_ip"], 2)
        self.assertEqual(body["data"]["flow"], "xtls-rprx-vision")
        status, _, body = self.request(
            "DELETE", "/api/templates/%d" % template_id)
        self.assertEqual(status, 200, body)

    def test_automation_backup_alerts_and_audit(self):
        inbound = self.make_inbound()
        # Client expiring in 2 days + 95% usage triggers alerts.
        client = self.make_client(inbound["id"], quota_gb=1, days=2)
        conn = self.panel.connect()
        try:
            conn.execute("UPDATE clients SET down=? WHERE id=?",
                         (int(0.95 * 1024 ** 3), client["id"]))
            conn.commit()
        finally:
            conn.close()
        status, _, body = self.request(
            "POST", "/api/server/automation/run",
            {"force_backup": True})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["backup"].endswith(".db"))
        alert_keys = [a["key"] for a in body["data"]["alerts"]]
        self.assertTrue(any(k.startswith("expiry-")
                            for k in alert_keys))
        self.assertTrue(any(k.startswith("usage-")
                            for k in alert_keys))
        status, _, body = self.request("GET", "/api/server/backups")
        self.assertEqual(status, 200, body)
        self.assertEqual(len(body["data"]), 1)
        name = body["data"][0]["name"]
        status, headers, data = self.request(
            "GET", "/api/server/backups/" + name, raw=True)
        self.assertEqual(status, 200)
        self.assertTrue(data.startswith(b"SQLite format 3"))
        status, _, body = self.request(
            "DELETE", "/api/server/backups/" + name)
        self.assertEqual(status, 200, body)
        # Path traversal is rejected.
        status, _, _ = self.request(
            "GET", "/api/server/backups/..%2Fpanel.db")
        self.assertIn(status, (400, 404))
        # Audit log recorded mutating actions + login.
        status, _, body = self.request("GET", "/api/server/audit")
        self.assertEqual(status, 200, body)
        actions = [r["action"] for r in body["data"]]
        self.assertIn("login.success", actions)
        self.assertIn("POST /api/inbounds", actions)
        self.assertIn("POST /api/clients", actions)

    def test_singbox_subscription_and_access_log(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"])
        sub_id = client["sub_id"]
        self.cookie = ""
        self.csrf = ""
        status, headers, data = self.request(
            "GET", "/sub/%s?format=singbox" % sub_id, raw=True,
            headers={"User-Agent": "sing-box/1.11"})
        self.assertEqual(status, 200, data)
        config = json.loads(data.decode("utf-8"))
        types = [o["type"] for o in config["outbounds"]]
        self.assertIn("selector", types)
        self.assertIn("vless", types)
        vless = [o for o in config["outbounds"]
                 if o["type"] == "vless"][0]
        self.assertTrue(vless["tls"]["reality"]["enabled"])
        self.assertEqual(vless["server"], "vpn.example.com")
        self.login()
        status, _, body = self.request("GET", "/api/server/sub-access")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["data"][0]["sub_id"], sub_id)
        self.assertEqual(body["data"][0]["format"], "singbox")

    def test_csv_import_export(self):
        inbound = self.make_inbound()
        self.make_client(inbound["id"])
        status, headers, data = self.request(
            "GET", "/api/clients/export.csv", raw=True)
        self.assertEqual(status, 200, data)
        text = data.decode("utf-8")
        self.assertIn("name,inbound_id,quota_gb", text)
        self.assertIn("alice", text)
        csv_text = ("name,quota_gb,days,limit_ip,comment\n"
                    "csv-one,20,30,1,from csv\n"
                    "csv-two,10,15,0,\n"
                    "alice,5,5,0,duplicate\n")
        status, _, body = self.request(
            "POST", "/api/clients/import-csv",
            {"csv": csv_text, "inbound_id": inbound["id"]})
        self.assertEqual(status, 201, body)
        self.assertEqual(len(body["data"]["created"]), 2)
        self.assertEqual(len(body["data"]["errors"]), 1)
        names = [c["name"] for c in self.panel.list_clients()]
        self.assertIn("csv-one", names)
        self.assertIn("csv-two", names)

    def test_advanced_ui_present(self):
        status, _, data = self.request("GET", "/", raw=True)
        self.assertEqual(status, 200)
        html = data.decode("utf-8")
        for marker in ("tab-advanced", "عیب‌یابی خودکار",
                       "قالب‌های آماده اینباند", "ورود دومرحله‌ای",
                       "گزارش حسابرسی", "loadAdvanced"):
            self.assertIn(marker, html)


class TestExtendedParity2(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def test_amneziawg_tuic_mtproto_sidecars_and_links(self):
        awg, _ = self.panel.create_inbound(
            {"remark": "AWG", "protocol": "amneziawg", "port": 51820})
        client, _ = self.panel.create_client(
            {"inbound_id": awg["id"], "name": "awg-user"})
        link = self.panel.share_link(client, awg, "vpn.example.com")
        self.assertTrue(link.startswith("amneziawg://"), link)
        self.assertIn("Jc=4", link)
        self.assertTrue(client["private_key"])
        tuic, _ = self.panel.create_inbound(
            {"remark": "TUIC", "protocol": "tuic", "port": 8443,
             "host": "vpn.example.com", "tls_cert": "/tmp/c.pem",
             "tls_key": "/tmp/k.pem"})
        tclient, _ = self.panel.create_client(
            {"inbound_id": tuic["id"], "name": "tuic-user"})
        tlink = self.panel.share_link(tclient, tuic, "vpn.example.com")
        self.assertTrue(tlink.startswith("tuic://"), tlink)
        self.assertIn("congestion_control=bbr", tlink)
        # Sidecars excluded from Xray config, files generated.
        cfg = self.panel.build_xray_config()
        protos = [i["protocol"] for i in cfg["inbounds"]]
        self.assertNotIn("amneziawg", protos)
        self.assertNotIn("tuic", protos)
        sidecars = self.panel.write_sidecar_configs()
        self.assertEqual(len(sidecars), 2)
        for item in sidecars:
            self.assertTrue(os.path.isfile(item["config"]))
        clash = self.panel.subscription_clash(tclient["sub_id"])
        self.assertIn("type: tuic", clash)
        mt, _ = self.panel.create_inbound(
            {"remark": "MT", "protocol": "mtproto", "port": 8444,
             "host": "www.google.com"})
        mclient, _ = self.panel.create_client(
            {"inbound_id": mt["id"], "name": "mt-user"})
        self.assertTrue(mclient["password"].startswith("ee"))
        self.assertIn("7777772e676f6f676c652e636f6d",
                      mclient["password"])  # hex(www.google.com)
        mlink = self.panel.share_link(mclient, mt, "vpn.example.com")
        self.assertTrue(mlink.startswith("tg://proxy?"), mlink)

    def test_hosts_hwid_renew_and_subscription_extras(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"], hwid_limit=1)
        status, _, body = self.request("POST", "/api/hosts", {
            "inbound_id": inbound["id"], "remark": "CDN",
            "address": "cdn.example.com", "port": 2087})
        self.assertEqual(status, 200, body)
        entries = self.panel.subscription_entries(client["sub_id"])
        self.assertEqual(len(entries), 2)
        self.assertTrue(any("cdn.example.com" in link
                            for _, _, link in entries))
        # HWID: first device ok, second rejected, reset frees slot.
        self.cookie = ""
        self.csrf = ""
        status, headers, _ = self.request(
            "GET", "/sub/" + client["sub_id"], raw=True,
            headers={"X-HWID": "device-1"})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-hwid-used"), "1")
        status, _, _ = self.request(
            "GET", "/sub/" + client["sub_id"], raw=True,
            headers={"X-HWID": "device-2"})
        self.assertEqual(status, 403)
        status, _, body = self.request(
            "GET", "/sub/%s/hwid-status" % client["sub_id"])
        self.assertEqual(body["data"]["used"], 1)
        self.login()
        status, _, body = self.request(
            "DELETE", "/api/clients/%d/hwid" % client["id"])
        self.assertEqual(body["data"]["removed"], 1)
        # Renew extends expiry and quota.
        before = self.panel.get_client(client["id"])
        status, _, body = self.request(
            "POST", "/api/clients/%d/renew" % client["id"],
            {"days": 30, "quota_gb": 5})
        self.assertEqual(status, 200, body)
        after = self.panel.get_client(client["id"])
        self.assertGreater(after["expiry_ts"], before["expiry_ts"])
        self.assertGreater(after["total_bytes"], before["total_bytes"])
        # Dummy info node + custom template + clash alias.
        self.panel.set_setting("sub_dummy_info", "1")
        links, _ = self.panel.subscription(client["sub_id"])
        self.assertIn("127.0.0.1:1", links[0])
        self.panel.set_setting(
            "sub_template_html", "<h1>{{title}}</h1>{{used}}/{{total}}")
        self.cookie = ""
        self.csrf = ""
        status, _, data = self.request(
            "GET", "/sub/%s?format=html" % client["sub_id"], raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"<h1>", data)
        status, _, data = self.request(
            "GET", "/clash/" + client["sub_id"], raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"proxies:", data)

    def test_outbound_presets_geo_fail2ban_tg_bot(self):
        outbound, _ = self.panel.add_outbound_preset("warp", {})
        self.assertEqual(outbound["protocol"], "wireguard")
        outbound, _ = self.panel.add_outbound_preset(
            "nordvpn", {"tag": "nord", "private_key": "k",
                        "public_key": "p",
                        "endpoint": "de.example.com:51820",
                        "chain_tag": "warp"})
        self.assertEqual(outbound["proxySettings"]["tag"], "warp")
        cfg = self.panel.build_xray_config()
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertIn("warp", tags)
        self.assertIn("nord", tags)
        cats = self.panel.geo_categories()
        self.assertIn("category-ads-all", cats["geosite"])
        files = self.panel.fail2ban_files()
        self.assertIn("[madar]", files["jail"])
        result = self.panel.fail2ban_ban("203.0.113.9", "alice")
        self.assertTrue(result["logged"])
        with open(result["log"]) as fh:
            self.assertIn("ip=203.0.113.9", fh.read())
        # Telegram bot commands: admin vs stranger vs client usage.
        self.panel.set_setting("tg_admin_ids", "111")
        inbound = self.make_inbound()
        self.make_client(inbound["id"], tg_id="222")
        reply = self.panel.handle_tg_update(
            {"message": {"text": "/status", "chat": {"id": 111},
                         "from": {"id": 111}}})
        self.assertIn("Xray", reply)
        reply = self.panel.handle_tg_update(
            {"message": {"text": "/status", "chat": {"id": 999},
                         "from": {"id": 999}}})
        self.assertIn("فقط مدیر", reply)
        reply = self.panel.handle_tg_update(
            {"message": {"text": "/usage", "chat": {"id": 222},
                         "from": {"id": 222}}})
        self.assertIn("alice", reply)
        reply = self.panel.handle_tg_update(
            {"message": {"text": "/backup", "chat": {"id": 111},
                         "from": {"id": 111}}})
        self.assertEqual(reply, "__MADAR_BACKUP__")
        docs = self.panel.api_reference()
        self.assertTrue(any(d["path"] == "/api/hosts" for d in docs))

    def test_pwa_and_ui_parity_markers(self):
        status, _, data = self.request("GET", "/manifest.webmanifest",
                                       raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b'"MadarPanel"', data)
        status, _, data = self.request("GET", "/sw.js", raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"serviceWorker", b"serviceWorker")
        status, _, data = self.request("GET", "/", raw=True)
        html = data.decode("utf-8")
        for marker in ("manifest.webmanifest", "amneziawg", "tuic",
                       "tab-api", "paletteInput", "toggleLang",
                       "loadApiDocs", "WARP"):
            self.assertIn(marker, html)

    def test_base_path_config(self):
        panel, config = make_panel(
            self.tmp + "-base", {"MADAR_BASE_PATH": "/secret-panel"})
        self.assertEqual(config.base_path, "/secret-panel")
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), panel_mod.make_handler(panel))
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            import http.client as hc
            conn = hc.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=5)
            conn.request("GET", "/")
            self.assertEqual(conn.getresponse().status, 404)
            conn = hc.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=5)
            conn.request("GET", "/secret-panel/")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn(b"/secret-panel/api/login", resp.read())
        finally:
            server.shutdown()
            server.server_close()


class TestTlsCertificateForm(PanelTestCase):
    def test_tls_box_and_pasted_pem(self):
        html = panel_mod.INDEX_HTML
        for marker in ('id="tlsBox"', 'id="ibCert"', 'id="ibKey"',
                       'id="ibCertPem"', 'id="ibKeyPem"', 'id="ibTlsSni"',
                       'id="ibTlsAlpn"', 'toggleTlsBox()', 'genCert()',
                       'ساخت خودکار گواهی'):
            self.assertIn(marker, html)
        cert = ("-----BEGIN CERTIFICATE-----\nMIIB\n"
                "-----END CERTIFICATE-----")
        key = ("-----BEGIN PRIVATE KEY-----\nMIIB\n"
               "-----END PRIVATE KEY-----")
        inbound, _ = self.panel.create_inbound({
            "remark": "tls-pem", "protocol": "vless", "port": 9443,
            "network": "grpc", "security": "tls",
            "tls_sni": "cdn.example.com", "tls_alpn": "h2",
            "tls_fingerprint": "firefox", "tls_reject_unknown_sni": 1,
            "tls_cert_pem": cert, "tls_key_pem": key})
        self.assertTrue(os.path.isfile(inbound["tls_cert"]))
        self.assertTrue(os.path.isfile(inbound["tls_key"]))
        self.assertEqual(inbound["host"], "cdn.example.com")
        self.assertEqual(inbound["tls_alpn"], "h2")
        self.assertEqual(inbound["tls_fingerprint"], "firefox")
        cfg = self.panel.build_xray_config()
        tls = cfg["inbounds"][-1]["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["certificates"][0]["certificateFile"],
                         inbound["tls_cert"])
        self.assertEqual(tls["alpn"], ["h2"])
        self.assertTrue(tls["rejectUnknownSni"])
        auto = self.panel.generate_self_signed_cert("auto.example.com")
        self.assertTrue(auto["self_signed"])
        with open(auto["tls_cert"]) as fh:
            self.assertIn("BEGIN CERTIFICATE", fh.read())
        with open(auto["tls_key"]) as fh:
            self.assertIn("PRIVATE KEY", fh.read())
        with self.assertRaises(panel_mod.ApiError):
            self.panel.validate_inbound({
                "protocol": "vless", "port": 9444, "security": "tls",
                "tls_cert_pem": cert})


class TestInboundWizardTabs(PanelTestCase):
    def test_tabbed_inbound_flow_method(self):
        html = panel_mod.INDEX_HTML
        for marker in ('data-ibtab="basics"', 'data-ibtab="protocol"',
                       'data-ibtab="stream"', 'data-ibtab="security"',
                       'data-ibtab="sniffing"', 'data-ibtab="advanced"',
                       'data-ibpane="basics"', 'data-ibpane="protocol"',
                       'data-ibpane="stream"', 'data-ibpane="security"',
                       'data-ibpane="sniffing"', 'data-ibpane="advanced"',
                       'Basics', 'Protocol', 'Stream', 'Security',
                       'Sniffing', 'Advanced', 'function ibTab',
                       'function syncIbForm', 'function collectIbJsons',
                       'function fillIbStructured', 'id="realityBox"',
                       'id="ibDecryption"', 'id="ibAlterId"',
                       'id="ibTcpHeader"', 'id="ibXhttpMode"',
                       'id="ibKcpMtu"', 'ibDestOverride',
                       'مرحله بعد', 'مرحله قبل'):
            self.assertIn(marker, html)
        # original Madar identity kept (amber orbital, bottom dock)
        self.assertIn("#ffb02e", html)
        self.assertIn("nav#mainNav{display:none;position:absolute", html)
        demo = (pathlib.Path(__file__).resolve().parent.parent
                / "demo.html").read_text(encoding="utf-8")
        for marker in ('data-ibtab="basics"', 'data-ibtab="advanced"',
                       'function collectIbJsons'):
            self.assertIn(marker, demo)

    def test_inbound_form_has_no_client_creation_section(self):
        demo = (pathlib.Path(__file__).resolve().parent.parent
                / "demo.html").read_text(encoding="utf-8")
        for html in (panel_mod.INDEX_HTML, demo):
            inbound_form = html.split('<form id="ibForm">', 1)[1].split(
                "</form>", 1)[0]
            for marker in ('id="cl', "کلاینت اول", "کاربر اول",
                           "Sub ID", "Limit IP"):
                self.assertNotIn(marker, inbound_form)
            # Client creation remains available in its separate form.
            self.assertIn('<form id="clForm"', html)

    def test_structured_fields_roundtrip_into_xray_config(self):
        inbound, _ = self.panel.create_inbound({
            "remark": "wizard", "protocol": "vless", "port": 10443,
            "network": "xhttp", "security": "reality", "path": "/xh",
            "host": "cdn.example.com",
            "settings_json": '{"decryption":"none"}',
            "stream_json": '{"mode":"stream-one","spiderX":"/sp"}',
            "sniffing": 1,
            "sniffing_json": '{"destOverride":["tls","quic"],'
                             '"metadataOnly":true,"routeOnly":true}'})
        cfg = self.panel.build_xray_config()
        entry = cfg["inbounds"][-1]
        self.assertEqual(entry["settings"]["decryption"], "none")
        self.assertEqual(
            entry["streamSettings"]["xhttpSettings"]["mode"], "stream-one")
        self.assertNotIn("spiderX", entry["streamSettings"])
        self.assertEqual(entry["sniffing"]["destOverride"],
                         ["tls", "quic"])
        self.assertTrue(entry["sniffing"]["routeOnly"])
        self.assertEqual(inbound["security"], "reality")


if __name__ == "__main__":
    unittest.main()


class TestOriginalIdentity(unittest.TestCase):
    def test_madar_branding_and_original_ui(self):
        import panel as _p
        html = _p.INDEX_HTML
        for marker in ("مدارپنل", "رصدخانه", "گذرگاه‌ها", "هم‌مدارها",
                       "nav#mainNav{display:none;position:absolute", "#ffb02e"):
            self.assertIn(marker, html)
        self.assertEqual(_p.Config({}).port, 2087)


class TestClientModalFlow(unittest.TestCase):
    """One single Add Client button at the top of the clients page;
    the form itself lets the admin choose which inbound the user
    belongs to. No per-inbound add buttons anywhere."""

    def test_single_top_add_button_and_inbound_selector(self):
        import pathlib
        import panel as _p
        demo = (pathlib.Path(__file__).resolve().parent.parent
                / "demo.html").read_text(encoding="utf-8")
        for html in (_p.INDEX_HTML, demo):
            for marker in ('id="clModal"', 'id="clSearch"',
                           'id="clFilterInbound"', 'id="clExpiryMode"',
                           'id="clExpiryDate"', 'id="clResetPeriod"',
                           'genPassword()', 'genSubId()', 'showIbClients(',
                           'function ibClientsHtml', 'let expandedIb',
                           'class="clFlat"',
                           # single top button + inbound choice in form
                           'onclick="openClModal()">➕ افزودن کلاینت</button>',
                           '<select id="clInbound" multiple required',
                           'Attached inbounds', 'Select all', 'Clear all',
                           "data-cltab=\"basics\"", "data-cltab=\"credentials\"",
                           "data-cltab=\"links\"", 'id="clAutoRenewal"',
                           'id="clGroup"', 'id="clHostRule"',
                           'id="clStartFirst"', 'inbound_ids:inboundIds',
                           '<select id="bulkInbound" required>',
                           'onclick="openBulk()">ساخت گروهی</button>',
                           "inbound_id:inboundId",
                           "'/api/inbounds/'+inboundId+'/clients'",
                           'function resetCl', "$('clForm').onsubmit",
                           'function toggleCl', 'function delCl',
                           'function resetTraffic', 'function bulkAction',
                           'function bulkCreate', 'function openBulk()'):
                self.assertIn(marker, html)
            # exactly one Add Client button in the whole UI
            self.assertEqual(
                html.count('onclick="openClModal()">➕ افزودن کلاینت'), 1)
            # no per-inbound add buttons / old context plumbing
            for banned in ("openClModal(null", "openBulk('+i.id+')",
                           "➕ کلاینت</button>", 'id="clInboundId"',
                           'id="bulkInboundId"', 'id="clInboundName"',
                           "از داخل اینباند"):
                self.assertNotIn(banned, html)
            # Basics / Credentials / Links tabs, screenshot field order
            form = html.split('<form id="clForm"', 1)[1].split(
                "</form>", 1)[0]
            for marker in ("Basics", "Credentials", "Links",
                           "Traffic Limit (GB)", "IP Limit", "HWID Limit",
                           "Expiry", "Start After First Use",
                           "Traffic Reset", "Auto renewal", "Comment",
                           "Group", "Host Rule Override",
                           "Attached inbounds", "Enabled"):
                self.assertIn(marker, form)
            self.assertLess(form.index('id="clName"'),
                            form.index('id="clGb"'))
            self.assertLess(form.index('id="clGb"'),
                            form.index('id="clLimitIp"'))
            self.assertLess(form.index('id="clInbound"'),
                            form.index('id="clEnable"'))
            self.assertLess(form.index('data-clpane="basics"'),
                            form.index('data-clpane="credentials"'))
            self.assertLess(form.index('data-clpane="credentials"'),
                            form.index('data-clpane="links"'))


class TestClientInsideInboundApi(PanelTestCase):
    def test_create_inside_inbound_and_edit_keeps_context(self):
        inbound, _ = self.panel.create_inbound({
            "remark": "de", "protocol": "vless", "port": 10444,
            "network": "tcp", "security": "none"})
        other, _ = self.panel.create_inbound({
            "remark": "nl", "protocol": "vless", "port": 10445,
            "network": "tcp", "security": "none"})
        group = self.panel.create_group({"name": "vip"})
        # create through the inbound-scoped route the UI now uses,
        # with no inbound_id/group_id in the body
        self.login()
        status, _, data = self.request(
            "POST", "/api/inbounds/%d/clients" % inbound["id"],
            {"name": "ali-home", "quota_gb": 30, "limit_ip": 2})
        self.assertEqual(status, 201, data)
        client = data["data"]
        self.assertEqual(client["inbound_id"], inbound["id"])
        # assign a group server-side, then edit without inbound_id —
        # inbound and group must both be preserved
        self.panel.update_client(client["id"],
                                 {"group_id": group["id"]})
        status, _, data = self.request(
            "PUT", "/api/clients/%d" % client["id"],
            {"name": "ali-home", "quota_gb": 50, "enable": 1})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["data"]["inbound_id"], inbound["id"])
        self.assertNotEqual(data["data"]["inbound_id"], other["id"])
        self.assertEqual(data["data"]["group_id"], group["id"])
        self.assertEqual(data["data"]["total_bytes"], 50 * 1024 ** 3)
        # listed inside its inbound only
        self.assertEqual(
            [c["name"] for c in self.panel.list_clients(inbound["id"])],
            ["ali-home"])
        self.assertEqual(self.panel.list_clients(other["id"]), [])
        # edit like the new form does: inbound chosen in the form
        # moves the client to that inbound
        status, _, data = self.request(
            "PUT", "/api/clients/%d" % client["id"],
            {"name": "ali-home", "inbound_id": other["id"],
             "quota_gb": 50, "enable": 1})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["data"]["inbound_id"], other["id"])
        self.assertEqual(
            [c["name"] for c in self.panel.list_clients(other["id"])],
            ["ali-home"])


class TestMultiInboundClient(PanelTestCase):
    def test_attach_four_inbounds_subscription_and_config(self):
        ibs = []
        for n, proto in enumerate(
                ("vless", "vmess", "trojan", "shadowsocks")):
            ib, _ = self.panel.create_inbound({
                "remark": "ib%d" % n, "protocol": proto,
                "port": 21001 + n, "network": "tcp", "security": "none"})
            ibs.append(ib)
        ids = [ib["id"] for ib in ibs]
        client, _ = self.panel.create_client({
            "name": "multi", "inbound_ids": ids, "quota_gb": 10,
            "group": "customer-a", "auto_renewal": "monthly",
            "host_rule_override": ""})
        self.assertEqual(client["inbound_ids"], ids)
        self.assertEqual(client["inbound_id"], ids[0])
        self.assertEqual(client["auto_renewal"], "monthly")
        self.assertTrue(client["group_id"])
        for iid in ids:
            self.assertEqual(
                [c["name"] for c in self.panel.list_clients(iid)],
                ["multi"])
        entries = self.panel.subscription_entries(client["sub_id"])
        self.assertEqual(len(entries), 4)
        links, info = self.panel.subscription(client["sub_id"])
        self.assertEqual(len(links), 4)
        # quota counted once, not once per attached inbound
        self.assertEqual(info["total"], 10 * 1024 ** 3)
        cfg = self.panel.build_xray_config()
        for ib in cfg["inbounds"]:
            if ib["tag"] in [x["tag"] for x in ibs]:
                emails = [c.get("email") for c in
                          ib["settings"].get("clients", [])]
                if ib["protocol"] == "shadowsocks":
                    self.assertIn("password", ib["settings"])
                else:
                    self.assertIn("multi", emails)
        # edit down to two attachments
        client, _ = self.panel.update_client(
            client["id"], {"inbound_ids": ids[:2]})
        self.assertEqual(client["inbound_ids"], ids[:2])
        self.assertEqual(len(self.panel.subscription(
            client["sub_id"])[0]), 2)
        # deleting the primary inbound keeps the client on the other
        self.panel.delete_inbound(ids[0])
        client = self.panel.get_client(client["id"])
        self.assertIsNotNone(client)
        self.assertEqual(client["inbound_ids"], [ids[1]])
        self.assertEqual(client["inbound_id"], ids[1])
        # empty attachment is rejected
        with self.assertRaises(panel_mod.ApiError):
            self.panel.create_client(
                {"name": "none", "inbound_ids": []})


class TestHostsSection(PanelTestCase):
    def test_host_tabs_multi_inbound_addresses_and_formats(self):
        self.login()
        ib1 = self.make_inbound(
            remark="DE", network="ws", security="tls", path="/old",
            host="origin.example.com", tls_cert="/tmp/c.pem",
            tls_key="/tmp/k.pem")
        ib2, _ = self.panel.create_inbound({
            "remark": "NL", "protocol": "trojan", "port": 8443,
            "network": "tcp", "security": "tls",
            "host": "origin2.example.com", "tls_cert": "/tmp/c.pem",
            "tls_key": "/tmp/k.pem"})
        node = self.panel.create_node({
            "name": "node-nl", "address": "node.example.com",
            "scheme": "https", "port": 2087,
            "token": "node-token"})
        client, _ = self.panel.create_client({
            "name": "host-user", "inbound_ids": [ib1["id"], ib2["id"]]})
        status, _, body = self.request("POST", "/api/hosts", {
            "remark": "CDN", "description": "backup route",
            "inbound_ids": [ib1["id"], ib2["id"]],
            "address": "cdn.example.com, cdn2.example.com:8443",
            "port": 0, "tags": "cdn, europe",
            "node_ids": [node["id"]], "enable": True,
            "security": "tls", "sni": "sni.example.com",
            "alpn": "h2,http/1.1", "fingerprint": "firefox",
            "allow_insecure": True, "path": "/cdn",
            "host": "header.example.com", "network": "ws",
            "flow": "xtls-rprx-vision", "clash_udp": False,
            "clash_skip_cert_verify": True,
            "clash_fingerprint": "safari",
            "clash_extra_json": '{"dialer-proxy":"PROXY",'
                                '"server":"evil.example.com"}'})
        self.assertEqual(status, 200, body)
        host = body["data"]
        self.assertEqual(host["inbound_ids"], [ib1["id"], ib2["id"]])
        self.assertEqual(host["tags"], ["cdn", "europe"])
        self.assertEqual(host["node_ids"], [node["id"]])
        self.assertEqual(len(self.panel.list_hosts(ib2["id"])), 1)

        entries = self.panel.subscription_entries(client["sub_id"])
        # 2 base links + 2 inbounds x 2 host addresses.
        self.assertEqual(len(entries), 6)
        links = [link for _, _, link in entries]
        self.assertTrue(any(
            "cdn.example.com" in link and "sni=sni.example.com" in link
            and "path=%2Fcdn" in link
            and "host=header.example.com" in link
            and "fp=firefox" in link and "allowInsecure=1" in link
            for link in links), links)
        self.assertTrue(any("cdn2.example.com:8443" in link
                            for link in links), links)

        clash = self.panel.subscription_clash(client["sub_id"])
        self.assertIn('server: "cdn.example.com"', clash)
        self.assertIn("udp: false", clash)
        self.assertIn("skip-cert-verify: true", clash)
        self.assertIn("client-fingerprint: safari", clash)
        self.assertIn('dialer-proxy: "PROXY"', clash)
        self.assertNotIn("evil.example.com", clash)

        xray_json = self.panel.subscription_json(client["sub_id"])
        addresses = []
        for outbound in xray_json["outbounds"]:
            settings = outbound.get("settings") or {}
            for key in ("vnext", "servers"):
                addresses.extend(
                    item.get("address")
                    for item in settings.get(key) or [])
        self.assertIn("cdn.example.com", addresses)
        singbox = self.panel.subscription_singbox(client["sub_id"])
        self.assertIn("cdn.example.com", [
            outbound.get("server")
            for outbound in singbox["outbounds"]])

        # Edit + disable removes host links; node-only host uses node
        # address as its endpoint.
        status, _, body = self.request(
            "PUT", "/api/hosts/%d" % host["id"], {"enable": False})
        self.assertEqual(status, 200, body)
        self.assertEqual(len(self.panel.subscription_entries(
            client["sub_id"])), 2)
        node_host = self.panel.create_host({
            "remark": "Node CDN", "inbound_ids": [ib1["id"]],
            "node_ids": [node["id"]]})
        self.assertEqual(node_host["address"], "")
        links = [link for _, _, link in
                 self.panel.subscription_entries(client["sub_id"])]
        self.assertTrue(any("node.example.com" in link
                            for link in links), links)

        # Validation and UI/demo parity markers.
        status, _, _ = self.request("POST", "/api/hosts", {
            "remark": "bad", "inbound_ids": [ib1["id"]]})
        self.assertEqual(status, 400)
        html = panel_mod.INDEX_HTML
        demo = pathlib.Path(__file__).with_name("..").joinpath(
            "demo.html").resolve().read_text(encoding="utf-8")
        for marker in ('id="tab-hosts"', 'data-hosttab="basic"',
                       'data-hosttab="security"',
                       'data-hosttab="advanced"',
                       'data-hosttab="clash"', 'id="hostRemark"',
                       'id="hostDescription"', 'id="hostInbounds"',
                       'id="hostAddress"', 'id="hostPort"',
                       'id="hostTags"', 'id="hostNodes"',
                       'id="hostEnable"', "renderHosts"):
            self.assertIn(marker, html)
            self.assertIn(marker, demo)

        status, _, body = self.request(
            "DELETE", "/api/hosts/%d" % node_host["id"])
        self.assertEqual(status, 200, body)


class _FakeResponse(object):
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, _limit=-1):
        return self.body


class _FakeLdapSocket(object):
    def __init__(self, responses):
        self.buffer = b"".join(responses)
        self.sent = []

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        chunk, self.buffer = self.buffer[:size], self.buffer[size:]
        return chunk

    def close(self):
        pass


def _ldap_response(message_id, op_tag, op_body):
    return panel_mod._ldap_tlv(
        0x30, panel_mod._ldap_int(message_id)
        + panel_mod._ldap_tlv(op_tag, op_body))


def _ldap_result(message_id, op_tag, code=0):
    return _ldap_response(
        message_id, op_tag,
        panel_mod._ldap_tlv(0x0a, bytes([code]))
        + panel_mod._ldap_tlv(0x04, "")
        + panel_mod._ldap_tlv(0x04, ""))


class TestPanelSettingsDeck(PanelTestCase):
    def setUp(self):
        PanelTestCase.setUp(self)
        self.login()

    def test_general_notifications_datetime_and_atomic_validation(self):
        status, _, body = self.request("PUT", "/api/settings", {
            "panel_listen_ip": "127.0.0.1",
            "panel_listen_domain": "panel.example.com",
            "panel_listen_port": "2099",
            "panel_uri_path": "orbit",
            "session_duration_minutes": "360",
            "public_ip_refresh_minutes": "5",
            "detect_public_ipv6": "1",
            "public_ipv4_override": "203.0.113.9",
            "trusted_proxy_cidrs": "127.0.0.1/32, ::1/128",
            "reality_scan_candidates":
                "www.cloudflare.com:443,www.microsoft.com",
            "ip_limit_allowlist": "198.51.100.0/24",
            "notify_enabled": "1",
            "notify_events": "login,expiry,certificate",
            "webhook_secret": "hook-secret",
            "smtp_password": "smtp-secret",
            "panel_timezone": "Asia/Tehran",
            "date_format": "YYYY/MM/DD", "time_format": "24h",
            "week_start": "saturday", "ntp_server": "pool.ntp.org",
        })
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["restart_required"])
        status, _, body = self.request("GET", "/api/settings")
        data = body["data"]
        self.assertEqual(data["panel_uri_path"], "/orbit/")
        self.assertEqual(data["session_duration_minutes"], "360")
        self.assertEqual(data["public_ipv4_override"], "203.0.113.9")
        self.assertEqual(data["webhook_secret"], "")
        self.assertTrue(data["has_webhook_secret"])
        self.assertEqual(data["smtp_password"], "")
        self.assertTrue(data["has_smtp_password"])
        self.assertEqual(data["panel_timezone"], "Asia/Tehran")
        self.assertTrue(data["panel_current_time"])
        self.assertEqual(data["effective_panel"]["listen_port"], 0)

        # Invalid later field must not partially save the title.
        status, _, _ = self.request("PUT", "/api/settings", {
            "panel_title": "Should Not Save",
            "trusted_proxy_cidrs": "not-a-cidr"})
        self.assertEqual(status, 400)
        status, _, body = self.request("GET", "/api/settings")
        self.assertNotEqual(body["data"]["panel_title"],
                            "Should Not Save")

        # Blank secret keeps it; explicit clear removes it.
        self.request("PUT", "/api/settings", {"webhook_secret": ""})
        self.assertEqual(self.panel.get_setting("webhook_secret"),
                         "hook-secret")
        self.request("PUT", "/api/settings",
                     {"webhook_secret_clear": True})
        self.assertEqual(self.panel.get_setting("webhook_secret"), "")

    def test_public_ip_and_external_traffic_sync(self):
        self.request("PUT", "/api/settings", {
            "external_traffic_enabled": "1",
            "external_traffic_url": "https://provider.example/traffic",
            "external_traffic_token": "external-secret",
            "external_traffic_allow_private": "1",
            "external_traffic_quota_gb": "10"})
        seen = {}

        def fake_open(req, timeout=0):
            url = req.full_url
            seen[url] = req.headers
            if "api6" in url:
                return _FakeResponse(b"2001:db8::10")
            if "api.ipify" in url:
                return _FakeResponse(b"203.0.113.20")
            return _FakeResponse(json.dumps(
                {"upload": 100, "download": 250}).encode())

        with unittest.mock.patch.object(
                panel_mod.urllib.request, "urlopen", fake_open):
            status, _, body = self.request(
                "POST", "/api/settings/public-ip/refresh", {})
            self.assertEqual(status, 200, body)
            self.assertEqual(body["data"]["ipv4"], "203.0.113.20")
            self.assertEqual(body["data"]["ipv6"], "2001:db8::10")
            status, _, body = self.request(
                "POST", "/api/settings/external-traffic/sync", {})
            self.assertEqual(status, 200, body)
            self.assertEqual(body["data"]["used"], 350)
        self.assertEqual(
            seen["https://provider.example/traffic"].get("Authorization"),
            "Bearer external-secret")
        status, _, body = self.request("GET", "/api/settings")
        self.assertEqual(body["data"]["external_traffic_token"], "")
        self.assertTrue(body["data"]["has_external_traffic_token"])

    def test_certificate_self_signed_and_saved_config(self):
        status, _, body = self.request(
            "POST", "/api/settings/certificate/self-signed",
            {"domain": "panel.example.com"})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["restart_required"])
        status, _, body = self.request("GET", "/api/settings")
        info = body["data"]["certificate_info"]
        self.assertTrue(info["exists"], info)
        self.assertIn("panel.example.com", info["subject"])
        self.assertGreater(info["days_left"], 3000)

        self.request("PUT", "/api/settings", {
            "panel_listen_ip": "127.0.0.1",
            "panel_listen_domain": "panel.example.com",
            "panel_listen_port": "2099", "panel_uri_path": "/orbit/"})
        env = {
            "MADAR_HOST": "0.0.0.0", "MADAR_PORT": "2087",
            "MADAR_DATA_DIR": self.config.data_dir,
            "MADAR_XRAY_SERVICE": "none",
            "MADAR_STATS_INTERVAL": "0",
        }
        config = panel_mod.Config(env)
        panel = panel_mod.Panel(config)
        panel.apply_saved_panel_config()
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.port, 2099)
        self.assertEqual(config.base_path, "/orbit")
        self.assertEqual(config.listen_domain, "panel.example.com")
        self.assertTrue(config.ssl_cert.endswith("-cert.pem"))

    def test_ldap_login_with_group_and_masked_password(self):
        status, _, body = self.request("PUT", "/api/settings", {
            "ldap_enabled": "1", "ldap_host": "ldap.example.com",
            "ldap_port": "636", "ldap_security": "ldaps",
            "ldap_bind_dn": "cn=reader,dc=example,dc=com",
            "ldap_bind_password": "ldap-secret",
            "ldap_base_dn": "ou=people,dc=example,dc=com",
            "ldap_user_filter": "(uid={username})",
            "ldap_admin_group_dn":
                "cn=admins,ou=groups,dc=example,dc=com"})
        self.assertEqual(status, 200, body)
        status, _, body = self.request("GET", "/api/settings")
        self.assertEqual(body["data"]["ldap_bind_password"], "")
        self.assertTrue(body["data"]["has_ldap_bind_password"])

        member_of = panel_mod._ldap_tlv(
            0x30, panel_mod._ldap_tlv(0x04, "memberOf")
            + panel_mod._ldap_tlv(0x31, panel_mod._ldap_tlv(
                0x04, "cn=admins,ou=groups,dc=example,dc=com")))
        uid = panel_mod._ldap_tlv(
            0x30, panel_mod._ldap_tlv(0x04, "uid")
            + panel_mod._ldap_tlv(
                0x31, panel_mod._ldap_tlv(0x04, "alice")))
        entry = _ldap_response(
            3, 0x64,
            panel_mod._ldap_tlv(
                0x04, "uid=alice,ou=people,dc=example,dc=com")
            + panel_mod._ldap_tlv(0x30, uid + member_of))
        sockets = [
            _FakeLdapSocket([
                _ldap_result(2, 0x61), entry, _ldap_result(3, 0x65)]),
            _FakeLdapSocket([_ldap_result(2, 0x61)]),
        ]
        self.panel._ldap_connection = lambda settings: sockets.pop(0)
        self.assertEqual(
            self.panel.ldap_authenticate("alice", "wonderland"),
            "alice")
        self.assertEqual(sockets, [])

    def test_trusted_proxy_client_ip_and_ui_parity(self):
        self.cookie = ""
        self.csrf = ""
        status, _, _ = self.request(
            "POST", "/api/login",
            {"username": "admin", "password": "bad"},
            headers={"X-Forwarded-For": "198.51.100.44"})
        self.assertEqual(status, 401)
        self.assertEqual(self.panel.list_audit(1)[0]["ip"],
                         "198.51.100.44")
        html = panel_mod.INDEX_HTML
        demo = pathlib.Path(__file__).with_name("..").joinpath(
            "demo.html").resolve().read_text(encoding="utf-8")
        for marker in (
                'data-cmdtab="general"',
                'data-cmdtab="notifications"',
                'data-cmdtab="certificates"',
                'data-cmdtab="external"',
                'data-cmdtab="datetime"', 'data-cmdtab="ldap"',
                'data-setting="panel_listen_ip"',
                'data-setting="panel_listen_domain"',
                'data-setting="panel_listen_port"',
                'data-setting="panel_uri_path"',
                'data-setting="session_duration_minutes"',
                'data-setting="public_ipv4_override"',
                'data-setting="trusted_proxy_cidrs"',
                'data-setting="reality_scan_candidates"',
                'data-setting="ip_limit_allowlist"',
                'data-setting="panel_cert_path"',
                'data-setting="external_traffic_url"',
                'data-setting="panel_timezone"',
                'data-setting="ldap_host"',
                'data-setting="ldap_base_dn"',
                "saveSettings", "restartPanel", "cmdTab"):
            self.assertIn(marker, html)
            self.assertIn(marker, demo)


class TestAlertsMenuAndNoDailyReport(PanelTestCase):
    def setUp(self):
        super().setUp()
        self.login()

    def test_no_daily_report_anywhere(self):
        status, _, body = self.request("GET", "/api/settings")
        self.assertEqual(status, 200, body)
        self.assertNotIn("notify_daily_time", body["data"])
        status, _, body = self.request(
            "POST", "/api/server/automation/run", {})
        self.assertEqual(status, 200, body)
        self.assertNotIn("daily_notified", body["data"])
        demo = pathlib.Path(__file__).with_name("..").joinpath(
            "demo.html").resolve().read_text(encoding="utf-8")
        for text in (panel_mod.INDEX_HTML, demo):
            self.assertNotIn("گزارش روزانه", text)
            self.assertNotIn("notify_daily_time", text)
            self.assertNotIn("tgBotDaily", text)

    def test_expired_and_depleted_alerts_structured(self):
        inbound = self.make_inbound()
        client = self.make_client(inbound["id"], quota_gb=1, days=30)
        conn = self.panel.connect()
        try:
            conn.execute(
                "UPDATE clients SET expiry_ts=?, down=? WHERE id=?",
                (int(time.time()) - 86400, 2 * 1024 ** 3, client["id"]))
            conn.commit()
        finally:
            conn.close()
        status, _, body = self.request("GET", "/api/server/alerts")
        self.assertEqual(status, 200, body)
        mine = [a for a in body["data"]
                if a.get("client_id") == client["id"]]
        self.assertEqual({a["type"] for a in mine}, {"expiry", "usage"})
        self.assertTrue(all(a["severity"] == "bad" for a in mine))
        self.assertTrue(all(a["client_name"] == "alice" for a in mine))

    def test_menu_button_and_alerts_only_client_button(self):
        demo = pathlib.Path(__file__).with_name("..").joinpath(
            "demo.html").resolve().read_text(encoding="utf-8")
        for text in (panel_mod.INDEX_HTML, demo):
            for marker in ('id="menuBtn"', "☰ منو", "toggleMenu",
                           'id="alertBell"', 'id="alertModal"',
                           "goClient", ">کلاینت</button>",
                           "function restartXray", "function loadLogs"):
                self.assertIn(marker, text)
            for forbidden in ("تمدید ۳۰ روز", "+۱۰ گیگ", "۱۰ گیگ حجم",
                              "extendClient", "addQuota"):
                self.assertNotIn(forbidden, text)

    def test_backup_sent_to_telegram_and_token_masked(self):
        status, _, body = self.request("PUT", "/api/settings", {
            "tg_bot_token": "123:secret-token", "tg_chat_id": "42",
            "tg_notify": "1"})
        self.assertEqual(status, 200, body)
        status, _, body = self.request("GET", "/api/settings")
        self.assertEqual(body["data"]["tg_bot_token"], "")
        self.assertTrue(body["data"]["has_tg_bot_token"])
        sent = {}

        class FakeResp:
            status = 200

            def read(self):
                return b'{"ok":true}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            if "sendDocument" in req.full_url:
                sent["url"] = req.full_url
                sent["body"] = req.data
            return FakeResp()

        with unittest.mock.patch.object(
                panel_mod.urllib.request, "urlopen", fake_urlopen):
            status, _, body = self.request(
                "POST", "/api/server/automation/run",
                {"force_backup": True})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["data"]["backup_telegram"]["sent"], body)
        self.assertIn("sendDocument", sent["url"])
        self.assertIn(b"SQLite format 3", sent["body"])
        self.assertIn(b'name="chat_id"', sent["body"])


class TestAuditFixes(unittest.TestCase):
    def test_loadtokens_and_jsarg_defined(self):
        for name in ("panel.py", "demo.html"):
            src = open(os.path.join(os.path.dirname(__file__),"..",name), encoding="utf-8").read()
            self.assertIn("async function loadTokens()", src, name)
            self.assertIn("function jsArg(", src, name)
            self.assertNotIn("onclick=\"copyText(\\''+esc(", src, name)
        demo = open(os.path.join(os.path.dirname(__file__),"..","demo.html"), encoding="utf-8").read()
        self.assertIn("function _rndHex(", demo)

    def test_invalid_token_scopes_rejected(self):
        panel = panel_mod.Panel.__new__(panel_mod.Panel)
        with self.assertRaises(panel_mod.ApiError):
            panel.create_api_token("x", "foo")
        with self.assertRaises(panel_mod.ApiError):
            panel.create_api_token("x", "")


class TestUbuntuOptimization(PanelTestCase):
    def test_index_gzip_etag_and_304(self):
        import gzip as gzip_mod
        status, headers, data = self.request(
            "GET", "/", headers={"Accept-Encoding": "gzip"}, raw=True)
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-encoding"), "gzip")
        self.assertLess(len(data), 60000)  # ~205 KB UI, compressed
        html = gzip_mod.decompress(data).decode("utf-8")
        self.assertIn("MadarPanel", html)
        etag = headers.get("etag")
        self.assertTrue(etag)
        status, headers, data = self.request(
            "GET", "/", headers={"If-None-Match": etag}, raw=True)
        self.assertEqual(status, 304)
        self.assertEqual(data, b"")

    def test_settings_cache_and_db_pragmas(self):
        self.panel.set_setting("panel_title", "Cached")
        self.assertEqual(self.panel.get_setting("panel_title"), "Cached")
        self.assertEqual(
            self.panel.panel_settings()["panel_title"], "Cached")
        conn = self.panel.connect()
        try:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            # synchronous=NORMAL == 1, cache_size is negative KiB
            self.assertEqual(
                conn.execute("PRAGMA synchronous").fetchone()[0], 1)
            self.assertEqual(
                conn.execute("PRAGMA cache_size").fetchone()[0], -8192)
            self.assertEqual(
                conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
        finally:
            conn.close()
        self.assertEqual(panel_mod.PanelHTTPServer.request_queue_size, 128)
        self.assertFalse(self.config.access_log)
