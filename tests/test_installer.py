"""Static checks for the TizroPanel installer, units and docs.

These tests never execute the installer; they only read the package files
(and run `bash -n` for a syntax check when bash is available).
"""

import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ENV_KEYS = [
    "TIZROPANEL_HOST",
    "TIZROPANEL_PORT",
    "TIZROPANEL_DATA_DIR",
    "TIZROPANEL_XRAY_BIN",
    "TIZROPANEL_XRAY_CONFIG",
    "TIZROPANEL_ADMIN_USER",
    "TIZROPANEL_ADMIN_PASSWORD",
    "TIZROPANEL_SECRET",
    "TIZROPANEL_PUBLIC_HOST",
    "TIZROPANEL_API_TOKEN",
    "TIZROPANEL_XRAY_SERVICE",
    "TIZROPANEL_STATS_INTERVAL",
]

SUBCOMMANDS = [
    "install",
    "update",
    "update-dev",
    "update-menu",
    "legacy",
    "uninstall",
    "credentials-menu",
    "reset-base-path",
    "reset-settings",
    "change-port",
    "current-settings",
    "restart",
    "restart-xray",
    "status",
    "logs",
    "autostart",
    "backup",
    "change",
    "change-credentials",
    "start",
    "stop",
    "ssl",
    "cloudflare-ssl",
    "ip-limit",
    "firewall",
    "ssh-forwarding",
    "postgres",
    "bbr",
    "geo",
    "speedtest",
    "help",
]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


class TestFilesExist(unittest.TestCase):
    def test_package_files_exist(self):
        for name in [
            "install.sh",
            "tizropanel.service",
            "xray.service",
            "README.md",
            ".env.example",
            ".gitignore",
        ]:
            with self.subTest(file=name):
                self.assertTrue((ROOT / name).is_file(), f"missing {name}")

    def test_install_sh_is_executable(self):
        self.assertTrue(os.access(ROOT / "install.sh", os.X_OK))

    def test_no_personal_data(self):
        for name in ["install.sh", "tizropanel.service", "xray.service",
                     "README.md", ".env.example"]:
            text = read(name).lower()
            # The official public repo URL is not personal data; the
            # installer needs it for clone/update. Ban the username
            # everywhere else.
            text = text.replace("github.com/stepsonabi/tizropanel", "")
            text = text.replace(
                "raw.githubusercontent.com/stepsonabi/tizropanel", "")
            with self.subTest(file=name):
                self.assertNotIn("erfan", text)
                self.assertNotIn("stepsonabi", text)


class TestInstallScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = read("install.sh")

    def test_bash_syntax(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash not available")
        result = subprocess.run(
            [bash, "-n", str(ROOT / "install.sh")],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_shebang_and_strict_mode(self):
        self.assertTrue(self.script.startswith("#!/usr/bin/env bash"))
        self.assertIn("set -euo pipefail", self.script)

    def test_menu_items(self):
        for number in range(0, 29):
            with self.subTest(menu=number):
                self.assertRegex(self.script, rf"\[\s*{number}\s*\]")
        self.assertNotRegex(self.script, r"\[\s*29\s*\]")

    def test_menu_chart_shows_main_actions(self):
        # Running the script with no argument (or typing `tizropanel`) must
        # show the grouped 0-28 management chart first.
        self.assertIn("print_menu_chart", self.script)
        self.assertIn("Server Management Menu", self.script)
        self.assertIn("[0-28]", self.script)
        for label in [
            "Exit",
            "Install / Repair TizroPanel",
            "Update (Stable)",
            "Update to Dev Channel",
            "Update Management Menu",
            "Legacy Version (Panel / Xray)",
            "Uninstall TizroPanel",
            "Reset Admin Username & Password",
            "Reset Web Base Path",
            "Reset Panel Settings",
            "Change Panel Port",
            "View Current Settings",
            "Start Panel & Xray",
            "Stop Panel & Xray",
            "Restart Panel & Xray",
            "Restart Xray Only",
            "Check Status & Health",
            "Logs Management",
            "Enable Autostart",
            "Disable Autostart",
            "SSL Certificate Management",
            "Cloudflare SSL Certificate",
            "IP Limit Management",
            "Firewall Management",
            "SSH Port Forwarding Management",
            "PostgreSQL Management",
            "Enable BBR",
            "Update Geo Files",
            "Server Speedtest (Ookla)",
        ]:
            with self.subTest(label=label):
                self.assertIn(label, self.script)
        self.assertRegex(self.script, r'""\)\s+menu ;;')
        # Every numbered option is wired to a real action.
        actions = {
            1: "install", 2: "update", 3: "update-dev",
            4: "update-menu", 5: "legacy", 6: "uninstall",
            7: "credentials-menu", 8: "reset-base-path",
            9: "reset-settings", 10: "change-port",
            11: "current-settings", 12: "start", 13: "stop",
            14: "restart", 15: "restart-xray", 16: "status",
            17: "logs", 18: "autostart-enable",
            19: "autostart-disable", 20: "ssl",
            21: "cloudflare-ssl", 22: "ip-limit", 23: "firewall",
            24: "ssh-forwarding", 25: "postgres", 26: "bbr",
            27: "geo", 28: "speedtest",
        }
        for number, action in actions.items():
            with self.subTest(number=number, action=action):
                self.assertRegex(
                    self.script,
                    rf'{number}\)\s+action="{action}" ;;',
                )
        for section in [
            "◆ Panel Lifecycle",
            "◆ Identity & Panel Address",
            "◆ Services",
            "◆ Autostart",
            "◆ Network & Data Protection",
            "◆ Performance & Testing",
        ]:
            with self.subTest(section=section):
                self.assertIn(section, self.script)
        self.assertIn("NO_COLOR", self.script)
        self.assertIn("[ -t 1 ]", self.script)
        self.assertIn("Panel state:", self.script)
        self.assertIn("Autostart:", self.script)
        self.assertIn("Xray state:", self.script)
        self.assertIn(
            "change-credentials|change-username|change-password)",
            self.script,
        )
        menu_code = self.script[
            self.script.index("print_menu_chart() {"):
            self.script.index("\nmain() {")
        ]
        self.assertNotRegex(menu_code, r"[\u0600-\u06FF]")
        self.assertIn("Please enter your selection [0-28]:", menu_code)

    def test_server_tools_are_functional(self):
        for token in [
            "clone_repo_ref()",
            "do_update_dev()",
            "do_update_menu()",
            "do_legacy()",
            "do_reset_base_path()",
            "do_reset_settings()",
            "do_change_port()",
            "do_current_settings()",
            "do_restart_xray()",
            "do_autostart()",
            "cloudflare_dns_ssl()",
            "cloudflare_origin_ssl()",
            "certbot-dns-cloudflare",
            "dns_cloudflare_api_token",
            "fail2ban_unban()",
            "do_firewall()",
            "firewall_manage_rule()",
            "do_ssh_forwarding()",
            "AllowTcpForwarding",
            "GatewayPorts",
            "do_postgres()",
            "postgres_create()",
            "postgres_backup()",
            "do_bbr()",
            "tcp_congestion_control=bbr",
            "do_speedtest()",
            "install.speedtest.net/app/cli",
            "sync_panel_network_settings()",
            "db_reset_panel_settings()",
        ]:
            with self.subTest(token=token):
                self.assertIn(token, self.script)

    def test_subcommands_dispatched(self):
        for cmd in SUBCOMMANDS:
            with self.subTest(command=cmd):
                self.assertIn(cmd, self.script)
        # dispatch cases in main()
        for cmd in SUBCOMMANDS:
            with self.subTest(case=cmd):
                self.assertRegex(self.script, rf"(?m)^\s*{cmd}[)|]")

    def test_tizropanel_command_installed(self):
        self.assertIn("/usr/local/bin/tizropanel", self.script)
        self.assertIn("/opt/tizropanel/install.sh", self.script)
        # Typing `tizropanel` as a normal user re-runs through sudo so the
        # management table opens instead of dying on the root check.
        self.assertIn('exec sudo bash /opt/tizropanel/install.sh "$@"', self.script)

    def test_install_paths(self):
        for path in ["/opt/tizropanel", "/usr/local/bin/xray",
                     "/usr/local/share/xray", "/root/tizropanel-backups"]:
            with self.subTest(path=path):
                self.assertIn(path, self.script)
        self.assertIn("xray.json", self.script)

    def test_env_keys_written(self):
        for key in ENV_KEYS:
            with self.subTest(key=key):
                self.assertIn(key, self.script)

    def test_default_port(self):
        self.assertIn("2087", self.script)

    def test_xray_download(self):
        self.assertIn("github.com/XTLS/Xray-core", self.script)
        for arch in ["64", "arm64-v8a", "arm32-v7a"]:
            with self.subTest(arch=arch):
                self.assertIn(arch, self.script)
        self.assertIn("geoip.dat", self.script)
        self.assertIn("geosite.dat", self.script)

    def test_repo_clone_fallback(self):
        self.assertIn("TIZROPANEL_REPO", self.script)
        self.assertIn("https://github.com/StepsonABI/TizroPanel.git", self.script)
        self.assertIn("clone_args=(clone --depth 1)", self.script)
        self.assertIn('clone_args+=(--branch "$ref")', self.script)

    def test_systemd_units_handled(self):
        self.assertIn("tizropanel.service", self.script)
        self.assertIn("xray.service", self.script)
        self.assertIn("/etc/systemd/system/", self.script)
        self.assertIn("systemctl enable", self.script)
        self.assertIn("journalctl", self.script)

    def test_sandbox_probe_fallback(self):
        self.assertIn("sandbox_supported", self.script)
        self.assertIn("226/NAMESPACE", self.script)
        self.assertIn("systemd-run", self.script)

    def test_panel_cli_contract(self):
        self.assertIn("init-admin", self.script)
        self.assertIn("gen-config", self.script)
        self.assertIn("panel.py", self.script)

    def test_security_basics(self):
        self.assertIn("chmod 600", self.script)          # .env + backups
        self.assertIn("openssl rand", self.script)       # secret/token/password
        self.assertIn("useradd --system", self.script)   # service user
        self.assertIn("ufw allow", self.script)


class TestServiceUnits(unittest.TestCase):
    def test_tizropanel_service(self):
        unit = read("tizropanel.service")
        self.assertIn("User=tizropanel", unit)
        self.assertIn("WorkingDirectory=/opt/tizropanel", unit)
        self.assertIn("EnvironmentFile=/opt/tizropanel/.env", unit)
        self.assertIn(
            "ExecStart=/usr/bin/python3 /opt/tizropanel/panel.py serve", unit)
        self.assertIn("Restart=on-failure", unit)

    def test_xray_service(self):
        unit = read("xray.service")
        self.assertIn("User=tizropanel", unit)
        self.assertIn(
            "ExecStart=/usr/local/bin/xray run "
            "-config /opt/tizropanel/data/xray.json", unit)
        self.assertIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", unit)
        self.assertIn("Restart=on-failure", unit)

    def test_units_have_install_section(self):
        for name in ["tizropanel.service", "xray.service"]:
            with self.subTest(unit=name):
                self.assertIn("[Install]", read(name))
                self.assertIn("WantedBy=multi-user.target", read(name))


class TestDocsAndExamples(unittest.TestCase):
    def test_env_example_has_all_keys(self):
        example = read(".env.example")
        for key in ENV_KEYS:
            with self.subTest(key=key):
                self.assertRegex(example, rf"(?m)^{key}=")
        self.assertIn("TIZROPANEL_PORT=2087", example)

    def test_readme_mentions_install(self):
        readme = read("README.md")
        self.assertIn("جدول منوی مدیریت سرور (Server Management Menu)", readme)
        self.assertIn("sudo bash install.sh\n", readme)
        self.assertIn("tizropanel change-credentials", readme)
        self.assertIn("install.sh", readme)
        self.assertIn("git clone", readme)
        self.assertIn("StepsonABI/TizroPanel", readme)
        self.assertIn("tizropanel", readme)
        self.assertIn("2087", readme)

    def test_readme_covers_topics(self):
        readme = read("README.md")
        for topic in ["Bearer", "TIZROPANEL_API_TOKEN", "Reality",
                      "Shadowsocks", "backup", "uninstall"]:
            with self.subTest(topic=topic):
                self.assertIn(topic, readme)

    def test_gitignore_protects_secrets(self):
        gitignore = read(".gitignore")
        self.assertRegex(gitignore, r"(?m)^\.env$")
        self.assertIn("data/", gitignore)


class TestMenuRobustness(unittest.TestCase):
    def test_status_quiet_before_install_and_input_normalized(self):
        installer = read("install.sh")
        self.assertIn('systemctl is-active --quiet "$1" 2>/dev/null', installer)
        self.assertIn('if is_installed; then svc_status tizropanel xray; fi',
                      installer)
        self.assertIn("tr -d '[:space:]'", installer)


class TestUbuntuOptimization(unittest.TestCase):
    def test_apt_is_noninteractive_and_lean(self):
        script = read("install.sh")
        for token in [
            "NEEDRESTART_MODE",
            "UCF_FORCE_CONFOLD=1",
            "--force-confold",
            "Acquire::Retries=3",
            "--no-install-recommends",
            "package_present()",
            "tzdata",
            "precompile_panel()",
            "compileall",
            "RestrictRealtime",
        ]:
            with self.subTest(token=token):
                self.assertIn(token, script)

    def test_units_tuned_for_small_ubuntu_servers(self):
        tizropanel = read("tizropanel.service")
        xray = read("xray.service")
        self.assertIn("PYTHONOPTIMIZE=1", tizropanel)
        self.assertNotIn("PYTHONDONTWRITEBYTECODE", tizropanel)
        self.assertIn("LimitNOFILE=65535", tizropanel)
        self.assertIn("Nice=5", tizropanel)
        self.assertIn("Nice=-5", xray)
        for unit in (tizropanel, xray):
            self.assertIn("StartLimitBurst=10", unit)
            self.assertIn("LogRateLimitBurst=", unit)
            self.assertIn("TimeoutStopSec=15", unit)


if __name__ == "__main__":
    unittest.main()
