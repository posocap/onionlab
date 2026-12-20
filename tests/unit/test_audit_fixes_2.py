"""Regression tests for the second batch of Dec 2026 audit fixes (no root, no system changes)."""

import io
import ipaddress
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))
sys.path.insert(0, os.path.join(ROOT, "app"))
sys.path.insert(0, ROOT)

from onionlab_admin import host, install, tor  # noqa: E402
from onionlab_admin.common import Fatal  # noqa: E402
from onionlab_admin.settings import Settings  # noqa: E402
from onionlab_app.auth.sqlite import SQLiteAuth  # noqa: E402
from onionlab_app.config import ConfigError, contained_path  # noqa: E402
from onionlab_app.web import Csrf, Request, Response  # noqa: E402


def _req(cookies="", form=""):
    body = form.encode()
    return Request({"REQUEST_METHOD": "POST" if form else "GET", "HTTP_COOKIE": cookies,
                    "CONTENT_TYPE": "application/x-www-form-urlencoded",
                    "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body)})


class ContainmentTests(unittest.TestCase):
    """#22: static_root and the account database stay inside their directories."""

    def test_static_root_must_stay_inside(self):
        with tempfile.TemporaryDirectory() as base:
            os.mkdir(os.path.join(base, "static"))
            self.assertEqual(contained_path(base, "static", "x"), os.path.join(base, "static"))
            for bad in ("/etc", "../etc", "static/../../etc", ""):
                with self.assertRaises(ConfigError):
                    contained_path(base, bad, "x")

    def test_static_root_symlink_escape_refused(self):
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as other:
            os.symlink(other, os.path.join(base, "link"))
            with self.assertRaises(ConfigError):
                contained_path(base, "link", "x")

    def test_database_is_a_plain_name_in_the_state_dir(self):
        with tempfile.TemporaryDirectory() as state:
            auth = SQLiteAuth({"database": "users.db"}, state)
            self.assertEqual(auth.path, os.path.join(state, "users.db"))
            for bad in ("/tmp/x.db", "../x.db", "sub/x.db", ".."):
                with self.assertRaises(ValueError):
                    SQLiteAuth({"database": bad}, state)


class CsrfTests(unittest.TestCase):
    """#25g: the token is bound to the session and rotated on sign-in/out."""

    def setUp(self):
        self.csrf = Csrf(b"k" * 32, "session")

    def test_token_bound_to_session(self):
        cookies = []
        token = self.csrf.token(_req(), cookies)
        value = cookies[0][1]
        ok = _req("csrf=%s" % value, "csrf_token=" + token)
        self.assertTrue(self.csrf.valid(ok))
        other_session = _req("csrf=%s; session=abc" % value, "csrf_token=" + token)
        self.assertFalse(self.csrf.valid(other_session))

    def test_rotate_sets_new_cookie(self):
        resp = self.csrf.rotate(Response(b""))
        set_cookies = [v for k, v in resp.headers if k == "Set-Cookie"]
        self.assertEqual(len(set_cookies), 1)
        self.assertTrue(set_cookies[0].startswith("csrf="))
        self.assertEqual(len(set_cookies[0].split(";")[0]) - len("csrf="), 43)


class CheckDoesNotWriteTests(unittest.TestCase):
    """#25j: onionlab-app --check leaves the state dir alone."""

    def test_check_creates_nothing(self):
        with tempfile.TemporaryDirectory() as state:
            env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "app"))
            out = subprocess.run([sys.executable, "-m", "onionlab_app", "--check",
                                  "--config", os.path.join(ROOT, "config", "onionlab.ini"),
                                  "--site-dir", os.path.join(ROOT, "site"),
                                  "--state-dir", state],
                                 capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(os.listdir(state), [])


class ClientFileTests(unittest.TestCase):
    """#6: malformed or unreadable .auth files are reported, not counted."""

    KEY = "A" * 52

    def test_bad_files_reported(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tor, "CLIENTS_DIR", d), \
                mock.patch.object(tor, "normalize_client_key", lambda k: k.split(":")[-1]):
            with open(os.path.join(d, "alice.auth"), "w") as fh:
                fh.write("descriptor:x25519:%s\n" % self.KEY)
            with open(os.path.join(d, "bob.auth"), "w") as fh:
                fh.write("garbage\n")
            with open(os.path.join(d, "bad name!.auth"), "w") as fh:
                fh.write("descriptor:x25519:%s\n" % self.KEY)
            self.assertEqual(list(tor.list_clients()), ["alice"])
            problems = tor.client_file_problems()
            self.assertEqual(len(problems), 2)
            self.assertTrue(any(p.startswith("bob.auth") for p in problems))


class SshAllowFromTests(unittest.TestCase):
    """#10: SSH can be limited to given networks, without locking the admin out."""

    NETS = [ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("2001:db8::/48")]

    def test_rules_scoped(self):
        rules = host.render_firewall({22}, [(443, "tcp")], self.NETS)
        self.assertIn("ip saddr { 203.0.113.0/24 } tcp dport { 22 } ct state new accept", rules)
        self.assertIn("ip6 saddr { 2001:db8::/48 } tcp dport { 22 } ct state new accept", rules)
        self.assertIn("    tcp dport { 443 } ct state new accept", rules)
        self.assertNotIn("tcp dport { 22, 443 }", rules)

    def test_unscoped_by_default(self):
        rules = host.render_firewall({22}, [], None)
        self.assertIn("    tcp dport { 22 } ct state new accept", rules)

    def test_lockout_refused(self):
        with mock.patch.object(host, "_ssh_connection", return_value=("198.51.100.9", 22)):
            with self.assertRaises(Fatal):
                host.check_ssh_allow_from(self.NETS)
        with mock.patch.object(host, "_ssh_connection", return_value=("203.0.113.9", 22)):
            host.check_ssh_allow_from(self.NETS)

    def test_setting_parsed_and_validated(self):
        with tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False) as fh:
            fh.write("[host]\nssh_allow_from = 203.0.113.7 2001:db8::/48\n")
        try:
            nets = Settings.load(fh.name).ssh_allow_from
            self.assertEqual([str(n) for n in nets], ["203.0.113.7/32", "2001:db8::/48"])
        finally:
            os.unlink(fh.name)
        with tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False) as fh:
            fh.write("[host]\nssh_allow_from = not-an-ip\n")
        try:
            with self.assertRaises(Fatal):
                Settings.load(fh.name)
        finally:
            os.unlink(fh.name)


class SelinuxConfinedTests(unittest.TestCase):
    """#23: under SELinux the service's tor must really run as tor_t."""

    def test_wrong_domain_refused(self):
        with mock.patch.object(host, "selinux_enabled", return_value=True), \
                mock.patch.object(host, "service_tor_domains", return_value=["unconfined_service_t"]):
            with self.assertRaises(Fatal):
                host.check_tor_confined()

    def test_tor_t_accepted(self):
        with mock.patch.object(host, "selinux_enabled", return_value=True), \
                mock.patch.object(host, "service_tor_domains", return_value=["tor_t"]):
            host.check_tor_confined()

    def test_no_selinux_no_check(self):
        with mock.patch.object(host, "selinux_enabled", return_value=False), \
                mock.patch.object(host, "service_tor_domains", side_effect=AssertionError):
            host.check_tor_confined()


class TimerTests(unittest.TestCase):
    """#21 and the no-fixed-timing rule: per-install random, stable schedules."""

    def test_random_and_stable(self):
        a, b = {}, {}
        va, vb = install._timer_values(a), install._timer_values(b)
        self.assertEqual(install._timer_values(a), va)          # stable across re-runs
        self.assertNotEqual((va, a["timers"]), (vb, b["timers"]))  # differs per install
        self.assertRegex(va["UPDATE_TIME"], r"^\d\d:\d\d:\d\d$")
        for key in ("WATCHDOG_BOOT", "WATCHDOG_EVERY", "WATCHDOG_JITTER"):
            self.assertRegex(va[key], r"^\d+s$")

    def test_units_have_no_fixed_schedule(self):
        values = install._timer_values({})
        for name in ("onionlab-update.timer", "onionlab-watchdog.timer"):
            text = install._render(name, values)
            self.assertNotIn("@", text)
            self.assertNotIn("=daily", text)
            self.assertNotIn("=5min", text)
            self.assertIn("RandomizedDelaySec=", text)


class BundleHardeningTests(unittest.TestCase):
    """#12: builder containers drop capabilities and cannot regain privileges."""

    def test_harden_flags(self):
        import bundle
        self.assertIn("ALL", bundle.HARDEN)
        self.assertIn("no-new-privileges", bundle.HARDEN)
        self.assertNotIn("SYS_ADMIN", bundle.HARDEN)
        self.assertNotIn("NET_RAW", bundle.HARDEN)


if __name__ == "__main__":
    unittest.main()
