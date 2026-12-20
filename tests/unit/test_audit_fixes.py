"""Regression tests for the Dec 2026 audit re-check (no root, no system changes)."""

import argparse
import os
import pwd
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))
sys.path.insert(0, os.path.join(ROOT, "app"))

from onionlab_admin import host, install  # noqa: E402
from onionlab_admin.common import Fatal  # noqa: E402

RANDOM_SLUG_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from onionlab_admin import common, host, install, ops, torclient
slug = common.SLUG
print(json.dumps({
    "slug": slug,
    "egress": list(host.EGRESS_USERS),
    "launcher": install.APP_LAUNCHER,
    "openrc": [common.OPENRC_TOR, common.OPENRC_APP, common.OPENRC_FIREWALL],
    "guard": torclient.GUARD_TABLE,
    "update_unit": torclient.UNIT,
}))
"""


class RandomInstanceNameTests(unittest.TestCase):
    """install.sh gives every install a random name (svcXXXXXX). Nothing that
    matters at runtime may still be spelled 'onionlab'."""

    def probe(self, slug):
        env = dict(os.environ, SVC_SLUG=slug)
        out = subprocess.run([sys.executable, "-I", "-c", RANDOM_SLUG_PROBE,
                              os.path.join(ROOT, "admin")],
                             env=env, capture_output=True, text=True, check=True).stdout
        import json
        return json.loads(out)

    def test_names_follow_the_instance(self):
        got = self.probe("svc4f2a9c")
        self.assertEqual(got["slug"], "svc4f2a9c")
        # tor and the update client must be allowed out through the firewall
        self.assertIn("svc4f2a9c-tor", got["egress"])
        self.assertIn("svc4f2a9c-upd", got["egress"])
        self.assertFalse([u for u in got["egress"] if u.startswith("onionlab")])
        self.assertEqual(got["launcher"], "svc4f2a9c-app")
        self.assertEqual(got["openrc"], ["svc4f2a9c-tor", "svc4f2a9c-app", "svc4f2a9c-firewall"])
        self.assertEqual(got["guard"], "svc4f2a9c_update_guard")
        self.assertEqual(got["update_unit"], "svc4f2a9c-update-tor")

    def test_no_hardcoded_runtime_names_left(self):
        """Grep the admin package: the base name may appear only in the slug
        default, the Python package names, and comments/docstrings."""
        offenders = []
        pkg = os.path.join(ROOT, "admin", "onionlab_admin")
        for name in sorted(os.listdir(pkg)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(pkg, name), encoding="utf-8") as fh:
                for no, line in enumerate(fh, 1):
                    code = line.split("#", 1)[0]
                    for quote in ('"onionlab-', "'onionlab-", '"onionlab_update', "inet onionlab\""):
                        if quote in code:
                            offenders.append("%s:%d: %s" % (name, no, line.strip()))
        # The unit/init *templates* are read from files named onionlab-*.
        allowed = ("for name in (\"onionlab-tor\", \"onionlab-app\", \"onionlab-firewall\")",
                   "_slugify(\"onionlab-app\")", "\"onionlab-app\"), os.path.join(staging",
                   "onionlab-bundle", "onionlab-apt-")
        offenders = [o for o in offenders if not any(a in o for a in allowed)]
        self.assertEqual(offenders, [])


class FirewallOrderTests(unittest.TestCase):
    def test_app_rejected_before_loopback_accept(self):
        orig = pwd.getpwnam
        app_uid = 4242

        def fake(name):
            if name == host.APP_USER:
                return pwd.struct_passwd((name, "x", app_uid, app_uid, "", "/", "/sbin/nologin"))
            return orig(name)
        pwd.getpwnam = fake
        try:
            rules = host.render_firewall({22}, [])
        finally:
            pwd.getpwnam = orig
        out = rules.split("chain output", 1)[1].split("chain forward", 1)[0]
        reject = out.index("meta skuid %d reject" % app_uid)
        lo = out.index('oifname "lo" accept')
        self.assertLess(reject, lo, "the app must not reach loopback services")


class SshPortTrustTests(unittest.TestCase):
    def setUp(self):
        self.saved = {n: getattr(host, n) for n in
                      ("sshd_effective", "tcp_sockets", "public_listeners", "_ssh_connection")}
        host.sshd_effective = lambda: {"port": ["22"]}
        host.tcp_sockets = lambda states=None: iter(())
        host._ssh_connection = lambda: None

    def tearDown(self):
        for n, f in self.saved.items():
            setattr(host, n, f)

    def test_user_process_named_sshd_does_not_open_a_port(self):
        host.public_listeners = lambda: [{"port": 31337, "comm": "sshd", "pid": 4321}]
        self.assertEqual(host.ssh_ports(), {22})

    def test_socket_activated_sshd_still_counts(self):
        host.public_listeners = lambda: [{"port": 2222, "comm": "ssh", "pid": 1}]
        self.assertEqual(host.ssh_ports(), {22, 2222})


class SshConnectionTests(unittest.TestCase):
    def setUp(self):
        self.saved = (host.tcp_sockets, host.is_sshd, os.environ.get("SSH_CONNECTION"))
        import ipaddress
        self.sock = {"port": 22, "rip": ipaddress.ip_address("203.0.113.7")}
        host.tcp_sockets = lambda states=None: iter([self.sock])
        host.is_sshd = lambda sock: True

    def tearDown(self):
        host.tcp_sockets, host.is_sshd, env = self.saved
        if env is None:
            os.environ.pop("SSH_CONNECTION", None)
        else:
            os.environ["SSH_CONNECTION"] = env

    def test_matching_client_address_is_trusted(self):
        os.environ["SSH_CONNECTION"] = "203.0.113.7 51000 198.51.100.1 22"
        self.assertEqual(host._ssh_connection(), ("203.0.113.7", 22))

    def test_forged_client_address_is_ignored(self):
        os.environ["SSH_CONNECTION"] = "10.9.9.9 51000 198.51.100.1 22"
        self.assertIsNone(host._ssh_connection())

    def test_ipv4_mapped_remote_matches(self):
        import ipaddress
        self.sock["rip"] = ipaddress.ip_address("::ffff:203.0.113.7")
        os.environ["SSH_CONNECTION"] = "203.0.113.7 51000 198.51.100.1 22"
        self.assertEqual(host._ssh_connection(), ("203.0.113.7", 22))


class RefusedInstallChangesNothingTests(unittest.TestCase):
    """A run that preflight refuses must not write config, state or the
    watchdog's install_complete flag."""

    def test_preflight_refusal_leaves_disk_alone(self):
        calls = []
        names = ("Services", "Distro", "Settings", "_apply_cli_overrides", "preflight",
                 "save_state", "ensure_dir", "load_state", "identity")
        saved = {n: getattr(install, n) for n in names}
        saved_euid = install.os.geteuid

        class FakeDistro:
            family = "debian"
            pretty = "Debian test"

        class FakeSettings:
            parser = type("P", (), {"get": staticmethod(lambda s, k: "")})()

            @staticmethod
            def load(path):
                return FakeSettings()

            def validate(self):
                pass

            def persist(self, path):
                calls.append(("persist", path))

        def refuse(*a, **k):
            raise Fatal("refused by preflight (test)")

        install.Services = lambda: type("S", (), {"kind": "systemd"})()
        install.Distro = FakeDistro
        install.Settings = FakeSettings
        install._apply_cli_overrides = lambda s, a: None
        install.preflight = refuse
        install.save_state = lambda st: calls.append(("save_state", dict(st)))
        install.ensure_dir = lambda *a, **k: calls.append(("ensure_dir", a[0]))
        install.load_state = lambda: {}
        install.os.geteuid = lambda: 0
        try:
            with tempfile.TemporaryDirectory() as repo:
                os.makedirs(os.path.join(repo, "config"))
                open(os.path.join(repo, "config", "onionlab.ini"), "w").close()
                args = argparse.Namespace(quiet=True, repo=repo, config=None, identity=None,
                                          stop_system_tor=False, yes=True)
                with self.assertRaises(Fatal):
                    install.install(args)
        finally:
            for n, f in saved.items():
                setattr(install, n, f)
            install.os.geteuid = saved_euid
        self.assertEqual(calls, [])


class HashSlotTests(unittest.TestCase):
    def test_zero_hash_slots_refused(self):
        from onionlab_app.auth import sqlite as auth_sqlite
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                auth_sqlite.SQLiteAuth({"max_concurrent_hashes": "0"}, d)


TEST_KEY_ASC = b"""-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayc1dRYJKwYBBAHaRw8BAQdAzEG4LNzP0n23W3RUukhlahjInXPUn4mcP1tS
dmDwAjS0FWEgPGFAZXhhbXBsZS5pbnZhbGlkPoiTBBMWCgA7FiEEzE5oSu0qh4vJ
CkH0dLFUhX/rOa8FAmsnNXUCGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AA
CgkQdLFUhX/rOa+JeAD7B5VWTVk0wTiqDduaoPP7ktCv5GWOaRpscYubWg3LV/4B
AIpHae3+8skNJFixnH+0oFjTKev03idpgKBDjah6QxcO
=lEl7
-----END PGP PUBLIC KEY BLOCK-----
"""
TEST_KEY_FPR = "CC4E684AED2A878BC90A41F474B154857FEB39AF"   # as gpg --fingerprint reports


class TorKeyringCheckTests(unittest.TestCase):
    """The bundle's Tor keyring is checked in Python, so a missing gpg can
    no longer skip the check, and an extra primary key is refused."""

    def test_fingerprint_matches_gpg(self):
        from onionlab_admin.packages import openpgp_primary_fingerprints
        self.assertEqual(openpgp_primary_fingerprints(TEST_KEY_ASC), [TEST_KEY_FPR])

    def test_two_primary_keys_are_both_seen(self):
        import base64
        from onionlab_admin.packages import openpgp_primary_fingerprints
        body = b"".join(l for l in TEST_KEY_ASC.splitlines()
                        if l and not l.startswith((b"-----", b"=")))
        binary = base64.b64decode(body)
        self.assertEqual(openpgp_primary_fingerprints(binary + binary),
                         [TEST_KEY_FPR, TEST_KEY_FPR])

    def test_garbage_and_truncation_refused(self):
        import base64
        from onionlab_admin.packages import openpgp_primary_fingerprints
        body = b"".join(l for l in TEST_KEY_ASC.splitlines()
                        if l and not l.startswith((b"-----", b"=")))
        binary = base64.b64decode(body)
        for bad in (b"\x00junk", binary[:-4]):
            with self.assertRaises(Fatal):
                openpgp_primary_fingerprints(bad)


class CorruptStateTests(unittest.TestCase):
    def test_corrupt_state_is_an_error_missing_is_empty(self):
        from onionlab_admin import common
        saved = common.STATE_PATH
        with tempfile.TemporaryDirectory() as d:
            try:
                common.STATE_PATH = os.path.join(d, "state.json")
                self.assertEqual(common.load_state(), {})
                with open(common.STATE_PATH, "w") as fh:
                    fh.write("{not json")
                with self.assertRaises(Fatal):
                    common.load_state()
                with open(common.STATE_PATH, "w") as fh:
                    fh.write("[1, 2]")
                with self.assertRaises(Fatal):
                    common.load_state()
            finally:
                common.STATE_PATH = saved


class BridgeLineSecrecyTests(unittest.TestCase):
    def test_invalid_bridge_line_not_echoed(self):
        from onionlab_admin import settings as settings_mod
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x.ini")
            secret = "obfs4 10.1.2.3:443 ABCDEF cert=SECRETCERTVALUE iat-mode=0"
            with open(path, "w") as fh:
                fh.write("[tor]\nbridges = manual\nbridge_lines = %s\n" % secret)
            with self.assertRaises(Fatal) as cm:
                settings_mod.Settings.load(path).validate()
            self.assertNotIn("SECRETCERTVALUE", str(cm.exception))
            self.assertNotIn("10.1.2.3", str(cm.exception))


class BundleNeedsTorTests(unittest.TestCase):
    def test_no_local_tor_refuses_without_direct(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("bundle_mod", os.path.join(ROOT, "bundle.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.local_tor_proxy = lambda: ""
        built = []
        mod.build = lambda *a, **k: built.append(a) or 0
        with self.assertRaises(SystemExit):
            mod.main(["--target", "debian:13", "--arch", "amd64"])
        self.assertEqual(built, [])
        self.assertEqual(mod.main(["--target", "debian:13", "--arch", "amd64", "--direct"]), 0)
        self.assertEqual(built[0][2], "")


if __name__ == "__main__":
    unittest.main()
