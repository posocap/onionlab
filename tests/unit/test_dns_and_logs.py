"""[host] dns (cleartext, DNS over TLS, or none) and [host] old_logs."""

import argparse
import configparser
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))

from onionlab_admin import hardening, install                 # noqa: E402
from onionlab_admin.common import Fatal                       # noqa: E402
from onionlab_admin.settings import DEFAULTS, Settings         # noqa: E402


def settings_with(**values):
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_dict(DEFAULTS)
    for key, value in values.items():
        parser.set("host", key, value)
    return Settings(parser)


class DnsSettingTests(unittest.TestCase):
    def test_encrypted_by_default(self):
        self.assertEqual(settings_with().dns, "encrypted")

    def test_the_three_modes(self):
        for mode in ("encrypted", "plain", "off"):
            self.assertEqual(settings_with(dns=mode).dns, mode)

    def test_anything_else_is_refused(self):
        for bad in ("yes", "no", "dot", "tls", ""):
            with self.assertRaises(Fatal):
                settings_with(dns=bad).dns

    def test_a_server_without_a_certificate_name_is_refused(self):
        with self.assertRaises(Fatal):
            settings_with(dns_servers="9.9.9.9").dns_servers

    def test_a_server_that_is_not_an_address_is_refused(self):
        with self.assertRaises(Fatal):
            settings_with(dns_servers="dns.quad9.net#dns.quad9.net").dns_servers

    def test_encrypted_needs_a_server(self):
        with self.assertRaises(Fatal):
            settings_with(dns="encrypted", dns_servers="").dns_servers

    def test_plain_needs_none(self):
        self.assertEqual(settings_with(dns="plain", dns_servers="").dns_servers, [])

    def test_defaults_validate(self):
        settings_with().validate()


class ResolvedConfTests(unittest.TestCase):
    def test_multicast_is_off_in_every_mode(self):
        for mode in ("plain", "encrypted", "off"):
            conf = hardening.resolved_conf(mode, ["9.9.9.9#dns.quad9.net"])
            self.assertIn("LLMNR=no", conf)
            self.assertIn("MulticastDNS=no", conf)

    def test_plain_names_no_resolver(self):
        conf = hardening.resolved_conf("plain")
        self.assertNotIn("DNSOverTLS", conf)
        self.assertNotIn("\nDNS=", conf)
        self.assertNotIn("FallbackDNS=", conf)

    def test_encrypted_pins_the_certificate_name_and_takes_every_domain(self):
        conf = hardening.resolved_conf("encrypted",
                                       ["9.9.9.9#dns.quad9.net", "1.1.1.1#cloudflare-dns.com"])
        self.assertIn("DNS=9.9.9.9#dns.quad9.net 1.1.1.1#cloudflare-dns.com", conf)
        self.assertIn("DNSOverTLS=yes", conf)
        self.assertIn("FallbackDNS=\n", conf)      # no cleartext fallback behind our back
        self.assertIn("Domains=~.", conf)

    def test_off_leaves_nothing_to_ask(self):
        conf = hardening.resolved_conf("off")
        self.assertIn("DNS=\n", conf)
        self.assertIn("FallbackDNS=\n", conf)
        self.assertNotIn("DNSOverTLS=yes", conf)


class Services:
    kind = "systemd"


class ApplyResolverTests(unittest.TestCase):
    """Encryption must never leave a machine unable to resolve names."""

    def setUp(self):
        self.written = {}
        self.restarts = 0

        def write_file(path, text, *a, **k):
            self.written[path] = text

        def run(cmd, **kwargs):
            if cmd[:2] == ["systemctl", "is-active"]:
                return mock.Mock(returncode=0, stdout="")
            if cmd[:2] == ["systemctl", "restart"]:
                self.restarts += 1
            return mock.Mock(returncode=0, stdout="")

        self.patches = [
            mock.patch.object(hardening, "write_file", write_file),
            mock.patch.object(hardening, "run", run),
            mock.patch.object(hardening, "which", lambda name: "/usr/bin/" + name),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def conf(self):
        return self.written[hardening.RESOLVED_PATH]

    def test_encrypted_when_it_resolves(self):
        state = {}
        with mock.patch.object(hardening, "_resolves", lambda *a: True):
            hardening.apply_resolver(Services(), state, "encrypted", ["9.9.9.9#dns.quad9.net"])
        self.assertEqual(state["dns"], "encrypted")
        self.assertIn("DNSOverTLS=yes", self.conf())

    def test_falls_back_to_the_previous_resolvers_when_tls_cannot_resolve(self):
        state = {}
        with mock.patch.object(hardening, "_resolves", lambda *a: False):
            hardening.apply_resolver(Services(), state, "encrypted", ["9.9.9.9#dns.quad9.net"])
        self.assertTrue(state["dns"].startswith("unencrypted"))
        self.assertNotIn("DNSOverTLS=yes", self.conf())      # put back
        self.assertIn("LLMNR=no", self.conf())               # but still no multicast

    def test_off_is_not_probed(self):
        state = {}
        with mock.patch.object(hardening, "_resolves", lambda *a: False):
            hardening.apply_resolver(Services(), state, "off")
        self.assertEqual(state["dns"], "off")

    def test_without_systemd_resolved_encryption_is_reported_not_silent(self):
        state = {}

        def run(cmd, **kwargs):
            return mock.Mock(returncode=1 if cmd[:2] == ["systemctl", "is-active"] else 0,
                             stdout="")

        with mock.patch.object(hardening, "run", run):
            hardening.apply_resolver(Services(), state, "encrypted", ["9.9.9.9#dns.quad9.net"])
        self.assertTrue(state["dns"].startswith("unencrypted"))


class OldLogsTests(unittest.TestCase):
    def test_purge_is_the_default(self):
        self.assertTrue(settings_with().purge_old_logs)

    def test_keep(self):
        self.assertFalse(settings_with(old_logs="keep").purge_old_logs)

    def test_anything_else_is_refused(self):
        for bad in ("yes", "no", "delete", ""):
            with self.assertRaises(Fatal):
                settings_with(old_logs=bad).purge_old_logs

    def args(self, **flags):
        values = {"purge_old_logs": False, "keep_old_logs": False}
        values.update(flags)
        return argparse.Namespace(**values)

    def test_the_setting_decides_when_no_flag_is_given(self):
        self.assertTrue(install._purge_old_logs(settings_with(), self.args()))
        self.assertFalse(install._purge_old_logs(settings_with(old_logs="keep"), self.args()))

    def test_a_flag_overrides_the_setting_and_is_written_back(self):
        conf = settings_with(old_logs="keep")
        self.assertTrue(install._purge_old_logs(conf, self.args(purge_old_logs=True)))
        self.assertIn(("host", "old_logs", "purge"), conf.changed)
        conf = settings_with()
        self.assertFalse(install._purge_old_logs(conf, self.args(keep_old_logs=True)))
        self.assertIn(("host", "old_logs", "keep"), conf.changed)

    def test_contradicting_flags_are_refused(self):
        with self.assertRaises(Fatal):
            install._purge_old_logs(settings_with(),
                                    self.args(purge_old_logs=True, keep_old_logs=True))

    def test_logs_left_on_disk_are_recorded_for_status(self):
        state = {}
        with mock.patch.object(hardening, "_dir_size", lambda path: 2_900_000_000), \
             mock.patch.object(hardening, "os") as fake_os, \
             mock.patch.object(hardening, "run", lambda *a, **k: mock.Mock(returncode=0, stdout="")), \
             mock.patch.object(hardening, "which", lambda name: None), \
             mock.patch.object(hardening, "write_file", lambda *a, **k: None):
            fake_os.path.isdir.return_value = True
            fake_os.path.exists.return_value = False
            hardening.apply_logs(Services(), state, purge_old=False)
        self.assertEqual(state["old_logs_on_disk"], 2_900_000_000)


if __name__ == "__main__":
    unittest.main()
