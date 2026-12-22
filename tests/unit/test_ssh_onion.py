"""[host] ssh_onion: SSH reached through its own client-authorized onion."""

import configparser
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))
sys.path.insert(0, ROOT)

from onionlab_admin import install, tor  # noqa: E402
from onionlab_admin.common import Fatal  # noqa: E402
from onionlab_admin.settings import DEFAULTS, Settings  # noqa: E402


def settings_with(**host_values):
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_dict(DEFAULTS)
    for key, value in host_values.items():
        parser.set("host", key, value)
    return Settings(parser)


class ConfigTests(unittest.TestCase):
    def test_off_by_default(self):
        self.assertFalse(settings_with().host("ssh_onion"))
        settings_with().validate()

    def test_must_be_yes_or_no(self):
        with self.assertRaises(Fatal):
            settings_with(ssh_onion="maybe").validate()


class TorrcTests(unittest.TestCase):
    def test_no_second_service_by_default(self):
        text = tor.render_torrc(True, True, 32, "stdout")
        self.assertEqual(text.count("HiddenServiceDir"), 1)
        self.assertNotIn("HiddenServicePort 22", text)

    def test_second_service_forwards_only_to_loopback_ssh(self):
        text = tor.render_torrc(True, True, 32, "stdout", ssh_port=2222)
        self.assertEqual(text.count("HiddenServiceDir"), 2)
        self.assertIn("HiddenServicePort 22 127.0.0.1:2222", text)
        # Its own directory: a separate key, so the two addresses share nothing.
        self.assertIn(tor.HS_SSH_DIR, text)
        self.assertNotEqual(tor.HS_SSH_DIR, tor.HS_DIR)

    def test_the_site_keeps_its_own_settings(self):
        text = tor.render_torrc(True, True, 32, "stdout", ssh_port=22)
        site, admin = text.split(tor.HS_SSH_DIR)
        self.assertIn("HiddenServiceMaxStreams 32", site)      # the site's limit
        self.assertIn("HiddenServiceMaxStreams 8", admin)      # the admin onion's
        self.assertIn("HiddenServiceEnableIntroDoSDefense 1", admin)

    def test_held_back_covers_both_services(self):
        text = tor.render_torrc(True, True, 32, "stdout", ssh_port=22, defer_publish=True)
        self.assertIn("DisableNetwork 1", text.splitlines())
        self.assertEqual(text.count("HiddenServiceDir"), 2)


class PortChoiceTests(unittest.TestCase):
    def test_none_when_off(self):
        state = {}
        self.assertIsNone(install._ssh_onion_port(settings_with(), state))
        self.assertNotIn("ssh_onion_port", state)

    def test_prefers_the_port_of_the_live_session(self):
        state = {}
        with mock.patch.object(install.host, "ssh_ports", return_value={22, 2022}), \
             mock.patch.object(install.host, "_ssh_connection", return_value=("10.0.0.1", 2022)):
            self.assertEqual(install._ssh_onion_port(settings_with(ssh_onion="yes"), state), 2022)
        self.assertEqual(state["ssh_onion_port"], 2022)

    def test_falls_back_to_22(self):
        with mock.patch.object(install.host, "ssh_ports", return_value=set()), \
             mock.patch.object(install.host, "_ssh_connection", return_value=None):
            self.assertEqual(install._ssh_onion_port(settings_with(ssh_onion="yes"), {}), 22)


class ClientKeyTests(unittest.TestCase):
    def test_no_key_generated_when_off(self):
        self.assertIsNone(install._ensure_ssh_onion_client(None))

    def test_first_key_is_generated_and_not_stored(self):
        with mock.patch.object(install.tor, "list_clients", return_value={}), \
             mock.patch.object(install.tor, "generate_client_keypair",
                               return_value=("PUB", "PRIV")), \
             mock.patch.object(install.tor, "write_client") as write, \
             mock.patch.object(install, "ensure_dir"):
            result = install._ensure_ssh_onion_client(22)
        self.assertEqual(result, ("admin1", "PRIV"))
        write.assert_called_once_with("admin1", "PUB", install.SSH_CLIENTS_DIR)

    def test_an_existing_key_is_left_alone(self):
        with mock.patch.object(install.tor, "list_clients", return_value={"admin1": "K"}), \
             mock.patch.object(install.tor, "generate_client_keypair") as gen:
            self.assertIsNone(install._ensure_ssh_onion_client(22))
        gen.assert_not_called()


class ClientDirTests(unittest.TestCase):
    def test_clients_are_read_per_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            site, admin = os.path.join(tmp, "site"), os.path.join(tmp, "admin")
            for path, name in ((site, "web1"), (admin, "admin1")):
                os.makedirs(path)
                with open(os.path.join(path, name + ".auth"), "w", encoding="ascii") as fh:
                    fh.write("descriptor:x25519:" + "A" * 51 + "Q\n")
            self.assertEqual(list(tor.list_clients(site)), ["web1"])
            self.assertEqual(list(tor.list_clients(admin)), ["admin1"])

    def test_address_is_read_from_the_admin_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(tor, "HS_SSH_DIR", tmp):
                self.assertIsNone(tor.ssh_onion_address())
                with open(os.path.join(tmp, "hostname"), "w", encoding="ascii") as fh:
                    fh.write("x" * 56 + ".onion\n")
                self.assertEqual(tor.ssh_onion_address(), "x" * 56 + ".onion")


if __name__ == "__main__":
    unittest.main()
