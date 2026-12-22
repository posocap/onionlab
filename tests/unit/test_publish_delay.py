"""Deferred publication: [tor] publish_delay, the held-back torrc, go-live."""

import configparser
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))
sys.path.insert(0, ROOT)

from onionlab_admin import install, ops, tor  # noqa: E402
from onionlab_admin.common import Fatal  # noqa: E402
from onionlab_admin.settings import Settings  # noqa: E402


def settings_with(value):
    parser = configparser.ConfigParser(interpolation=None)
    from onionlab_admin.settings import DEFAULTS
    parser.read_dict(DEFAULTS)
    parser.set("tor", "publish_delay", value)
    return Settings(parser)


class ParseDelayTests(unittest.TestCase):
    def test_off_by_default(self):
        self.assertIsNone(settings_with("no").publish_delay)
        for off in ("", "off", "none", "0", "NO"):
            self.assertIsNone(settings_with(off).publish_delay)

    def test_fixed_delay(self):
        self.assertEqual(settings_with("6h").publish_delay, (21600, 21600))
        self.assertEqual(settings_with("90m").publish_delay, (5400, 5400))
        self.assertEqual(settings_with("2d").publish_delay, (172800, 172800))

    def test_random_window(self):
        self.assertEqual(settings_with("random 1h-24h").publish_delay, (3600, 86400))
        self.assertEqual(settings_with("random").publish_delay, (3600, 86400))
        self.assertEqual(settings_with("30m-2h").publish_delay, (1800, 7200))

    def test_rejected(self):
        for bad in ("soon", "6", "6x", "1h-30m", "40d", "30s", "1h 2h 3h"):
            with self.assertRaises(Fatal, msg=bad):
                settings_with(bad).publish_delay

    def test_validate_catches_a_bad_value(self):
        with self.assertRaises(Fatal):
            settings_with("tomorrow").validate()


class TorrcTests(unittest.TestCase):
    def test_held_back_torrc_disables_the_network(self):
        text = tor.render_torrc(True, True, 32, "stdout", defer_publish=True)
        self.assertIn("DisableNetwork 1", text.splitlines())
        # The service itself is still configured: tor creates the key and the
        # address offline, which is what makes the delay invisible.
        self.assertIn("HiddenServiceDir", text)

    def test_normal_torrc_does_not(self):
        text = tor.render_torrc(True, True, 32, "stdout")
        self.assertNotIn("DisableNetwork 1", text.splitlines())

    def test_deferred_detection_and_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "torrc")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(tor.render_torrc(False, False, 32, "syslog", defer_publish=True))
            self.assertTrue(tor.publication_deferred(path))
            def fake_write(target, text, *a, **k):
                with open(target, "w", encoding="utf-8") as fh:
                    fh.write(text)
                return True

            with mock.patch.object(tor, "write_file", fake_write):
                self.assertTrue(tor.allow_network(path))
            self.assertFalse(tor.publication_deferred(path))
            # What is left is still a valid service definition.
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            self.assertIn("HiddenServiceDir", body)
            self.assertNotIn("DisableNetwork", body)

    def test_missing_torrc_is_not_deferred(self):
        self.assertFalse(tor.publication_deferred("/nonexistent/torrc"))


class ScheduleTests(unittest.TestCase):
    def test_no_delay_means_publish_now(self):
        state = {}
        self.assertFalse(install._schedule_publication(settings_with("no"), state))
        self.assertNotIn("publish_at", state)

    def test_delay_is_picked_once_and_kept(self):
        state = {}
        self.assertTrue(install._schedule_publication(settings_with("6h"), state))
        first = state["publish_at"]
        self.assertAlmostEqual(first, time.time() + 21600, delta=5)
        # A second install must not push the go-live further out.
        self.assertTrue(install._schedule_publication(settings_with("6h"), state))
        self.assertEqual(state["publish_at"], first)

    def test_random_delay_lands_in_the_window(self):
        state = {}
        install._schedule_publication(settings_with("random 1h-2h"), state)
        self.assertGreaterEqual(state["publish_at"], time.time() + 3600 - 5)
        self.assertLessEqual(state["publish_at"], time.time() + 7200 + 5)

    def test_a_published_service_is_never_pulled_back(self):
        state = {"published": True}
        self.assertFalse(install._schedule_publication(settings_with("6h"), state))
        self.assertNotIn("publish_at", state)

    def test_turning_the_delay_off_clears_the_schedule(self):
        state = {"publish_at": time.time() + 99999}
        self.assertFalse(install._schedule_publication(settings_with("no"), state))
        self.assertNotIn("publish_at", state)

    def test_due_time_passed_publishes_on_this_run(self):
        state = {"publish_at": time.time() - 1}
        self.assertFalse(install._schedule_publication(settings_with("6h"), state))

    def test_publish_due(self):
        self.assertFalse(ops.publish_due({"publish_at": time.time() + 60}))
        self.assertTrue(ops.publish_due({"publish_at": time.time() - 60}))
        self.assertTrue(ops.publish_due({}))      # held back with no time: go live


class GoLiveTests(unittest.TestCase):
    def test_go_live_refuses_when_nothing_is_held_back(self):
        with mock.patch.object(tor, "publication_deferred", return_value=False):
            with self.assertRaises(Fatal):
                ops.go_live(mock.Mock(), {})

    def test_go_live_releases_restarts_and_records(self):
        state = {"publish_at": time.time() + 10}
        services = mock.Mock()
        with mock.patch.object(tor, "publication_deferred", return_value=True), \
             mock.patch.object(tor, "allow_network", return_value=True) as release, \
             mock.patch.object(tor, "onion_address", return_value="a" * 56 + ".onion"), \
             mock.patch.object(ops, "wait_published", return_value=True), \
             mock.patch.object(ops, "save_state"), \
             mock.patch.object(ops, "_unit", return_value="x-tor.service"):
            ops.go_live(services, state)
        release.assert_called_once()
        services.restart.assert_called_once()
        self.assertTrue(state["published"])
        self.assertNotIn("publish_at", state)

    def test_go_live_fails_loudly_when_nothing_is_published(self):
        with mock.patch.object(tor, "publication_deferred", return_value=True), \
             mock.patch.object(tor, "allow_network", return_value=True), \
             mock.patch.object(tor, "onion_address", return_value="b" * 56 + ".onion"), \
             mock.patch.object(ops, "wait_published", return_value=False), \
             mock.patch.object(ops, "_unit", return_value="x-tor.service"):
            with self.assertRaises(Fatal):
                ops.go_live(mock.Mock(), {})


class HumanDelayTests(unittest.TestCase):
    def test_wording(self):
        self.assertEqual(install._human_delay(30), "1 min")
        self.assertEqual(install._human_delay(3600 + 120), "1h 02m")
        self.assertEqual(install._human_delay(50 * 3600), "2d 2h")


if __name__ == "__main__":
    unittest.main()
