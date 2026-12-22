"""The wizard asks about publish_delay and ssh_onion, so neither needs hand-editing."""

import configparser
import importlib.util
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))

from onionlab_admin.settings import DEFAULTS, Settings      # noqa: E402


def load_wizard():
    spec = importlib.util.spec_from_file_location("wizard", os.path.join(ROOT, "wizard.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = "[app]\nsite = demo\n\n[tor]\nbridges = auto\n\n[host]\nfirewall = yes\n"


class WizardQuestions:
    """Answers go in as if typed; printed text comes back for checking."""

    def setUp(self):
        self.w = load_wizard()

    def run_wizard(self, answers, text=BASE, question=None):
        """Feed ``answers`` to the questions and return the rewritten config."""
        question = question or self.w.deployment_privacy
        replies = list(answers)
        self.w.input = lambda *a, **k: replies.pop(0)                     # noqa: E731
        out = io.StringIO()
        stdout, sys.stdout = sys.stdout, out
        try:
            result = question(text)
        finally:
            sys.stdout = stdout
        self.assertEqual(replies, [], "not every answer was used")
        return result, out.getvalue()

    def value(self, text, section, key):
        return self.w.current(text, section, key)


class DeploymentPrivacyTests(WizardQuestions, unittest.TestCase):

    def test_default_is_a_random_wait_and_no_ssh_onion(self):
        out, said = self.run_wizard(["", ""])                 # Enter, Enter
        self.assertEqual(self.value(out, "tor", "publish_delay"), "random")
        self.assertEqual(self.value(out, "host", "ssh_onion"), "no")
        self.assertIn("no Tor connection at all", said)

    def test_fixed_wait(self):
        out, _ = self.run_wizard(["2", "90m", "n"])
        self.assertEqual(self.value(out, "tor", "publish_delay"), "90m")

    def test_window(self):
        out, _ = self.run_wizard(["3", "30m", "4h", "n"])
        self.assertEqual(self.value(out, "tor", "publish_delay"), "random 30m-4h")

    def test_no_wait_skips_the_logout_advice(self):
        out, said = self.run_wizard(["4", "n"])
        self.assertEqual(self.value(out, "tor", "publish_delay"), "no")
        self.assertNotIn("Log out once install finishes", said)

    def test_ssh_onion_warns_that_the_wait_holds_both(self):
        out, said = self.run_wizard(["1", "y"])
        self.assertEqual(self.value(out, "host", "ssh_onion"), "yes")
        self.assertIn("keep port 22 reachable", said)

    def test_ssh_onion_without_a_wait_does_not_warn(self):
        out, said = self.run_wizard(["4", "y"])
        self.assertEqual(self.value(out, "host", "ssh_onion"), "yes")
        self.assertNotIn("keep port 22 reachable", said)

    def test_a_bad_number_is_asked_again(self):
        out, said = self.run_wizard(["9", "1", "n"])
        self.assertEqual(self.value(out, "tor", "publish_delay"), "random")
        self.assertIn("Please enter a number", said)

    def test_every_answer_the_wizard_can_write_is_accepted_by_the_server(self):
        """Whatever the wizard writes, the server's own validator must accept."""
        for answers in (["", ""], ["2", "6h", "n"], ["3", "1h", "24h", "n"], ["4", "y"]):
            out, _ = self.run_wizard(list(answers))
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_dict(DEFAULTS)
            parser.set("tor", "publish_delay", self.value(out, "tor", "publish_delay"))
            parser.set("host", "ssh_onion", self.value(out, "host", "ssh_onion"))
            conf = Settings(parser)                      # raises Fatal on a bad value
            if answers[0] == "4":
                self.assertIsNone(conf.publish_delay)
            else:
                low, high = conf.publish_delay
                self.assertGreaterEqual(low, 60)
                self.assertLessEqual(low, high)

    def test_the_wizard_asks_before_choosing_the_identity(self):
        with open(os.path.join(ROOT, "wizard.py"), encoding="utf-8") as fh:
            source = fh.read()
        self.assertLess(source.index("text = deployment_privacy(text)"),
                        source.index("key = choose_identity()"))


class ResolutionAndLogsTests(WizardQuestions, unittest.TestCase):
    """[host] dns and [host] old_logs."""

    def ask(self, answers, text=BASE):
        return self.run_wizard(answers, text, question=self.w.resolution_and_logs)

    def test_defaults_are_encrypted_dns_and_a_purge(self):
        out, said = self.ask(["", ""])
        self.assertEqual(self.value(out, "host", "dns"), "encrypted")
        self.assertEqual(self.value(out, "host", "old_logs"), "purge")
        self.assertIn("puts the previous", said)

    def test_plain_and_keep(self):
        out, said = self.ask(["2", "n"])
        self.assertEqual(self.value(out, "host", "dns"), "plain")
        self.assertEqual(self.value(out, "host", "old_logs"), "keep")
        self.assertNotIn("puts the previous", said)

    def test_off_warns_about_the_bundle(self):
        out, said = self.ask(["3", "y"])
        self.assertEqual(self.value(out, "host", "dns"), "off")
        self.assertIn("offline bundle", said)

    def test_what_it_writes_is_accepted_by_the_server(self):
        for answers in (["", ""], ["2", "n"], ["3", "y"]):
            out, _ = self.ask(list(answers))
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_dict(DEFAULTS)
            parser.set("host", "dns", self.value(out, "host", "dns"))
            parser.set("host", "old_logs", self.value(out, "host", "old_logs"))
            Settings(parser).validate()


if __name__ == "__main__":
    unittest.main()
