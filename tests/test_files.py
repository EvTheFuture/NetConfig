#!/usr/bin/env python3
"""Tests of the files that a deploy would write: python3 tests/test_files.py"""

import contextlib
import io
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_interfaces  # noqa: E402
import test_lists  # noqa: E402
import test_openwrt  # noqa: E402
import test_wireguard  # noqa: E402

from nclib import cli, view  # noqa: E402
from nclib.desk import Desk  # noqa: E402
from nclib.files import File, diff_lines, file_lines, whole_lines  # noqa: E402
from nclib.lines import read_line  # noqa: E402
from nclib.model import ConfigError  # noqa: E402
from nclib.plan import Plan  # noqa: E402
from nclib.web.data import job_all  # noqa: E402


def tree(top):
    """Return all files under a directory."""
    found = {}

    for where, _, names in os.walk(top):
        for name in names:
            with open(os.path.join(where, name), "rb") as handle:
                found[os.path.join(where, name)] = handle.read()

    return found


def changed(work, name):
    """Return the files of a device that are others, by path."""
    plan, files = work.new_files(name)
    assert not plan.errors, plan.errors
    return {file.path: file for file in files if not file.same}


class Lines(unittest.TestCase):
    """How a file is shown."""

    def test_diff(self):
        file = File("/x", "a\n-- b\nc\n", "a\n++ b\nc\n")
        self.assertEqual(diff_lines(file), [
            ("--- /x (now)", view.PLAIN), ("+++ /x (new)", view.PLAIN), ("@@ -1,3 +1,3 @@", view.WARN),
            (" a", view.PLAIN), ("--- b", view.BAD), ("+++ b", view.GOOD), (" c", view.PLAIN),
        ])
        self.assertEqual(diff_lines(File("/x", None, "a\n"))[0][0], "--- /dev/null")
        self.assertEqual(diff_lines(File("/x", "a\n", None))[1][0], "+++ /dev/null")

    def test_whole(self):
        self.assertEqual(whole_lines(File("/x", "a\n\nc\n", "a\n\nb\n"))[1:], [("a", view.PLAIN), ("", view.PLAIN), ("b", view.GOOD)])
        self.assertEqual(whole_lines(File("/x", "a\n")), [("==> /x goes", view.BAD)])

    def test_odd_letters(self):
        """Nothing in a file can steer the terminal, or stop the output."""
        text = diff_lines(File("/x", None, "\x1b[2Ja\tb\udcff\n"))[-1][0]
        self.assertEqual(text, "+?[2Ja\tb\ufffd")

    def test_nothing(self):
        self.assertIn("no file changes", file_lines("vm", Plan(), [File("/x", "a", "a"), File("/y")])[1][0])
        self.assertIn("[FAIL] no", file_lines("vm", Plan(errors=["no"]), [])[1][0])


class Linux(test_interfaces.Case):
    """A host: what is shown is what a save writes."""

    def setUp(self):
        super().setUp()
        self.lines("br0 type=bridge address=10.0.40.1/24")
        self.config.put(read_line("firewall.conf", "vm/zone/lan interfaces=br0 input=accept output=accept forward=accept", "test"))

    def check_saved(self, files):
        """Compare the files that were shown with those of the host."""
        for path, file in files.items():
            self.assertEqual(self.host.read(path[1:]), file.new or "", path)

    def test_shown_and_saved(self):
        # The stand-in makes files of its own when it is asked first
        self.work.refresh("vm")
        before = tree(self.host.top)
        files = changed(self.work, "vm")
        self.assertEqual(tree(self.host.top), before)
        self.assertEqual(sorted(files), ["/etc/netconfig.d/firewall.nft", "/etc/network/interfaces"])
        self.assertIsNone(files["/etc/netconfig.d/firewall.nft"].old)
        self.assertEqual(files["/etc/network/interfaces"].old, self.host.read("etc/network/interfaces"))
        self.apply("vm")

        # Deployed is not saved, so it is still to be seen
        self.assertEqual(changed(self.work, "vm"), files)
        self.work.save("vm")
        self.check_saved(files)
        self.assertEqual(changed(self.work, "vm"), {})

    def test_the_firewall_goes(self):
        self.apply("vm", save=True)
        self.config.drop(next(line for line in self.config.of_kind("zone", "vm")))
        files = changed(self.work, "vm")
        self.assertEqual([(path, file.new) for path, file in files.items()], [("/etc/netconfig.d/firewall.nft", None)])

    def test_no_secrets(self):
        self.host.write("etc/network/interfaces", self.host.read("etc/network/interfaces") + "\twpa-psk very secret\n")
        plan, files = self.work.new_files("vm")

        for whole in (False, True):
            self.assertNotIn("very secret", str(file_lines("vm", plan, files, whole)))

    def test_command_line(self):
        out = io.StringIO()

        with mock.patch.object(sys, "argv", ["netconfig", "vm", "--diff"]), contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(), 0)

        self.assertIn("\n+iface br0 inet static\n", out.getvalue())
        self.assertIn("\n--- /etc/network/interfaces (now)\n+++ /etc/network/interfaces (new)\n@@", out.getvalue())

        # Not for a terminal, so there are no colours in it
        self.assertNotIn("\x1b", out.getvalue())
        out = io.StringIO()

        with mock.patch.object(sys, "argv", ["netconfig", "vm", "--files"]), contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(), 0)

        self.assertIn("\nauto eth0\niface eth0 inet static\n\taddress 10.0.20.7/24\n", out.getvalue())
        self.assertIn("\niface br0 inet static\n", out.getvalue())

    def test_full_screen(self):
        screen = test_lists.Script(self.work)
        shown = []
        answers = iter(["f", "f", False])
        screen.show = lambda title, lines, **more: shown.append((title, [text for text, _ in lines], more)) or next(answers)
        screen.command("f", ("switch", "vm"))
        self.assertEqual([title for title, _, _ in shown], ["What changes in the files", "The new files", "What changes in the files"])
        self.assertIn("+iface br0 inet static", shown[0][1])
        self.assertIn("iface br0 inet static", shown[1][1])
        self.assertFalse(any("\t" in text for _, lines, _ in shown for text in lines))

        # From the changes and back to them
        shown.clear()
        answers = iter(["f", False, False])
        screen.command("p", ("switch", "vm"))
        self.assertEqual([title for title, _, _ in shown], ["What would change", "What changes in the files", "What would change"])
        self.assertIn("f the files", shown[0][2]["answers"])


class Tunnel(test_interfaces.Case):
    """A tunnel on a host."""

    start, tunnel = test_wireguard.OnAHost.start, test_wireguard.OnAHost.tunnel

    def test_keys(self):
        """A key is never shown, the public ones of the peers are."""
        self.start()
        self.work.import_switch("vm", "")
        self.tunnel(f"wg0/phone key={test_wireguard.THREE} address=10.0.99.4/24 via=vm")
        plan, files = self.work.new_files("vm")
        self.assertEqual(plan.errors, [])
        text = "\n".join(row for row, _ in file_lines("vm", plan, files))
        self.assertIn("+++ /etc/wireguard/", text)
        self.assertIn(f"+PublicKey = {test_wireguard.THREE}", text)

        for key in (test_wireguard.PRIVATE, test_wireguard.SHARED, test_wireguard.OLD):
            self.assertNotIn(key, str(files))


class OpenWrt(test_openwrt.Case):
    """A router: its own uci writes what is shown."""

    def setUp(self):
        super().setUp()
        self.vlans()

    def config_now(self, package):
        """Return a saved file of the router."""
        with open(os.path.join(self.router.root, "etc/config", package), encoding="utf-8") as handle:
            return handle.read()

    def test_shown_and_saved(self):
        self.work.refresh("gw")
        before = tree(self.router.root)
        files = changed(self.work, "gw")
        self.assertEqual(tree(self.router.root), before)
        self.assertIn("/etc/config/network", files)
        self.assertIn("bridge-vlan", files["/etc/config/network"].new)
        self.apply()
        self.assertEqual(changed(self.work, "gw"), files)
        self.work.save("gw")
        self.assertEqual(self.config_now("network").strip("\n"), files["/etc/config/network"].new.strip("\n"))
        self.assertEqual(changed(self.work, "gw"), {})

    def test_written_by_hand(self):
        """Other quotes are no difference, and comments are told about."""
        path = os.path.join(self.router.root, "etc/config/network")
        text = self.config_now("network")

        with open(path, "w", encoding="utf-8") as handle:
            handle.write("# By hand\n" + text.replace("'", '"'))

        file = changed(self.work, "gw")["/etc/config/network"]
        self.assertEqual(file.old.strip("\n"), text.strip("\n"))
        self.assertIn("comments", file.note)

    def test_secrets(self):
        self.put("wifi.conf", "guest ssid=Guests vlan=30 security=wpa2 on=gw bands=5g")
        self.work.put_secret("wifi:guest", "Another-12345")
        files = changed(self.work, "gw")
        self.assertIn("(secret ", files["/etc/config/wireless"].new)
        self.assertNotIn("Another-12345", str(files))

    def test_page(self):
        """The web page gets both, and a switch without files says so."""
        self.config.put_switch("sw1", "10.0.0.1", {"stack": "st1/1"})
        self.assertRaisesRegex(ConfigError, "no files to show", self.work.new_files, "sw1")
        desk = Desk(work=self.work)
        job = desk.files(["gw", "sw1"])

        while job.running:
            with desk.changed:
                desk.changed.wait(0.1)

        data = job_all(job)
        self.assertEqual(data["state"], "failed")
        self.assertTrue(any(row["text"].startswith("+config bridge-vlan") for row in data["lines"]))
        self.assertTrue(any(row["text"].startswith("config bridge-vlan") for row in data["whole"]))
        self.assertIn("sw1 has no files", data["lines"][-1]["text"])


if __name__ == "__main__":
    unittest.main()
