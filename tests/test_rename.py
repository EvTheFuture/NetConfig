#!/usr/bin/env python3
"""Tests of another name for a switch: python3 tests/test_rename.py"""

import json
import os
import shutil
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_lists  # noqa: E402
import test_web  # noqa: E402

from nclib.config import Config  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.model import ConfigError, SwitchError  # noqa: E402
from nclib.routes import Route  # noqa: E402
from nclib.ssh import copy_host_key  # noqa: E402
from nclib.work import Work  # noqa: E402

FILES = {
    "vlans.conf": "[home]\n20 lan\n\n[ap1]\n30 iot\n",
    "switches.conf": "# ap1 is the one in the attic\nap1   10.0.0.5  type=openwrt groups=home,ap1 fw=base alt=10.9.0.5 location=\"at ap1\"\nap10  10.0.0.6  type=openwrt via=root@ap1\nsw1   10.0.0.1  stack=st1/1\n",
    "ports.conf": "# ap1/lan1 is broken\nap1/lan1      access=20    To ap1/lan2\nap10/lan1     tagged\nsw1/1         tagged       ap1\n",
    "networks.conf": "ap1/lan  vlan=20 address=10.0.20.1/24 Of ap1\nap10/ap1 vlan=20 address=none\n",
    "wifi.conf": "ap1       ssid=ap1 vlan=20 security=open on=ap10,ap1\nguest     ssid=Guest vlan=20 security=open on=all\nap1/5g    channel=36\n",
    "wireguard.conf": "wg0/ap1    address=10.0.99.1/24 port=51820\nwg0/phone  key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= via=ap1,ap10 address=10.0.99.3/32\nwg1/ap1    key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= address=10.0.98.3/32\nwg0/ap10   address=10.0.99.2/24\n",
    "addresses.conf": "aps    is=@ap1,@ap10,10.0.0.9\n",
    "firewall/ap1.conf": "# ap1 itself\nrule/ap1     do=accept from=any to=router src=!@ap1,@ap10 name=ap1\nrule/y       do=drop   from=any to=router\nap1/rule/z   do=drop from=any to=any\n",
    "firewall/ap10.conf": "rule/x      do=accept from=any to=router src=@ap1\n",
    "firewall.conf": "[base]\nrule/ap1         do=accept from=any to=router dst=@aps\n",
}

# What is right after the rename. The alignment of lines that changed is that
# of the program
AFTER = {
    "vlans.conf": FILES["vlans.conf"],
    "switches.conf": "# ap1 is the one in the attic\nattic 10.0.0.5 type=openwrt groups=home,ap1 fw=base alt=10.9.0.5 location=\"at ap1\"\nap10 10.0.0.6 type=openwrt via=root@ap1\nsw1 10.0.0.1 stack=st1/1\n",
    "ports.conf": "# ap1/lan1 is broken\nattic/lan1 access=20 To ap1/lan2\nap10/lan1 tagged\nsw1/1 tagged ap1\n",
    "networks.conf": "attic/lan vlan=20 address=10.0.20.1/24 Of ap1\nap10/ap1 vlan=20 address=none\n",
    "wifi.conf": "ap1 ssid=ap1 vlan=20 security=open on=ap10,attic\nguest ssid=Guest vlan=20 security=open on=all\nattic/5g channel=36\n",
    "wireguard.conf": FILES["wireguard.conf"].replace("wg0/ap1 ", "wg0/attic ").replace("via=ap1,", "via=attic,"),
    "addresses.conf": "aps is=@attic,@ap10,10.0.0.9\n",
    "firewall/attic.conf": "# ap1 itself\nrule/ap1 do=accept from=any to=router src=!@attic,@ap10 name=ap1\nrule/y       do=drop   from=any to=router\nrule/z do=drop from=any to=any\n",
    "firewall/ap10.conf": "rule/x do=accept from=any to=router src=@attic\n",
    "firewall.conf": "[base]\nrule/ap1 do=accept from=any to=router dst=@aps\n",
}


def plain(text):
    """Return a file without its alignment."""
    return [line.split() for line in text.splitlines()]


class Files(unittest.TestCase):
    """The text files."""

    setUpLists = test_lists.ListsTest.setUp
    run_keys = test_lists.ListsTest.run_keys

    def setUp(self):
        self.setUpLists()
        self.fill(FILES)
        self.config.load()

    def fill(self, files):
        """Write files."""
        for name, text in files.items():
            os.makedirs(os.path.dirname(self.config.path(name)), exist_ok=True)

            with open(self.config.path(name), "w", encoding="utf-8") as handle:
                handle.write(text)

    def texts(self):
        """Return all files as they are."""
        found = {}

        for top, _, files in os.walk(self.config.directory):
            for file in files:
                path = os.path.join(top, file)

                with open(path, encoding="utf-8") as handle:
                    found[os.path.relpath(path, self.config.directory)] = handle.read()

        return found

    def test_every_file(self):
        self.config.rename_switch("ap1", "attic")
        texts = self.texts()
        self.assertEqual(sorted(texts), sorted(AFTER))

        for name, text in AFTER.items():
            self.assertEqual(plain(texts[name]), plain(text), name)

        # A line that is not about it is as it was written by hand
        self.assertIn("ap10  10.0.0.6  type=openwrt via=root@ap1\n", texts["switches.conf"])
        self.assertEqual(list(Config().switches), ["attic", "ap10", "sw1"])

        # And back again, without the name that its own file did not need
        self.config.rename_switch("attic", "ap1")
        self.assertEqual({name: plain(text) for name, text in self.texts().items()}, {name: plain(text.replace("ap1/rule/z", "rule/z")) for name, text in FILES.items()})

    def test_refused(self):
        for name, words in (("my ap", "letters"), ("", "letters"), ("a\n", "letters"), ("sw1", "device sw1"), ("st1", "stack"), ("all", "every device"), ("aps", "addresses.conf")):
            with self.assertRaisesRegex(ConfigError, words):
                self.config.rename_switch("ap1", name)

        # A phone of the same tunnel has that name: found when it is read
        with self.assertRaisesRegex(ConfigError, "phone is there twice"):
            self.config.rename_switch("ap1", "phone")

        self.assertEqual(self.texts(), FILES)
        self.assertIn("ap1", self.config.switches)

        # Nothing has a switch without a router's lines as @NAME
        self.config.rename_switch("sw1", "aps")

    def test_a_name_of_addresses(self):
        self.fill({"addresses.conf": "ap1  is=10.0.0.77\naps  is=@ap1\n"})
        self.config.load()
        self.config.rename_switch("ap1", "attic")
        texts = self.texts()
        self.assertEqual(texts["addresses.conf"], "ap1  is=10.0.0.77\naps  is=@ap1\n")
        self.assertIn("src=!@ap1,@ap10", texts["firewall/attic.conf"])

    def test_disk_full_halfway(self):
        real, done = os.replace, []

        def replace(source, target):
            done.append(target)

            if len(done) == 3:
                raise OSError("no space")

            real(source, target)

        with mock.patch("os.replace", replace), self.assertRaises(OSError):
            self.config.rename_switch("ap1", "attic")

        self.assertEqual(self.texts(), FILES)
        self.assertIn("ap1", self.config.switches)

    def test_the_key(self):
        self.screen.marks = {"ap1", "sw1"}
        command = self.screen.command
        self.run_keys(command, "N", ("switch", "ap1"), keys=[None])
        self.run_keys(command, "N", ("switch", "ap1"), keys=["ap1"])
        self.assertEqual(self.texts(), FILES)
        self.run_keys(command, "N", ("switch", "ap1"), keys=["my ap", "ap10", " attic "])
        self.assertEqual([lines[0] for _, lines in self.screen.boxes[-2:]], ["The name of a device has letters, digits and _ . - only", "There is a device ap10 already"])
        self.assertEqual(self.screen.marks, {"attic", "sw1"})
        self.assertIn("ap1 is attic now", self.screen.note)

        # A switch of a stack, and the stack
        self.run_keys(command, "N", ("switch", "sw1"), keys=["sw7"])
        self.run_keys(command, "N", ("stack", "st1"), keys=["st7"])
        self.assertEqual([switch.name for switch in self.config.stacks()["st7"]], ["sw7"])

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_host_key(self):
        path = os.path.join(self.dir.name, "known_hosts")
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ0" + "A" * 41

        with open(path, "w", encoding="ascii") as handle:
            handle.write(f"ap1 {key}\nap10 {key[:-1]}B")

        self.assertTrue(copy_host_key("ap1", "attic", path))
        self.assertTrue(copy_host_key("ap1", "ap10", path))
        self.assertTrue(copy_host_key("none", "other", path))

        with open(path, encoding="ascii") as handle:
            self.assertEqual(handle.read(), f"ap1 {key}\nap10 {key[:-1]}B\nattic {key}\n")


class Kept(unittest.TestCase):
    """What is kept of a switch."""

    setUpCase = test_all.Case.setUp
    answer = test_all.Case.answer
    again = test_all.Case.again

    def setUp(self):
        self.setUpCase()
        self.master = "correct horse" if AESGCM else ""

    def tree(self):
        """Return all files and what is in them, but for the locks and logins."""
        found = {}

        for top, _, files in os.walk(self.dir.name):
            for file in files:
                path = os.path.join(top, file)

                if "locks" not in top and file != "logins.enc":
                    with open(path, "rb") as handle:
                        found[os.path.relpath(path, self.dir.name)] = handle.read()

        return found

    def known(self):
        """Ask a switch, back it up, and remember a route."""
        self.assertEqual(self.work.take_backups(["sw1"], self.said.append), {})
        self.work.save("sw1")
        self.work.remember_route("sw1", Route("alt", "10.0.0.9"))

    def test_all_goes_along(self):
        self.known()
        before = self.work.backups.list()[0]
        old = self.work.backups.read(before)
        self.work.rename("sw1", "attic", self.said.append)
        self.assertEqual([name for name in self.tree() if "sw1" in name], [])

        # Here, and the next time
        for _ in range(2):
            self.assertEqual(self.work.states["attic"].hostname, "sw1")
            self.assertNotIn("sw1", self.work.states)
            self.assertIs(self.work.saved("attic")[0], True)
            self.assertEqual(self.work.taken, {"attic": "alt"})
            backup = self.work.backups.list()[0]
            self.assertEqual((backup.name, backup.when), ("attic", before.when))
            self.work.unlock()
            self.assertEqual(self.work.backups.read(backup), old)
            self.asked = []
            self.work.refresh("attic")

            if AESGCM:
                self.assertEqual([question for question in self.asked if "attic" in question], [])

            self.again()

        self.assertEqual(self.old.writes, [])

    def test_nothing_when_it_stops(self):
        self.known()
        before = self.tree()

        with mock.patch.object(Config, "rename_switch", side_effect=OSError("no space")), self.assertRaisesRegex(ConfigError, "NOT renamed: no space"):
            self.work.rename("sw1", "attic", self.said.append)

        self.assertEqual(self.tree(), before)
        real = os.rename

        # In the middle of the files too: with the first, second and third
        for number in range(1, 4):
            done = []

            def rename(source, target, number=number, done=done):
                done.append(target)

                if len(done) == number:
                    raise OSError("no space")

                real(source, target)

            with mock.patch("os.rename", rename), self.assertRaisesRegex(ConfigError, "NOT renamed"):
                self.work.rename("sw1", "attic", self.said.append)

            self.assertEqual(self.tree(), before)

        # Its login is there as before
        self.again()
        self.asked = []
        self.work.refresh("sw1")

        if AESGCM:
            self.assertEqual(self.work.logins.get("sw1", "admin"), self.password)

    def test_backups_of_an_earlier_one(self):
        self.known()
        self.work.take_backups(["sw2"], self.said.append)
        lines = [line for line in self.config.lines("switches.conf") if not line.startswith("sw2")]
        self.config.store("switches.conf", lines)
        before = self.tree()

        with self.assertRaisesRegex(ConfigError, "earlier sw2"):
            self.work.rename("sw1", "sw2", self.said.append)

        self.assertEqual(self.tree(), before)

        # Without them its other leftovers do not count
        for backup in self.work.backups.list(["sw2"]):
            self.work.backups.remove(backup)

        self.work.rename("sw1", "sw2", self.said.append)
        self.assertEqual(self.work.states["sw2"].hostname, "sw1")
        self.again()
        self.assertEqual(self.work.states["sw2"].hostname, "sw1")

    @unittest.skipUnless(AESGCM, "needs cryptography")
    def test_the_master_password(self):
        self.known()
        self.again()
        self.master = ""

        with self.assertRaisesRegex(ConfigError, "needs the master password"):
            self.work.rename("sw1", "attic", self.said.append)

        self.assertIn("sw1", self.config.switches)

        # The login of an earlier switch is not tried on this one
        self.master = "correct horse"
        self.work.open_logins()
        self.work.logins.put("attic", "admin", "another word")
        self.work.logins.forget(["sw1"])
        self.work.rename("sw1", "attic", self.said.append)
        self.assertIsNone(self.work.logins.get("attic", "admin"))

    def test_while_another_one_is_busy(self):
        other = Work(Config(), self.answer)
        driver = other.connect("sw1")

        with mock.patch("nclib.work.BUSY_S", 0.3), self.assertRaisesRegex(SwitchError, "busy with sw1"):
            self.work.rename("sw1", "attic", self.said.append)

        other.leave(driver)
        self.work.rename("sw1", "attic", self.said.append)
        self.assertTrue(other.sync())
        self.assertIn("attic", other.config.switches)


class Page(test_web.Web, unittest.TestCase):
    """The same on the page."""

    row = test_web.Switches.row

    def setUp(self):
        test_all.Case.setUp(self)
        self.serve()
        self.answers = {"password for the user": "Secret-12345", "aster password": None}

    def test_rename(self):
        self.page.login()
        self.job("/api/refresh", {"names": ["sw1"]})
        shown = self.job("/api/changes", {"names": ["sw1"]})
        self.bad(404, "no such device", "/api/name", {"name": "sw9", "new": "attic"})
        self.bad(400, "no spaces", "/api/name", {"name": "sw1", "new": "my attic"})
        self.bad(409, "device sw2 already", "/api/name", {"name": "sw1", "new": "sw2"})
        self.bad(409, "name of a stack", "/api/name", {"name": "sw1", "new": "st1"})
        job = self.job("/api/name", {"name": "sw1", "new": "attic"})
        self.assertIn("sw1 is attic now", self.text(job))
        self.assertIsNotNone(self.row("attic")["asked"])
        self.assertEqual([one["members"] for one in self.good("/api/state")["stacks"]], [["attic", "sw2"]])

        # What was shown for the old name is not deployed
        self.bad(409, "nothing to deploy", "/api/deploy", {"job": shown["id"], "password": test_web.WORD})
        self.job("/api/refresh", {"names": ["attic"]})
        self.assertEqual(json.dumps(self.old.writes), "[]")


if __name__ == "__main__":
    unittest.main()
