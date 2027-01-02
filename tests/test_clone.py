#!/usr/bin/env python3
"""Tests of a copy of a device under another name: python3 tests/test_clone.py"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_rename  # noqa: E402
import test_web  # noqa: E402

from nclib.clone import clone, clone_plan  # noqa: E402
from nclib.config import Config  # noqa: E402
from nclib.model import ConfigError  # noqa: E402

HOST = {
    "vlans.conf": "[home]\n20 lan\n",
    "switches.conf": "vm1  10.0.20.7  type=linux fw=base via=jump user=admin location=\"Rack 2\"\nsw1  10.0.0.1  stack=st1/1 groups=home folder=A insecure=yes\nsw2  10.0.0.2  stack=st1/2\n",
    "interfaces/vm1.conf": "# The cable\neth0   address=none\nbr0    type=bridge ports=eth0 address=10.0.20.7/24,10.0.21.7/24 gateway=10.0.20.1\neth1   address=10.0.60.7/24\neth2   address=dhcp\n",
    "firewall/vm1.conf": "zone/lan  interfaces=br0 input=drop output=accept forward=drop\nrule/a    do=accept from=lan to=router dst=10.0.20.7,10.0.20.0/24,!10.0.20.7/32 src=@vm1\n",
    "firewall.conf": "[base]\nrule/b  do=accept from=any to=router dst=10.0.20.7\n",
    "ports.conf": "sw1/1  access=20  Desk\nsw2/1  tagged\n",
}


class Files(test_rename.Files):
    """The text files."""

    # Those of the rename are in their own file
    test_every_file = test_refused = test_a_name_of_addresses = test_disk_full_halfway = test_the_key = test_host_key = None

    def host(self):
        """Use the files with a Linux host and a stack instead."""
        for name in list(self.texts()):
            os.unlink(self.config.path(name))

        self.fill(HOST)
        self.config.load()

    def has(self, notes, *words):
        """Look for notes with these words."""
        for word in words:
            self.assertTrue(any(word in note for note in notes), f"{word} is not in {notes}")

    def test_router(self):
        notes = clone(self.config, "ap1", "attic", "10.0.0.8")
        texts = self.texts()

        # All that was there is as it was written, but for the WiFi network
        for name, text in test_rename.FILES.items():
            left = texts[name].replace("ap1                  ssid=ap1 vlan=20 security=open on=ap10,ap1,attic", "ap1       ssid=ap1 vlan=20 security=open on=ap10,ap1")
            self.assertEqual([line for line in left.splitlines() if not line.startswith("attic")], text.splitlines(), name)

        self.assertIn("attic 10.0.0.8 type=openwrt groups=home,ap1 fw=base location=\"at ap1\"", " ".join(texts["switches.conf"].split()))
        self.assertIn(["attic/lan1", "access=20", "To", "ap1/lan2"], test_rename.plain(texts["ports.conf"]))
        self.assertIn(["attic/5g", "channel=36"], test_rename.plain(texts["wifi.conf"]))
        self.assertEqual(test_rename.plain(texts["firewall/attic.conf"]), test_rename.plain(test_rename.AFTER["firewall/attic.conf"]))
        self.assertEqual(texts["wireguard.conf"], test_rename.FILES["wireguard.conf"])
        self.has(notes, "alt=", "tunnel wg0 is NOT copied", "aps in addresses.conf", "ap10/rule/x", "lan has the address 10.0.20.1/24", "WiFi network ap1")
        self.assertEqual(list(Config().switches), ["ap1", "attic", "ap10", "sw1"])

    def test_host(self):
        self.host()
        notes = clone(self.config, "vm1", "vm2", "10.0.20.8", "root")
        switch = self.config.switches["vm2"]
        lines = {line.name: line for line in self.config.of_kind("interface", "vm2")}
        self.assertEqual((switch.address, switch.options["via"], switch.location), ("10.0.20.8", "jump", "Rack 2"))

        # That is the user of a Linux host anyway
        self.assertEqual(switch.options["user"], "root")
        self.assertEqual((lines["br0"]["address"], lines["br0"]["gateway"]), ("10.0.20.8/24,10.0.21.7/24", "10.0.20.1"))
        rule = next(line for line in self.config.of_kind("rule", "vm2") if line.name == "a")
        self.assertEqual((rule["dst"], rule["src"]), ("10.0.20.8,10.0.20.0/24,!10.0.20.8/32", "@vm2"))
        texts = self.texts()
        self.assertTrue(texts["interfaces/vm2.conf"].startswith("# The cable\neth0   address=none\n"))
        self.assertEqual({name: texts[name] for name in ("interfaces/vm1.conf", "firewall/vm1.conf", "firewall.conf")}, {name: HOST[name] for name in ("interfaces/vm1.conf", "firewall/vm1.conf", "firewall.conf")})
        self.has(notes, "br0 has the address 10.0.21.7/24", "eth1 has the address 10.0.60.7/24")
        self.assertFalse(any("eth2" in note for note in notes))

    def test_another_network(self):
        self.host()
        notes = clone(self.config, "vm1", "vm2", "10.0.30.8")
        line = next(line for line in self.config.of_kind("interface", "vm2") if line.name == "br0")
        self.assertEqual((line["address"], line["gateway"]), ("10.0.30.8/24,10.0.21.7/24", ""))
        self.has(notes, "br0: the gateway 10.0.20.1")

        # Of another version, or a name, none fits into its lines
        for name, address in (("vm3", "2001:db8::3"), ("vm4", "[2001:db8::4]:22")):
            self.has(clone_plan(self.config, "vm1", name, address)[1], "br0 has the address 10.0.20.7/24,10.0.21.7/24")

    def test_member_of_a_stack(self):
        self.host()
        notes = clone(self.config, "sw2", "sw3", "10.0.0.3")
        switch = self.config.switches["sw3"]
        self.assertEqual((switch.stack, switch.groups, switch.folder), ("sw3", ["home"], "A"))
        self.assertEqual(self.config.ports["sw3", 1].text, "tagged")
        self.has(notes, "not in the stack st1")
        self.has(clone_plan(self.config, "sw1", "sw4", "10.0.0.4")[1], "insecure=yes")

    def test_wrong(self):
        self.host()
        before = self.texts()

        for name, address, user, words in (("vm1", "10.0.20.8", None, "another one"), ("st1", "10.0.20.8", None, "stack"), ("a b", "10.0.20.8", None, "letters"), ("vm2", "10.0.20.7", None, "vm1 has this address"), ("vm2", "", None, "address"), ("vm2", "10.0.20.8", "a b", "spaces")):
            with self.assertRaisesRegex(ConfigError, words):
                clone(self.config, "vm1", name, address, user)

        # Left over from an earlier device
        self.fill({"interfaces/vm2.conf": "# nothing\n"})
        self.config.load()

        with self.assertRaisesRegex(ConfigError, "interfaces/vm2.conf already"):
            clone(self.config, "vm1", "vm2", "10.0.20.8")

        os.unlink(self.config.path("interfaces/vm2.conf"))
        self.assertEqual(self.texts(), before)

    def test_key(self):
        self.host()
        before = self.texts()
        command = self.screen.command

        for keys in ([None], ["vm2", None], ["vm2", "10.0.20.8", None], ["vm2", "10.0.20.8", "admin", "n"]):
            self.run_keys(command, "D", ("switch", "vm1"), keys=keys)

        self.assertEqual(self.texts(), before)
        self.screen.boxes.clear()
        self.run_keys(command, "D", ("switch", "vm1"), keys=["vm1", "vm2", "10.0.20.7", " 10.0.20.8 ", "admin", "y"])

        # What is there now is filled in
        self.assertEqual([lines[1] for _, lines in self.screen.boxes[:5]], ["vm1", "vm1", "10.0.20.7", "10.0.20.7", "admin"])
        self.assertEqual(self.config.switches["vm2"].address, "10.0.20.8")
        self.assertEqual(self.screen.seek, ("switch", "vm2"))

        with self.assertRaisesRegex(ConfigError, "one device"):
            command("D", ("stack", "st1"))


class Page(test_web.Web, unittest.TestCase):
    """The same on the page."""

    def setUp(self):
        test_all.Case.setUp(self)
        self.serve()

    def test_copy(self):
        self.page.login()
        path = "/api/clone?name=sw1&address=10.0.0.77&new="
        self.assertIn("sw7 10.0.0.77", self.good(path + "sw7")["notes"][0]["text"])
        self.assertNotIn("sw7", Config().switches)
        body = {"name": "sw1", "new": "sw7", "address": "10.0.0.77", "user": "admin"}
        self.bad(404, "no such device", "/api/clone", {**body, "name": "sw9"})
        self.bad(409, "device sw2 already", "/api/clone", {**body, "new": "sw2"})
        self.bad(400, "no spaces", "/api/clone", {**body, "address": "10.0.0.77 x"})
        self.good("/api/clone", body)
        self.assertEqual(Config().switches["sw7"].address, "10.0.0.77")
        self.assertEqual(self.old.writes, [])


if __name__ == "__main__":
    unittest.main()
