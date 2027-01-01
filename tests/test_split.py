#!/usr/bin/env python3
"""Tests of a file of its own for every device: python3 tests/test_split.py"""

import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_lists  # noqa: E402

from nclib.config import Config  # noqa: E402
from nclib.lines import head_of, read_line  # noqa: E402
from nclib.model import ConfigError  # noqa: E402

# What an earlier version wrote at the top, with a line of the user in it
OLD_HEAD = """\
# The firewalls. The first rule that fits decides, from the top to the bottom.
# Of the marks all that fit are set, the last one stays.
#
# Lines under a heading [GROUP] have no DEVICE/ in front, like rule/ssh. Every
# device with fw=GROUP in switches.conf gets them, after its own lines. Its own
# line with the same name takes the place of that of the group.
# What is on a device and not here is left alone.
#
# DEVICE/zone/NAME KEY=VALUE ... DESCRIPTION
#     networks=   Networks: on openwrt, with commas
#     remove=yes  it goes from the device, also when netconfig did not make it
#
# DEVICE/rule/NAME KEY=VALUE ... DESCRIPTION
#     do=         What to do (accept, reject, drop)
#     remove=yes  it goes from the device, also when netconfig did not make it
#
"""

OLD = OLD_HEAD + """\
# Ask the boss before a change

# The networks of gw
gw/zone/lan       networks=lan input=accept output=accept forward=accept
gw/rule/ssh       do=accept from=lan to=router port=22   For me
#gw/rule/old      do=drop from=any to=any
gw/rule/web       do=accept from=any to=router port=80
# web is for the printer

# The host
vm/zone/lan       interfaces=eth0 input=accept output=accept forward=accept
vm/rule/b         do=drop from=any to=router port=1
#gw/rule/late     do=drop from=any to=any
vm/rule/a         do=drop from=any to=router port=2

gw/rule/last      do=drop from=any to=any
# Nothing after this

# All servers
[servers]
rule/ping         do=accept from=any to=router proto=icmp
  # with a comment

[empty]
"""

GW = """\
# The networks of gw
zone/lan       networks=lan input=accept output=accept forward=accept
rule/ssh       do=accept from=lan to=router port=22   For me
#gw/rule/old      do=drop from=any to=any
rule/web       do=accept from=any to=router port=80
# web is for the printer
#gw/rule/late     do=drop from=any to=any

rule/last      do=drop from=any to=any
# Nothing after this
"""

VM = """\
# The host
zone/lan       interfaces=eth0 input=accept output=accept forward=accept
rule/b         do=drop from=any to=router port=1
rule/a         do=drop from=any to=router port=2
"""

SHARED = """
# Ask the boss before a change

# All servers
[servers]
rule/ping         do=accept from=any to=router proto=icmp
  # with a comment

[empty]
"""

INTERFACES = "# The interfaces of Linux hosts: cards, VLANs on them and bridges.\n#\n# DEVICE/NAME KEY=VALUE ... DESCRIPTION\n#     address=    Address\n#\n# Mine\n\nvm/br0  type=bridge ports=eth0 address=none\nvm/eth0 address=none\n\n# The other\nvm2/eth0 address=dhcp\n"


class Split(unittest.TestCase):
    """The files."""

    setUpLists = test_lists.ListsTest.setUp
    run_keys = test_lists.ListsTest.run_keys

    def setUp(self):
        self.setUpLists()
        self.config.put_switch("gw", "10.0.0.7", {"type": "openwrt"})
        self.config.put_switch("vm", "10.0.0.8", {"type": "linux"})
        self.config.put_switch("vm2", "10.0.0.9", {"type": "linux"})

    def write(self, name, text):
        """Write a file as an editor does."""
        os.makedirs(os.path.dirname(self.config.path(name)), exist_ok=True)

        with open(self.config.path(name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def text(self, name):
        """Return what is in a file."""
        with open(self.config.path(name), encoding="utf-8") as handle:
            return handle.read()

    def tree(self):
        """Return all files with their text."""
        names = [os.path.relpath(os.path.join(top, file), self.config.directory) for top, _, files in os.walk(self.config.directory) for file in files]
        return {name: self.text(name) for name in names}

    def check(self):
        """Look if all of it is where it belongs."""
        self.assertEqual(self.text("firewall/gw.conf"), head_of("firewall/gw.conf") + GW)
        self.assertEqual(self.text("firewall/vm.conf"), head_of("firewall/vm.conf") + VM)
        self.assertEqual(self.text("firewall.conf"), head_of("firewall.conf") + SHARED)
        self.assertEqual(self.text("firewall.conf.before-split"), OLD)
        self.assertEqual(self.text("interfaces/vm.conf"), head_of("interfaces/vm.conf") + "# Mine\n\nbr0  type=bridge ports=eth0 address=none\neth0 address=none\n")
        self.assertEqual(self.text("interfaces/vm2.conf"), head_of("interfaces/vm2.conf") + "# The other\neth0 address=dhcp\n")
        self.assertEqual(self.text("interfaces.conf.before-split"), INTERFACES)
        self.assertFalse(os.path.exists(self.config.path("interfaces.conf")))

    def test_split(self):
        self.write("firewall.conf", OLD)
        self.write("interfaces.conf", INTERFACES)
        self.assertTrue(self.config.sync())
        self.assertEqual(self.config.broken, "")
        self.check()
        self.assertEqual([line.key for line in self.config.of_kind("rule", "gw")], ["gw/rule/ssh", "gw/rule/web", "gw/rule/last"])
        self.assertEqual([line.key for line in self.config.of_kind("rule", "vm")], ["vm/rule/b", "vm/rule/a"])
        self.assertEqual(self.config.fw_groups, ["servers", "empty"])
        self.assertEqual(len(self.config.told), 2)

        # Only once
        before = self.tree()
        self.assertFalse(self.config.sync())
        self.assertEqual(Config().told, [])
        self.assertEqual(self.tree(), before)

    def test_interrupted(self):
        """Wherever it ends, the next time does the rest."""
        real = os.replace
        steps = 0

        while True:
            for name in self.tree():
                if "firewall" in name or "interfaces" in name:
                    os.unlink(self.config.path(name))

            self.write("firewall.conf", OLD)
            self.write("interfaces.conf", INTERFACES)
            left = [steps]

            def replace(source, target, left=left):
                if not left[0]:
                    raise KeyboardInterrupt

                left[0] -= 1
                real(source, target)

            try:
                with mock.patch("os.replace", replace):
                    Config()
            except KeyboardInterrupt:
                steps += 1
                Config()
                self.check()
                continue

            break

        self.check()
        self.assertEqual(steps, 7)

    def test_disk_full(self):
        self.write("firewall.conf", OLD)

        with mock.patch("os.replace", side_effect=OSError("no space")), self.assertRaisesRegex(ConfigError, "Nothing is lost.*no space"):
            Config()

        self.assertEqual(self.text("firewall.conf"), OLD)

        # The web page tries it again by itself
        self.assertTrue(self.config.sync())
        self.assertEqual(self.text("firewall/gw.conf"), head_of("firewall/gw.conf") + GW)

    def test_a_mistake(self):
        for text, words in (("gw/rule/x do=maybe from=any to=any\n", "firewall.conf line 1: do=maybe"), ("rule/x do=drop from=any to=any\n", "firewall.conf line 1: 'rule/x' is for no device")):
            self.write("firewall.conf", text)

            with self.assertRaisesRegex(ConfigError, words):
                Config()

            self.assertEqual(self.text("firewall.conf"), text)
            self.assertFalse(os.path.exists(self.config.path("firewall")))

    def test_put_into_the_shared_one_later(self):
        self.config.put(read_line("firewall/gw.conf", "rule/a do=drop from=any to=any", "test"))
        self.assertFalse(os.path.exists(self.config.path("firewall.conf")))
        self.write("firewall.conf", "gw/rule/b do=drop from=any to=any\n")
        self.config.load()
        self.assertEqual([line.name for line in self.config.of_kind("rule", "gw")], ["a", "b"])
        self.write("firewall.conf", "gw/rule/b do=accept from=any to=any\n")

        with self.assertRaisesRegex(ConfigError, "gw/rule/b is in firewall/gw.conf too"):
            self.config.load()

        # Nothing was written, and each copy is kept
        self.assertIn("accept", self.text("firewall.conf"))
        self.write("firewall.conf", "gw/rule/c do=accept from=any to=any\n")
        self.config.load()
        self.assertIn("rule/b", self.text("firewall.conf.before-split"))
        self.assertIn("rule/c", self.text("firewall.conf.before-split-2"))

    def test_what_a_file_cannot_have(self):
        for name, text, words in (
            ("firewall/gw.conf", "[servers]\n", "for gw only"),
            ("firewall/gw.conf", "vm/rule/x do=drop from=any to=any\n", "belongs in firewall/vm.conf"),
            ("firewall/gw.conf", "rule/x do=drop from=any to=any\ngw/rule/x do=drop from=any to=any\n", "line 2: gw/rule/x is there twice"),
            ("firewall/gone.conf", "rule/x do=drop from=any to=any\n", "gone.conf line 1: gone is no device"),
            ("interfaces/gw.conf", "eth0 address=none\n", "gw is no device with type=linux"),
            ("interfaces/vm.conf", "vm2/eth0 address=none\n", "belongs in interfaces/vm2.conf"),
        ):
            with self.subTest(text=text):
                self.write(name, text)

                with self.assertRaisesRegex(ConfigError, words):
                    Config()

                os.unlink(self.config.path(name))

        # What an editor leaves there does not count
        self.write("firewall/.#gw.conf", "[x\n")
        self.write("firewall/gw.conf~", "[x\n")
        Config()

    def test_start_over(self):
        """Without its file a device has no lines, and the others keep theirs."""
        self.write("firewall.conf", OLD)
        self.config.load()
        others = [line.key for line in self.config.of_kind("rule") if line.device != "vm"]
        os.unlink(self.config.path("firewall/vm.conf"))
        self.assertTrue(self.config.sync())
        self.assertEqual(self.config.of_kind("rule", "vm") + self.config.of_kind("zone", "vm"), [])
        self.assertEqual([line.key for line in self.config.of_kind("rule")], others)
        self.config.put(read_line("firewall.conf", "vm/rule/new do=drop from=any to=any", "test"))
        self.assertEqual(self.text("firewall/vm.conf").splitlines()[-1].split()[0], "rule/new")

    def test_editor(self):
        opened = []
        self.screen.edit_file = lambda name, head: opened.append((name, head))
        self.run_keys(self.screen.command, "e", ("switch", "vm"), keys=["f", "enter"])
        self.run_keys(self.screen.command, "e", None, keys=["i", "down", "enter"])
        self.run_keys(self.screen.command, "e", None, keys=["f", "enter"])
        self.run_keys(self.screen.command, "e", None, keys=["a"])
        self.assertEqual(opened, [(name, head_of(name)) for name in ("firewall/vm.conf", "interfaces/vm2.conf", "firewall.conf", "addresses.conf")])


if __name__ == "__main__":
    unittest.main()
