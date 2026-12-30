#!/usr/bin/env python3
"""Tests of the firewall of all devices: python3 tests/test_firewall.py"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_openwrt  # noqa: E402

from nclib import uci  # noqa: E402
from nclib.lines import Line, read_line  # noqa: E402
from nclib.model import ConfigError  # noqa: E402


class Common(test_openwrt.Case):
    """What the tests here need."""

    def write(self, file, text):
        """Write a whole file and read it."""
        with open(self.config.path(file), "w", encoding="utf-8") as out:
            out.write(text)

        self.config.load()

    def keys(self, kind, device="gw"):
        """Return the names of the lines that a device gets."""
        return [line.key for line in self.config.of_kind(kind, device)]

    def put_line(self, text):
        """Add a line to the firewall, its group is part of the name."""
        group, _, rest = text.rpartition("]/")
        self.config.put(read_line("firewall.conf", rest, "test", group.lstrip("[")))


class Files(Common):
    """Groups of rules and names for addresses, as the files have them."""

    def test_groups(self):
        self.write("firewall.conf", """# About it
gw/rule/ssh do=accept from=lan to=router proto=tcp port=22

[servers]
rule/ssh    do=drop from=any to=router proto=tcp port=22
rule/web    do=accept from=any to=router proto=tcp port=80  The web

# This one is for the next group
[base]
rule/ping   do=accept from=any to=router proto=icmp icmp=echo-request
""")
        self.assertEqual(self.keys("rule"), ["gw/rule/ssh"])
        self.config.put_fw("gw", ["servers", "base"])

        # Its own line takes the place of that of the group
        self.assertEqual(self.keys("rule"), ["gw/rule/ssh", "[servers]/rule/web", "[base]/rule/ping"])
        self.put_line("[servers]/rule/dns do=accept from=any to=router port=53")
        self.put_line("gw/rule/ntp do=accept from=lan to=router proto=udp port=123")
        self.assertEqual(self.keys("rule"), ["gw/rule/ssh", "gw/rule/ntp", "[servers]/rule/web", "[servers]/rule/dns", "[base]/rule/ping"])
        lines = self.config.lines("firewall.conf")
        self.assertEqual(lines[lines.index("[base]") - 1], "# This one is for the next group")
        web, dns = self.config.of_kind("rule", "gw")[2:4]
        self.config.swap(web, dns)
        self.assertEqual(self.keys("rule")[2:4], ["[servers]/rule/dns", "[servers]/rule/web"])

        with self.assertRaisesRegex(ConfigError, "come before"):
            self.config.swap(self.config.of_kind("rule", "gw")[0], dns)

        self.config.drop(dns)
        self.assertEqual(self.keys("rule")[2:], ["[servers]/rule/web", "[base]/rule/ping"])
        self.config.put_fw("gw", ["base", "new"])
        self.assertEqual(self.config.fw_groups, ["servers", "base", "new"])
        self.assertEqual(self.keys("rule")[2:], ["[base]/rule/ping"])
        self.assertIn("[new]", self.config.lines("firewall.conf"))

    def test_what_is_not_there(self):
        with self.assertRaisesRegex(ConfigError, r"there is no \[servers\]"):
            self.config.put_switch("gw", self.router.address, {"type": "openwrt", "fw": "servers"})

        with self.assertRaisesRegex(ConfigError, "no @admins"):
            self.put_line("gw/rule/ssh do=accept from=lan to=router src=@admins")

        self.put("addresses.conf", "admins is=10.0.20.5,10.0.99.0/24  Who may do everything")
        self.config.put_switch("ap", "10.0.20.2", {"type": "openwrt"})
        self.put_line("gw/rule/ssh do=accept from=lan to=router src=@admins,!@ap")
        self.assertEqual(self.config.addresses("ap", ""), ["10.0.20.2"])

        with self.assertRaisesRegex(ConfigError, "no @admins"):
            self.config.drop(self.config.lines_of["addresses.conf"]["admins"])

        self.assertIn("admins", self.config.lines_of["addresses.conf"])

    def test_bad_lines(self):
        for text, wrong in (
            ("gw/rule/x do=accept from=any,lan to=router", "alone"),
            ("gw/zone/any input=accept output=accept forward=accept", "is not called any"),
            ("gw/nat/x do=snat to=wan", "needs address="),
            ("gw/nat/x do=keep to=wan address=10.0.0.1", "only do=snat"),
            ("gw/nat/x do=keep to=any", "to= is a zone"),
            ("gw/nat/x do=keep to=wan port=80", "proto=tcp"),
            ("gw/mark/x set=9999999999 from=lan", "32 bits"),
            ("gw/mark/x set=abc from=lan", "a number like"),
            ("gw/mark/x set=1 from=lan to=any", "a zone, or empty"),
            ("gw/mark/x set=1 from=lan cgroup=vpn", "from=router"),
            ("gw/redirect/x from=wan host=10.0.0.0/8", "an address like"),
            ("gw/redirect/x from=wan host=10.0.0.5 toport=80,443", "one port"),
            ("gw/zone/x interfaces=eth*0 input=accept output=accept forward=accept", "at the end"),
        ):
            with self.subTest(text), self.assertRaisesRegex(ConfigError, wrong):
                read_line("firewall.conf", text, "test")


class OnOpenWrt(Common):
    """The firewall as the sections of OpenWrt."""

    def rules(self, kind="rule"):
        """Return what a device has of a kind, those of netconfig only."""
        state = self.work.refresh("gw")
        owned = {name for one in uci.sections(state, "netconfig") for name in one.words("section")}
        return [one.options for one in uci.sections(state, "firewall", kind) if f"firewall.{one.name}" in owned]

    def names(self, kind="rule"):
        """Return their names."""
        return [one["name"] for one in self.rules(kind)]

    def test_first_rule_decides(self):
        """A drop of one zone above an accept of all has to stay above."""
        self.put_line("gw/rule/no-guest do=drop from=guest to=router proto=tcp port=22")
        self.put_line("gw/zone/guest input=accept output=accept forward=reject")
        self.put_line("gw/rule/ssh do=accept from=any to=router proto=tcp port=22")
        self.put_line("gw/rule/web do=accept from=any to=router proto=tcp port=80")
        self.apply()
        self.assertEqual(self.names(), ["no-guest", "ssh (lan)", "ssh (wan)", "ssh (guest)", "web"])
        self.assertEqual([one.get("src") for one in self.rules()], ["guest", "lan", "wan", "guest", "*"])
        self.assertEqual(self.texts(), [])

        # An import knows what they were made of
        self.work.import_switch("gw", "")
        self.assertEqual([key for key in self.keys("rule") if "ssh" in key], ["gw/rule/ssh"])

        # What came last into the file was first on the device
        self.assertEqual(self.texts(), ["the order of the rules of the firewall"])
        self.apply()
        self.assertEqual(self.texts(), [])

        # Without the drop one is enough again
        self.config.drop(self.config.lines_of["firewall.conf"]["gw/rule/no-guest"])
        self.apply()
        self.assertEqual([name for name in self.names() if "ssh" in name], ["ssh"])
        self.assertEqual(self.texts(), [])

    def test_order_of_all_and_one(self):
        """For all zones above one zone is what the device does by itself."""
        self.put_line("gw/rule/ssh do=accept from=any to=router proto=tcp port=22")
        self.put_line("gw/rule/no-lan do=drop from=lan to=router proto=tcp port=22")
        self.apply()
        self.assertEqual(self.names(), ["ssh", "no-lan"])
        ssh, drop = (self.config.lines_of["firewall.conf"][f"gw/rule/{name}"] for name in ("ssh", "no-lan"))
        self.config.swap(ssh, drop)
        self.apply()
        self.assertEqual(self.names(), ["no-lan", "ssh (lan)", "ssh (wan)"])
        self.assertEqual(self.texts(), [])

    def test_many_zones_and_names(self):
        self.put("addresses.conf", "admins is=10.0.20.5,2001:db8::5")
        self.put("addresses.conf", "v4 is=10.0.30.0/24")
        self.put_line("gw/rule/a do=accept from=lan,wan to=router src=@admins mark=!0x1 log=yes")
        self.put_line("gw/rule/b do=accept from=lan to=wan src=@admins dst=@v4 log=\"seen: \"")
        self.apply()
        one, two, three = self.rules()
        self.assertEqual((one["name"], two["name"], three["name"]), ("a (lan)", "a (wan)", "b"))
        self.assertEqual((one["src_ip"], one["mark"], one["log"]), (["10.0.20.5", "2001:db8::5"], "!0x1", "1"))

        # Only what goes with an IPv4 address of the other side is left
        self.assertEqual((three["src_ip"], three["dest_ip"], three["log"]), ("10.0.20.5", "10.0.30.0/24", "seen: "))
        self.assertEqual(self.texts(), [])
        self.put("addresses.conf", "v6 is=2001:db8:1::/64")
        self.put_line("gw/rule/c do=accept from=lan to=wan src=@v4 dst=@v6")
        self.assertIn("not all of the same IP version", self.plan().errors[0])

    def test_nat(self):
        self.put_line("gw/nat/keep do=keep to=wan src=10.0.20.0/24 dst=10.0.60.0/24,10.0.70.0/24")
        self.put_line("gw/nat/fixed do=snat to=wan src=10.0.20.9 address=198.51.100.9 proto=tcp port=25")
        self.put_line("gw/redirect/web from=wan proto=tcp port=80,443 to=lan host=10.0.20.5")
        self.put_line("gw/redirect/all from=any proto=tcp port=8080 to=lan host=10.0.20.6")
        self.apply()
        keep, more, fixed = self.rules("nat")
        self.assertEqual((keep["name"], keep["target"], keep["src"], keep["dest_ip"], keep["proto"]), ("keep", "ACCEPT", "wan", "10.0.60.0/24", "all"))
        self.assertEqual((more["name"], more["dest_ip"]), ("keep (2)", "10.0.70.0/24"))
        self.assertEqual((fixed["target"], fixed["snat_ip"], fixed["dest_port"]), ("SNAT", "198.51.100.9", "25"))

        # One port each, and one zone each: OpenWrt takes no more here
        self.assertEqual([(one["name"], one["src"], one["src_dport"]) for one in self.rules("redirect")], [("web", "wan", "80"), ("web (2)", "wan", "443"), ("all (lan)", "lan", "8080"), ("all (wan)", "wan", "8080")])
        self.assertEqual(self.texts(), [])
        self.comes_back("nat", "redirect")

    def comes_back(self, *kinds):
        """Forget the lines, and take them from the device again."""
        before = {kind: [line for line in self.config.of_kind(kind, "gw") if line.name not in ("keep", "web", "all", "vpn")] for kind in kinds}

        # Nobody knows any more that netconfig made them
        for line in self.config.of_kind("nat") + self.config.of_kind("redirect") + self.config.of_kind("mark"):
            self.config.drop(line)

        self.router.write("etc/config/netconfig", "")
        self.assertEqual(self.work.import_switch("gw", ""), [])

        for kind, lines in before.items():
            for line in lines:
                self.assertEqual(self.config.lines_of["firewall.conf"][line.key].options, line.options)

        self.assertLessEqual(set(self.texts()), {"the order of the rules of the firewall"})

    def test_marks(self):
        self.put_line("gw/mark/vpn set=0x10/0xff from=any src=10.0.20.0/24")
        self.put_line("gw/mark/mail set=11 from=router proto=tcp port=25")
        self.put_line("gw/mark/later set=12 from=lan to=wan mark=0x10/0xff")
        self.put_line("gw/rule/mail do=accept from=router to=wan proto=tcp port=25 mark=11")
        self.apply()
        found = {one["name"]: one for one in self.rules()}
        self.assertEqual((found["vpn (lan)"]["target"], found["vpn (lan)"]["src"], found["vpn (lan)"]["dest"], found["vpn (lan)"]["set_mark"]), ("MARK", "lan", "*", "0x10/0xff"))
        self.assertNotIn("dest", [one for one in self.rules() if one["name"] == "mail" and one["target"] == "MARK"][0])
        self.assertEqual((found["later"]["src"], found["later"]["dest"], found["later"]["proto"]), ("lan", "wan", "all"))
        self.assertEqual(self.names().count("mail"), 2)
        self.assertEqual(self.texts(), [])
        self.put_line("gw/mark/user set=1 from=router user=vpn")
        self.assertIn("for Linux hosts", self.plan().errors[0])
        self.config.drop(self.config.lines_of["firewall.conf"]["gw/mark/user"])
        self.comes_back("mark")

    def test_interfaces(self):
        self.put_line("gw/zone/vpn interfaces=wg*,tun0 input=accept output=accept forward=reject")
        self.apply()
        zone = next(one for one in self.rules("zone") if one["name"] == "vpn")
        self.assertEqual(zone["device"], ["wg+", "tun0"])
        self.assertEqual(self.texts(), [])
        self.config.put(Line("zone", "gw/zone/vpn", {"interfaces": "*", "input": "accept", "output": "accept", "forward": "reject"}))
        self.assertIn("for Linux hosts", self.plan().errors[0])


if __name__ == "__main__":
    unittest.main()
