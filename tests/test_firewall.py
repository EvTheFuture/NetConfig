#!/usr/bin/env python3
"""Tests of the firewall of all devices: python3 tests/test_firewall.py"""

import os
import shutil
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_openwrt  # noqa: E402
from fake_linux import FakeLinux  # noqa: E402

from nclib import uci  # noqa: E402
from nclib.drivers.linux import Linux, hardware_of, release_of  # noqa: E402
from nclib.drivers.openwrt import OpenWrt  # noqa: E402
from nclib.firewall import clock_facts  # noqa: E402
from nclib.lines import Line, read_line  # noqa: E402
from nclib.model import ConfigError, SwitchError  # noqa: E402
from nclib.nft import chains_that_drop  # noqa: E402
from nclib.times import DAY, WEEK, pieces, read_item, rest, text_of, week_of  # noqa: E402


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
            ("gw/redirect/x from=wan host=10.0.0.0/8", "an IP address"),
            ("gw/redirect/x from=wan host=10.0.0.5 toport=80,443", "one port"),
            ("gw/zone/x interfaces=eth*0 input=accept output=accept forward=accept", "at the end"),
        ):
            with self.subTest(text), self.assertRaisesRegex(ConfigError, wrong):
                read_line("firewall.conf", text, "test")


    def test_names_in_names(self):
        self.config.put_switch("ap", "10.0.20.2", {"type": "openwrt"})
        self.put("addresses.conf", "servers is=10.0.20.10,@ap")
        self.put("addresses.conf", "all is=10.0.99.0/24,@servers,10.0.20.10")
        self.assertEqual(self.config.addresses("all", ""), ["10.0.99.0/24", "10.0.20.10", "10.0.20.2"])

        with self.assertRaisesRegex(ConfigError, "@servers has itself in it, by @servers and @all"):
            self.put("addresses.conf", "servers is=10.0.20.10,@all")

        # Nothing is written of what is refused
        self.assertEqual(self.config.addresses("servers", ""), ["10.0.20.10", "10.0.20.2"])

        with self.assertRaisesRegex(ConfigError, "no @web, in services.conf$"):
            self.put("services.conf", "base is=udp/53,@web")

        self.put("services.conf", "web is=tcp/80,tcp/443")
        self.put("services.conf", "base is=udp/53,@web")
        self.put("times.conf", "work is=mon-fri/08:00-17:00")
        self.put_line("gw/rule/x do=accept from=lan to=router src=!@all service=@base time=!@work")

        for file, name in (("services.conf", "base"), ("services.conf", "web"), ("times.conf", "work"), ("addresses.conf", "all")):
            with self.assertRaisesRegex(ConfigError, f"no @{name}"):
                self.config.drop(self.config.lines_of[file][name])

    def test_bad_names(self):
        for file, text, wrong in (
            ("services.conf", "x is=80", "services like"),
            ("services.conf", "x is=tcp/http", "services like"),
            ("services.conf", "x is=tcp/!80", "services like"),
            ("services.conf", "x is=esp/1", "services like"),
            ("services.conf", "x is=any", "services like"),
            ("services.conf", "x is=!@web", "services like"),
            ("times.conf", "x is=mon-fri/8-17", "times like"),
            ("times.conf", "x is=mon-fri/08:00-25:00", "times like"),
            ("times.conf", "x is=08:00-08:00", "times like"),
            ("times.conf", "x is=foo", "times like"),
            ("addresses.conf", "x is=@", "a name is like"),
            ("firewall.conf", "gw/rule/x do=accept from=lan to=router service=tcp/80 port=80", "go without it"),
            ("firewall.conf", "gw/rule/x do=accept from=lan to=router cut=yes", "goes with time="),
        ):
            with self.subTest(text), self.assertRaisesRegex(ConfigError, wrong):
                read_line(file, text, "test")

        with self.assertRaisesRegex(ConfigError, "nothing is left of the week"):
            self.put_line("gw/rule/x do=accept from=lan to=router time=mon,!mon-fri")


class Times(unittest.TestCase):
    """Times of the week."""

    def test_words(self):
        for text, same in (
            ("mon-fri/08:00-17:00", None), ("22:00-06:00", None), ("sat-sun", None), ("00:00-24:00", "mon-sun"),
            ("fri/22:00-06:00", "fri/22:00-24:00,sat/00:00-06:00"), ("sun/22:00-06:00", "mon/00:00-06:00,sun/22:00-24:00"),
            ("!mon-fri", "sat-sun"), ("mon-fri,!wed/12:00-13:00", "mon-tue,wed/00:00-12:00,wed/13:00-24:00,thu-fri"), ("sat-mon", "mon,sat-sun"),
        ):
            with self.subTest(text):
                spans = week_of(text.split(","))
                self.assertEqual(week_of(text_of(spans).split(",")), spans)
                self.assertEqual(rest(rest(spans)), spans)

                if same or "!" not in text:
                    self.assertEqual(sorted(text_of(spans).split(",")), sorted((same or text).split(",")))

        for text in ("mon/", "/08:00-09:00", "08:00", "mon-", "24:00-01:00", "08:60-09:00", "", "mon08:00-09:00"):
            with self.subTest(text), self.assertRaises(ValueError):
                read_item(text)

    def test_days_of_another_clock(self):
        """Whatever the days of the kernel are, it is the same time."""
        spans = week_of(["mon-fri/00:30-08:00", "sat/22:00-03:00", "sun/12:00-24:00"])

        for shift in (0, 60, 420, -300):
            found = pieces(spans, shift)

            for minute in range(0, WEEK, 15):
                day, hour = (minute - shift) // DAY % 7, minute % DAY
                holds = any((not days or day in days) and (start <= hour < end if start < end else hour >= start or hour < end) for days, start, end in found)
                self.assertEqual(holds, any(start <= minute < end for start, end in spans), (shift, minute))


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

    def test_services_and_times(self):
        self.put("services.conf", "web is=tcp/80,tcp/443,udp/443")
        self.put("services.conf", "base is=@web,udp/53,icmp/echo-request,esp")
        self.put("times.conf", "nights is=sun-thu/22:00-06:00")
        self.put_line("gw/rule/kids do=drop from=lan to=wan service=@web time=@nights")
        self.put_line("gw/rule/base do=accept from=lan to=router service=@base")
        self.put_line("gw/rule/late do=drop from=lan,wan to=router proto=tcp port=22 time=22:00-06:00")
        self.put_line("gw/redirect/web from=wan service=@web to=lan host=10.0.20.5 time=mon-fri/08:00-17:00")
        self.put_line("gw/mark/vpn set=1 from=lan service=tcp/22 time=sat")
        self.apply()
        found = {one["name"]: one for one in self.rules()}
        self.assertEqual([name for name in found if "kids" in name], ["kids", "kids (2)", "kids (3)", "kids (4)"])
        self.assertEqual([(found[name]["proto"], found[name]["dest_port"], found[name]["weekdays"], found[name]["start_time"], found[name]["stop_time"]) for name in ("kids", "kids (2)", "kids (3)")], [
            ("tcp", ["80", "443"], "Mon Tue Wed Thu Fri", "00:00:00", "06:00:00"),
            ("tcp", ["80", "443"], "Mon Tue Wed Thu Sun", "22:00:00", "23:59:59"),
            ("udp", "443", "Mon Tue Wed Thu Fri", "00:00:00", "06:00:00"),
        ])
        self.assertEqual([one.get("icmp_type") for name, one in found.items() if "base" in name and one["proto"] == "icmp"], ["echo-request"])
        self.assertEqual((found["late (lan)"]["start_time"], found["late (lan)"]["stop_time"], found["late (lan)"].get("weekdays")), ("22:00:00", "06:00:00", None))
        self.assertEqual((found["vpn"]["weekdays"], found["vpn"].get("start_time")), ("Sat", None))
        self.assertEqual([(one["proto"], one["src_dport"], one["start_time"]) for one in self.rules("redirect")], [("tcp", "80", "08:00:00"), ("tcp", "443", "08:00:00"), ("udp", "443", "08:00:00")])
        self.assertEqual(self.texts(), [])

        # One name changes all that use it
        self.put("times.conf", "nights is=21:00-06:00")
        self.assertTrue(any("kids" in text and "start_time" in text for text in self.texts()))
        self.apply()
        self.assertEqual([name for name in self.names() if "kids" in name], ["kids", "kids (2)"])
        self.assertEqual(self.texts(), [])

    def test_times_come_back(self):
        """What LuCI made is understood, also in its own way of writing."""
        for name, options, time_ in (
            ("a", "option start_time '8:00'\n\toption stop_time '17:00:00'\n\toption weekdays 'Mon Tue Wed'", "mon-wed/08:00-17:00"),
            ("b", "option start_time '22:00:00'\n\toption stop_time '06:00:00'\n\tlist weekdays 'fri'", "fri/00:00-06:00,fri/22:00-24:00"),
            ("c", "option weekdays '!sat sun'", "mon-fri"),
            ("d", "option start_time '18:00:00'", "18:00-24:00"),
        ):
            self.router.write("etc/config/firewall", self.router.read("etc/config/firewall") + f"\nconfig rule\n\toption name '{name}'\n\toption src 'lan'\n\toption target 'DROP'\n\t{options}\n")
            self.work.refresh("gw")
            self.work.import_switch("gw", "")
            self.assertEqual(self.config.lines_of["firewall.conf"][f"gw/rule/{name}"]["time"], time_)

        # Without an end nftables takes the one of UTC, so it gets one
        self.assertEqual([text for text in self.texts() if "_time" in text or "weekdays" in text], ["rule d: stop_time - to 23:59:59"])

        for options in ("option start_time '08:00:30'", "option utc_time '1'\n\toption start_time '08:00'", "option start_date '2027-01-01'"):
            self.router.write("etc/config/firewall", self.router.read("etc/config/firewall") + f"\nconfig rule\n\toption name 'odd'\n\toption src 'lan'\n\toption target 'DROP'\n\t{options}\n")
            self.work.refresh("gw")
            self.assertTrue(any("odd" in text for text in self.work.there("gw").odd))

    def test_clock(self):
        self.put_line("gw/rule/late do=drop from=lan to=wan proto=tcp time=22:00-06:00 cut=yes")
        self.apply()
        facts = self.work.states["gw"].facts
        self.assertEqual([text for text in self.work.plan("gw").warnings if "clock" in text or "time zone" in text], [])
        self.assertTrue(any("cut= is for Linux" in text for text in self.work.plan("gw").warnings))
        facts["clock"] = {"wrong": -90000, "zone": time.localtime().tm_gmtoff // 60 + 60}
        self.assertTrue(any("1 d 1 h behind" in text for text in self.work.plan("gw").warnings))
        self.assertTrue(any("its time zone is" in text for text in self.work.plan("gw").warnings))
        line = '\t\tmeta l4proto tcp meta hour "{}"-"{}" counter jump drop_to_wan comment "!fw4: late"'
        facts["hours"] = OpenWrt.hours(line.format("22:00", "06:00"))
        self.assertFalse(any("was changed since" in text for text in self.work.plan("gw").warnings))
        facts["hours"] = OpenWrt.hours(line.format("23:00", "07:00"))
        self.assertTrue(any("was changed since" in text for text in self.work.plan("gw").warnings))
        self.assertEqual((clock_facts("1000 -0330", 990), clock_facts("", 0)), ({"wrong": 10, "zone": -210}, {}))

    def test_interfaces(self):
        self.put_line("gw/zone/vpn interfaces=wg*,tun0 input=accept output=accept forward=reject")
        self.apply()
        zone = next(one for one in self.rules("zone") if one["name"] == "vpn")
        self.assertEqual(zone["device"], ["wg+", "tun0"])
        self.assertEqual(self.texts(), [])
        self.config.put(Line("zone", "gw/zone/vpn", {"interfaces": "*", "input": "accept", "output": "accept", "forward": "reject"}))
        self.assertIn("for Linux hosts", self.plan().errors[0])

    def test_only_for_linux(self):
        self.put_line("gw/zone/lan networks=lan input=accept output=accept forward=accept")
        self.put_line("gw/rule/x do=drop from=lan to=router cast=multicast")
        self.assertRegex(self.plan("gw").errors[0], "for Linux hosts")

        with self.assertRaisesRegex(ConfigError, "one of new, invalid"):
            self.put_line("gw/rule/x do=drop from=lan to=router state=old")


class LinuxCase(Common):
    """What the tests of a Linux host need."""

    def setUp(self):
        super().setUp()
        self.host = FakeLinux("vm")
        self.addCleanup(self.host.close)
        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, "fake_linux.py")
        self.config.put_switch("vm", self.host.address, {"type": "linux"})
        times = (Linux.settle_s, Linux.undo_s)
        self.addCleanup(lambda: (setattr(Linux, "settle_s", times[0]), setattr(Linux, "undo_s", times[1])))
        Linux.settle_s, Linux.undo_s = 0, 30

    def text(self):
        """Return the file that the host would get, without its head."""
        plan = self.plan("vm")
        self.assertEqual(plan.errors, [])
        self.takes(plan.text)
        return "\n".join(line.strip() for line in plan.text.splitlines() if not line.startswith("#"))

    def takes(self, text):
        """Let the real nft look at it, where there is one."""
        if shutil.which("nft") and shutil.which("unshare") and not subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True, check=False).returncode:
            done = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True, check=False)
            self.assertEqual((done.returncode, done.stderr), (0, ""))


class OnLinux(LinuxCase):
    """The same lines as a table of nftables."""

    def zones(self):
        """Give the host two zones."""
        self.put_line("vm/zone/lan interfaces=eth0,wg* input=accept output=accept forward=accept")
        self.put_line("vm/zone/wan interfaces=* input=drop output=accept forward=drop masq=yes mss=yes")

    def test_nothing(self):
        state = self.work.refresh("vm")
        self.assertEqual((state.model, state.firmware, state.hostname, state.saved), ("Alpine", "3.25.0", "vm", True))
        self.assertEqual(self.texts("vm"), [])

    def test_what_a_host_is(self):
        for text, its in (
            ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\n', ("Debian", "13")),
            ('NAME="Debian GNU/Linux"\nVERSION_CODENAME=forky\n', ("Debian", "forky")),
            ('NAME="Ubuntu"\nVERSION_ID="26.04"\n', ("Ubuntu", "26.04")),
            ("NAME='Arch Linux'\nBUILD_ID=rolling\n", ("Arch", "rolling")),
            ('NAME="Linux Mint"\nVERSION_ID="23"\n', ("Linux Mint", "23")),
            ("ID=small\n", ("small", "")),
            ("", ("Linux", "")),
        ):
            with self.subTest(text=text):
                self.assertEqual(release_of(text), its)

    def test_names_that_say_nothing(self):
        for text in ("System Product Name\nBOARD X1\n", "To Be Filled By O.E.M.\nBOARD X1", "Default string\n BOARD X1 \n", "All Series\nBOARD X1", "BOARD X1\nother"):
            with self.subTest(text=text):
                self.assertEqual(hardware_of(text), "BOARD X1")

        self.assertEqual((hardware_of("System Product Name\nNot Specified\n"), hardware_of("")), ("", ""))

    def test_deploy_save_and_remove(self):
        self.zones()
        self.put_line("vm/rule/ssh do=accept from=any to=router proto=tcp port=22")
        self.assertEqual(self.texts("vm")[2], "rule ssh: new, do accept, from any, to router, proto tcp, port 22")
        self.apply("vm")
        self.assertIn("table inet netconfig {", self.host.read("nft"))
        self.assertEqual(self.host.read("etc/netconfig.d/firewall.nft"), "")
        self.assertEqual(self.work.saved("vm"), (False, ["firewall"]))
        self.assertEqual(self.texts("vm"), [])
        self.work.save("vm")
        self.assertEqual(self.host.read("etc/netconfig.d/firewall.nft"), self.host.read("run/netconfig/firewall.nft"))
        self.assertTrue(os.path.exists(self.host.path("etc/runlevels/boot/netconfig-fw")))
        self.assertTrue(os.access(self.host.path("etc/init.d/netconfig-fw"), os.X_OK))
        self.assertEqual(self.work.refresh("vm").saved, True)

        # The scripts of the service are at least good for a shell
        for path in ("etc/init.d/netconfig-fw", "etc/netconfig.d/load"):
            self.assertEqual(subprocess.run(["sh", "-n", self.host.path(path)], check=False).returncode, 0)

        # After a restart the service loads it, and netconfig knows it again
        os.unlink(self.host.path("nft"))
        shutil.rmtree(self.host.path("run/netconfig"))
        self.assertEqual(len(self.texts("vm")), 3)
        environment = dict(os.environ, FAKE_ROOT=self.host.root, PATH=os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"])
        subprocess.run(["sh", self.host.path("etc/netconfig.d/load")], check=True, env=environment)
        self.assertEqual(self.texts("vm"), [])

        self.config.put(read_line("firewall.conf", "vm/rule/ssh do=accept from=lan to=router proto=tcp port=22,2222", "test"))
        self.assertEqual(self.texts("vm"), ["rule ssh: from any to lan, port 22 to 22,2222"])

        for line in list(self.config.lines_of["firewall.conf"].values()):
            self.config.drop(line)

        self.assertEqual(self.texts("vm"), ["zone lan: removed", "zone wan: removed", "rule ssh: removed"])
        self.apply("vm", save=True)
        self.assertEqual(self.host.read("nft"), "")
        self.assertFalse(os.path.exists(self.host.path("etc/netconfig.d/firewall.nft")))
        self.assertFalse(os.path.exists(self.host.path("etc/runlevels/boot/netconfig-fw")))

    def test_goes_back(self):
        """A rule that shuts netconfig out does not stay."""
        self.zones()
        self.apply("vm")
        before = self.host.read("nft"), self.host.read("run/netconfig/firewall.nft")
        Linux.undo_s = 3
        self.put_line("vm/rule/shut do=drop from=any to=router proto=tcp port=22")

        with self.assertRaisesRegex(SwitchError, "not reached|as it was before"):
            self.apply("vm")

        for _ in range(100):
            if os.path.exists(self.host.path("run/netconfig/try/undone")):
                break

            time.sleep(0.1)

        self.assertEqual((self.host.read("nft"), self.host.read("run/netconfig/firewall.nft")), before)

    def test_somebody_else(self):
        self.host.write("nft", "table ip other {\n\tchain x {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n")
        self.zones()
        plan = self.plan("vm")
        self.assertTrue(any("ip other (input)" in text for text in plan.warnings))
        self.apply("vm")
        self.assertIn("table ip other {", self.host.read("nft"))
        self.host.write("nft", self.host.read("nft").replace("masquerade", "accept"))
        self.assertEqual(self.texts("vm"), ["the table there was changed by somebody else: loaded again"])
        self.apply("vm")
        self.assertIn("masquerade", self.host.read("nft"))
        self.put_line("vm/mark/x set=1 from=router user=999.net".replace("999.net", "x"))
        self.put_line("vm/rule/x do=accept from=lan to=wan log=999.net")

        with self.assertRaisesRegex(SwitchError, "nftables does not take it: Error: it does not take that"):
            self.apply("vm")

    def test_import(self):
        self.zones()
        self.put("addresses.conf", "admins is=10.0.20.5")
        self.put_line("vm/rule/b do=accept from=lan to=router src=@admins  About it")
        self.put_line("vm/rule/a do=drop from=lan to=router log=\"no: \"")
        self.apply("vm")

        for line in list(self.config.lines_of["firewall.conf"].values()):
            self.config.drop(line)

        self.config.drop(self.config.lines_of["addresses.conf"]["admins"])
        self.assertEqual(self.work.import_switch("vm", ""), [])
        self.assertEqual(self.keys("rule", "vm"), ["vm/rule/b", "vm/rule/a"])
        self.assertEqual(self.texts("vm"), [])
        self.put("addresses.conf", "admins is=10.0.20.5,10.0.20.6")
        self.assertEqual(self.texts("vm"), ["@admins: 10.0.20.5 to 10.0.20.5,10.0.20.6"])

    def test_names_come_back(self):
        self.zones()
        self.put("addresses.conf", "servers is=10.0.20.10")
        self.put("addresses.conf", "all is=10.0.99.0/24,@servers")
        self.put("services.conf", "web is=tcp/80")
        self.put("services.conf", "base is=udp/53,@web")
        self.put("times.conf", "work is=mon-fri/08:00-17:00")
        self.put_line("vm/rule/x do=accept from=lan to=router src=@all service=@base time=@work")
        self.apply("vm")
        self.assertEqual(self.texts("vm"), [])
        kept = {file: dict(self.config.lines_of[file]) for file in ("addresses.conf", "services.conf", "times.conf")}

        for file in ("firewall/vm.conf", *kept):
            self.write(file, "")

        # One line alone has its names with it, and those in them
        self.work.import_router("vm", self.work.states["vm"], "vm/rule/x")
        self.assertEqual(self.keys("rule", "vm"), ["vm/rule/x"])
        self.assertEqual({file: self.config.lines_of[file] for file in kept}, kept)
        self.assertEqual(self.work.import_switch("vm", ""), [])
        self.assertEqual(self.texts("vm"), [])
        self.put("services.conf", "web is=tcp/80,tcp/443")
        self.assertEqual(self.texts("vm"), ["@web of the services: tcp/80 to tcp/80,tcp/443"])

    def test_services_and_times(self):
        self.zones()
        self.put("services.conf", "base is=tcp/80,tcp/443,udp/443,icmp/echo-request,esp")
        self.put_line("vm/rule/x do=accept from=lan to=router src=10.0.0.0/8 service=@base")
        self.put_line("vm/rule/work do=accept from=lan to=wan proto=tcp port=25 time=mon-fri/08:00-17:00")
        self.put_line("vm/rule/night do=drop from=lan to=wan proto=udp time=22:00-06:00")
        text = self.text()
        self.assertIn("ip saddr 10.0.0.0/8 meta l4proto 6 th dport { 80, 443 } counter accept", text)
        self.assertIn("ip saddr 10.0.0.0/8 meta l4proto 17 th dport 443 counter accept", text)
        self.assertIn("ip saddr 10.0.0.0/8 icmp type 8 counter accept", text)
        self.assertIn("ip saddr 10.0.0.0/8 meta l4proto 50 counter accept", text)
        self.assertIn('th dport 25 meta day { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday" } meta hour "08:00:00"-"16:59:59" counter accept', text)
        self.assertIn('meta l4proto 17 meta hour "22:00:00"-"05:59:59" counter drop', text)
        self.assertNotIn("again_", text)

    def test_days_of_the_kernel(self):
        """Its days may begin at midnight UTC, which is another moment."""
        self.zones()
        self.put_line("vm/rule/x do=drop from=lan to=wan proto=udp time=mon/00:00-06:00")
        self.work.refresh("vm")
        facts = self.work.states["vm"].facts
        facts["clock"] = {"wrong": 0, "zone": 120, "kernel": 120}
        self.assertIn('meta day "Monday" meta hour "00:00:00"-"05:59:59"', self.work.plan("vm").text)
        facts["clock"] = {"wrong": 0, "zone": 120, "kernel": 0}
        text = self.work.plan("vm").text
        self.assertIn('meta day "Sunday" meta hour "00:00:00"-"01:59:59"', text)
        self.assertIn('meta day "Monday" meta hour "02:00:00"-"05:59:59"', text)
        self.takes(text)

    def test_summer(self):
        """The hours are loaded in UTC, so they have to be loaded again."""
        self.zones()
        self.put_line("vm/rule/x do=drop from=lan to=wan proto=udp time=22:00-06:00")
        self.apply("vm")
        self.assertEqual(self.texts("vm"), [])
        self.work.states["vm"].facts["clock"]["zone"] += 60
        steps = [step.text for step in self.work.plan("vm").steps]
        self.assertEqual(len(steps), 1)
        self.assertRegex(steps[0], r"its clock went from UTC.* to UTC.*: the times are loaded again")

    def test_cut(self):
        self.zones()
        self.put_line("vm/rule/work do=accept from=lan to=wan proto=tcp time=08:00-17:00 cut=yes")
        self.put_line("vm/rule/night do=reject from=lan to=wan proto=udp time=22:00-06:00 cut=yes")
        self.put_line("vm/rule/out do=drop from=router to=wan proto=udp time=sat cut=yes")
        text = self.text()
        forward = text[text.index("chain forward {"):]
        forward = forward[:forward.index("}\n\n") if "}\n\n" in forward else None]

        # Outside of its time for what is let in, inside for what is not
        self.assertRegex(forward, r'ct state established ct direction original meta l4proto 6 meta hour "17:00:00"-"07:59:59" counter goto again_forward')
        self.assertRegex(forward, r'ct state established ct direction original meta l4proto 17 meta hour "22:00:00"-"05:59:59" counter goto again_forward')
        self.assertLess(forward.rindex("goto again_forward"), forward.index("ct state established,related"))
        self.assertIn('jump forward_lan', text[text.index("chain again_forward {"):text.index("chain input {")])
        self.assertIn('meta day "Saturday" counter goto again_output', text[text.index("chain output {"):])
        self.assertNotIn("again_input", text)

    def test_filter(self):
        self.zones()
        self.put_line("vm/zone/dmz interfaces=wg9 input=reject output=accept forward=reject")
        self.put_line("vm/rule/no do=drop from=dmz to=router")
        self.put_line("vm/rule/ssh do=accept from=any to=router proto=tcp port=22,20-23 src=10.0.0.0/8,2001:db8::/32 limit=5/min log=yes")
        self.put_line("vm/rule/ping do=accept from=wan to=router proto=icmp icmp=echo-request,3/4 family=ipv4")
        self.put_line("vm/rule/out do=reject from=router to=wan proto=tcp port=25")
        self.put_line("vm/forward/lan-wan from=lan to=wan")
        text = self.text()

        # wg9 is no part of wg*, and * is all that nobody else has
        self.assertIn('iifname "eth0" jump input_lan\niifname "wg*" iifname != "wg9" jump input_lan', text)
        self.assertIn('iifname != "eth0" iifname != "wg*" iifname != "wg9" jump input_wan', text)

        # In the chain of a zone the rules are in the order of the file
        dmz = text[text.index("chain input_dmz"):text.index("chain forward_dmz")]
        self.assertLess(dmz.index("rule/no"), dmz.index("rule/ssh"))
        self.assertIn('ip saddr 10.0.0.0/8 meta l4proto 6 th dport 20-23 limit rate 5/minute counter log prefix "ssh: " accept', dmz)
        self.assertIn('ip6 saddr 2001:db8::/32 meta l4proto 6', dmz)
        self.assertIn('icmp type 8 counter accept comment "rule/ping"\nicmp type 3 icmp code 4', text.replace("meta nfproto ipv4 ", ""))
        self.assertNotIn("icmpv6 type 128", text)
        self.assertIn('meta l4proto 6 th dport 25 counter jump refuse comment "rule/out"', text[text.index("chain output_wan"):])

    def test_nat_and_marks(self):
        self.zones()
        self.put_line("vm/redirect/web from=wan proto=tcp port=80 to=lan host=10.0.20.5 toport=8080")
        self.put_line("vm/redirect/all from=wan proto=any host=10.0.20.6 dst=198.51.100.8")
        self.put_line("vm/redirect/six from=wan proto=tcp port=80 host=2001:db8::5 toport=81")
        self.put_line("vm/redirect/dns from=router proto=udp port=53 host=10.0.20.53 mark=5")
        self.put_line("vm/nat/keep do=keep to=wan dst=10.0.0.0/8")
        self.put_line("vm/nat/fixed do=snat to=wan src=10.0.20.5 address=198.51.100.9")
        self.put_line("vm/mark/vpn set=0x10/0xff from=lan src=10.0.20.0/24")
        self.put_line("vm/mark/user set=11 from=router user=1000 proto=tcp port=443")
        self.put_line("vm/mark/old set=12 from=router cgroup=1048577")
        text = self.text()
        self.assertIn("th dport 80 fib daddr type local counter dnat ip to 10.0.20.5:8080", text)
        self.assertIn("ip daddr 198.51.100.8 counter dnat ip to 10.0.20.6 ", text)
        self.assertIn("dnat ip6 to [2001:db8::5]:81", text)
        self.assertIn("meta mark == 0x5 counter dnat ip to 10.0.20.53", text[text.index("chain dstnat_output"):])
        self.assertLess(text.index("nat/keep"), text.index("masquerade"))
        self.assertIn("counter snat ip to 198.51.100.9", text)
        self.assertIn("meta mark set meta mark & 0xffffff00 | 0x10", text[text.index("chain mark_prerouting"):])
        self.assertIn("meta skuid 1000 meta l4proto 6 th dport 443 counter meta mark set 0xb", text)
        self.assertIn("meta cgroup 1048577 counter meta mark set 0xc", text)
        self.assertIn("tcp option maxseg size set rt mtu", text)

    def test_wrong(self):
        self.put_line("vm/zone/lan networks=lan input=accept output=accept forward=accept")
        self.assertIn("needs interfaces=", self.plan("vm").errors[0])
        self.config.put(read_line("firewall.conf", "vm/zone/lan interfaces=eth0 input=accept output=accept forward=accept", "test"))
        self.put_line("vm/rule/x do=accept from=dmz to=router")
        self.assertIn("no zone dmz", self.plan("vm").errors[0])
        self.config.drop(self.config.lines_of["firewall.conf"]["vm/rule/x"])
        self.put_line("vm/zone/two interfaces=eth0 input=accept output=accept forward=accept")
        self.assertIn("eth0 is in the zone lan already", self.plan("vm").errors[0])
        self.host.write("uid", "1000")

        with self.assertRaisesRegex(SwitchError, "has to be root"):
            self.work.refresh("vm")

    def test_backup(self):
        self.zones()
        self.apply("vm")
        self.assertEqual(self.work.take_backups(["vm"], self.said.append), {})
        first = self.work.backups.list("vm")[0]
        name, data = self.work.backup_file(first)
        self.assertTrue(name.endswith(".nft"))
        self.assertIn(b"table inet netconfig {", data)
        self.put_line("vm/forward/lan-wan from=lan to=wan")
        self.apply("vm")
        self.assertTrue(any(line.startswith("+") and "forward/lan-wan" in line for line in self.work.compare_backups(first)))

    def test_others_that_drop(self):
        text = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump mine\n\t}\n\tchain mine {\n\t\ttcp dport 1 drop\n\t}\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\tcomment \"drop\"\n\t}\n}\n"
        self.assertEqual(chains_that_drop(text), ["ip filter (input)"])


if __name__ == "__main__":
    unittest.main()
