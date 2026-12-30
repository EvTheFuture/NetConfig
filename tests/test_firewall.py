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
from nclib.drivers.linux import Linux  # noqa: E402
from nclib.lines import Line, read_line  # noqa: E402
from nclib.model import ConfigError, SwitchError  # noqa: E402
from nclib.nft import chains_that_drop  # noqa: E402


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


class OnLinux(Common):
    """The same lines as a table of nftables."""

    def setUp(self):
        super().setUp()
        self.host = FakeLinux("vm")
        self.addCleanup(self.host.close)
        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, "fake_linux.py")
        self.config.put_switch("vm", self.host.address, {"type": "linux"})
        times = (Linux.settle_s, Linux.undo_s)
        self.addCleanup(lambda: (setattr(Linux, "settle_s", times[0]), setattr(Linux, "undo_s", times[1])))
        Linux.settle_s, Linux.undo_s = 0, 30

    def zones(self):
        """Give the host two zones."""
        self.put_line("vm/zone/lan interfaces=eth0,wg* input=accept output=accept forward=accept")
        self.put_line("vm/zone/wan interfaces=* input=drop output=accept forward=drop masq=yes mss=yes")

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

    def test_nothing(self):
        state = self.work.refresh("vm")
        self.assertEqual((state.firmware, state.hostname, state.saved), ("Alpine Linux v3.25", "vm", True))
        self.assertEqual(self.texts("vm"), [])

    def test_deploy_save_and_remove(self):
        self.zones()
        self.put_line("vm/rule/ssh do=accept from=any to=router proto=tcp port=22")
        self.assertEqual(self.texts("vm")[2], "rule ssh: new, do accept, from any, to router, proto tcp, port 22")
        self.apply("vm")
        self.assertIn("table inet netconfig {", self.host.read("nft"))
        self.assertEqual(self.host.read("etc/netconfig/firewall.nft"), "")
        self.assertEqual(self.work.saved("vm"), (False, ["firewall"]))
        self.assertEqual(self.texts("vm"), [])
        self.work.save("vm")
        self.assertEqual(self.host.read("etc/netconfig/firewall.nft"), self.host.read("run/netconfig/firewall.nft"))
        self.assertTrue(os.path.exists(self.host.path("etc/runlevels/boot/netconfig-fw")))
        self.assertTrue(os.access(self.host.path("etc/init.d/netconfig-fw"), os.X_OK))
        self.assertEqual(self.work.refresh("vm").saved, True)

        # The scripts of the service are at least good for a shell
        for path in ("etc/init.d/netconfig-fw", "etc/netconfig/load"):
            self.assertEqual(subprocess.run(["sh", "-n", self.host.path(path)], check=False).returncode, 0)

        # After a restart the service loads it, and netconfig knows it again
        os.unlink(self.host.path("nft"))
        shutil.rmtree(self.host.path("run/netconfig"))
        self.assertEqual(len(self.texts("vm")), 3)
        environment = dict(os.environ, FAKE_ROOT=self.host.root, PATH=os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"])
        subprocess.run(["sh", self.host.path("etc/netconfig/load")], check=True, env=environment)
        self.assertEqual(self.texts("vm"), [])

        self.config.put(read_line("firewall.conf", "vm/rule/ssh do=accept from=lan to=router proto=tcp port=22,2222", "test"))
        self.assertEqual(self.texts("vm"), ["rule ssh: from any to lan, port 22 to 22,2222"])

        for line in list(self.config.lines_of["firewall.conf"].values()):
            self.config.drop(line)

        self.assertEqual(self.texts("vm"), ["zone lan: removed", "zone wan: removed", "rule ssh: removed"])
        self.apply("vm", save=True)
        self.assertEqual(self.host.read("nft"), "")
        self.assertFalse(os.path.exists(self.host.path("etc/netconfig/firewall.nft")))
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
