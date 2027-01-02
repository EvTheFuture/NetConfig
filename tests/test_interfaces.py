#!/usr/bin/env python3
"""Tests of the interfaces, VLANs and bridges of Linux hosts.

Nothing here touches the network of this computer, all is a stand-in.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import test_lists  # noqa: E402
import test_openwrt  # noqa: E402
from fake_linux import FakeLinux  # noqa: E402
from nclib import view  # noqa: E402
from nclib.drivers.linux import Linux  # noqa: E402
from nclib.ifupdown import MAIN, Interfaces, Setup  # noqa: E402
from nclib.known import free_cards, suggest  # noqa: E402
from nclib.lines import KINDS, Line, read_line  # noqa: E402
from nclib.model import ConfigError, State, SwitchError  # noqa: E402
from nclib.net_linux import listed  # noqa: E402

FILE = """\
# Written by hand
auto lo
iface lo inet loopback
\tup /etc/firewall

auto eth0
iface eth0 inet static
\taddress 10.0.20.7/24
\tgateway 10.0.20.1
\t# The way to the lab
\tup ip route add 10.9.0.0/16 via 10.0.20.9

#auto br_out
iface br_out inet static
\tpre-up ip link set eth1 address 02:00:00:00:00:01
\taddress 0.0.0.0
\tnetmask 0.0.0.0
\tbridge-ports eth1
\tbridge-stp off
\tbridge-fd 0

auto wg0
iface wg0 inet static
\taddress 10.0.99.1
\tnetmask 255.255.255.0
\tpre-up wg-quick up $IFACE || exit 0
\tpost-down wg-quick down $IFACE || exit 0
"""


class TheFile(unittest.TestCase):
    """The file /etc/network/interfaces."""

    def text(self, change, file=FILE):
        """Return the main file after a change."""
        there = Interfaces({MAIN: file})
        change(there)
        return there.texts()[MAIN]

    def test_read(self):
        there = Interfaces({MAIN: FILE})
        self.assertEqual(there.texts(), {MAIN: FILE})
        self.assertEqual(there.names, ["lo", "eth0", "br_out", "wg0"])
        self.assertEqual(there.setup("eth0"), Setup(addresses=("10.0.20.7/24",), gateways=("10.0.20.1",)))
        self.assertEqual(there.setup("br_out"), Setup("bridge", ("eth1",)))
        self.assertEqual(there.setup("wg0").addresses, ("10.0.99.1/24",))
        self.assertEqual((there.starts("eth0"), there.starts("br_out")), (True, False))
        self.assertIsNone(there.setup("eth1"))

    def test_other_ways_to_write(self):
        text = "auto eth0 eth0.30\niface eth0\n\tuse dhcp\niface eth0.30\n\taddress 10.0.30.1/24\n\taddress fd00::1/64\niface v40 inet manual\n\tvlan-raw-device eth0\n\tvlan_id 40\niface br0 inet dhcp\n\tbridge_ports eth1 \\\n\t\teth2\n\tbridge_stp on\n"
        there = Interfaces({MAIN: text})
        self.assertEqual(there.texts()[MAIN], text)
        self.assertTrue(there.setup("eth0").dhcp)
        self.assertEqual(there.setup("eth0.30"), Setup("vlan", (), "eth0", 30, ("10.0.30.1/24", "fd00::1/64")))
        self.assertEqual(there.setup("v40"), Setup("vlan", (), "eth0", 40))
        self.assertEqual(there.setup("br0"), Setup("bridge", ("eth1", "eth2"), dhcp=True, stp=True))
        self.assertEqual(Interfaces({MAIN: "iface br0 inet manual\n\tbridge_ports all\n"}).odd("br0"), "bridge_ports all")
        self.assertEqual(Interfaces({MAIN: "iface dsl inet ppp\n\tprovider x\n"}).odd("dsl"), "inet ppp")

    def test_nothing_is_touched(self):
        same = Setup(addresses=("10.0.20.7/24",), gateways=("10.0.20.1",))
        self.assertEqual(self.text(lambda there: there.put("eth0", same)), FILE)
        self.assertEqual(self.text(lambda there: there.put("br_out", Setup("bridge", ("eth1",)))), FILE)

    def test_only_the_ports(self):
        text = self.text(lambda there: there.put("br_out", Setup("bridge", ("eth1", "eth2"))))
        self.assertEqual(text, FILE.replace("bridge-ports eth1", "bridge-ports eth1 eth2"))

    def test_address(self):
        text = self.text(lambda there: there.put("eth0", Setup(addresses=("10.0.21.7/24", "10.0.22.7/24", "fd00::7/64"), gateways=("10.0.21.1", "fd00::1"), mtu="9000")))
        stanza = text[text.index("iface eth0"):text.index("#auto br_out")]
        self.assertEqual(stanza, """\
iface eth0 inet static
\tpre-up ip link set dev eth0 mtu 9000
\taddress 10.0.21.7
\tnetmask 255.255.255.0
\tgateway 10.0.21.1
\tup ip addr add 10.0.22.7/24 dev eth0
\t# The way to the lab
\tup ip route add 10.9.0.0/16 via 10.0.20.9

iface eth0 inet6 static
\taddress fd00::7
\tnetmask 64
\tgateway fd00::1

""")
        self.assertEqual(text.replace(stanza, ""), FILE[:FILE.index("iface eth0")] + FILE[FILE.index("#auto br_out"):])

    def test_what_is_written_is_read(self):
        """Every kind comes back as it was, and is not written a second time."""
        for one in (
            Setup(), Setup(dhcp=True), Setup(addresses=("fd00::7/64",)), Setup(dhcp=True, mtu="1400"), Setup("bridge", ("eth1", "eth0.30"), stp=True), Setup("bridge"),
            Setup("bridge", ("eth1",), addresses=("10.0.1.1/24", "10.0.2.1/24"), gateways=("10.0.1.2",), dns=("10.0.1.3", "10.0.1.4")), Setup("vlan", (), "eth0", 30), Setup("vlan", (), "eth0", 30, dhcp=True),
        ):
            for file in ("", FILE):
                there = Interfaces({MAIN: file})
                there.put("x1", one)
                self.assertEqual(there.setup("x1"), one)
                text = there.texts()[MAIN]
                self.assertTrue(text.startswith(file))
                self.assertTrue(there.starts("x1"))
                there = Interfaces({MAIN: text})
                there.put("x1", one)
                self.assertEqual(there.texts()[MAIN], text)
                there.remove("x1")
                self.assertEqual(there.texts()[MAIN], file)

    def test_order(self):
        """An interface comes after those that it is made of."""
        there = Interfaces({MAIN: "auto br0\niface br0 inet manual\n\tbridge_ports eth1\n"})
        there.put("eth0.30", Setup("vlan", (), "eth0", 30))
        there.put("br0", Setup("bridge", ("eth1", "eth0.30")))
        self.assertEqual(there.names, ["eth0.30", "br0"])
        self.assertTrue(there.starts("br0"))

    def test_more_files(self):
        files = {MAIN: "source /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n", "/etc/network/interfaces.d/a": "auto eth0\niface eth0 inet dhcp\n"}
        there = Interfaces(files)
        there.put("eth0", Setup())
        there.put("br0", Setup("bridge", ("eth0",), dhcp=True))
        after = there.texts()
        self.assertEqual(after["/etc/network/interfaces.d/a"], "auto eth0\niface eth0 inet manual\n\tup ip link set dev eth0 up\n")
        self.assertTrue(after[MAIN].startswith(files[MAIN] + "\nauto br0\niface br0 inet dhcp\n"))


class Case(test_openwrt.Case):
    """A host with two cards, and netconfig that knows it."""

    file = FILE

    def setUp(self):
        super().setUp()
        self.host = FakeLinux("vm")
        self.addCleanup(self.host.close)

        if self.file:
            self.host.write("etc/network/interfaces", self.file)
        else:
            os.remove(self.host.path("etc/network/interfaces"))

        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, "fake_linux.py")
        self.config.put_switch("vm", self.host.address, {"type": "linux"})
        times = (Linux.settle_s, Linux.undo_s)
        self.addCleanup(lambda: (setattr(Linux, "settle_s", times[0]), setattr(Linux, "undo_s", times[1])))
        Linux.settle_s, Linux.undo_s = 0, 30

    def lines(self, *texts):
        """Let the host have these lines and no others."""
        path = self.config.path("interfaces/vm.conf")
        os.makedirs(os.path.dirname(path), exist_ok=True)

        with open(path, "w", encoding="utf-8") as out:
            out.write("".join(f"{text}\n" for text in texts))

        self.config.load()

    def net(self):
        """Return what the host has as addresses, routes and masters."""
        with open(self.host.path("ip.json"), encoding="utf-8") as handle:
            data = json.load(handle)

        top = self.host.path("sys/class/net")
        masters = {name: os.path.basename(os.readlink(os.path.join(top, name, "master"))) for name in os.listdir(top) if os.path.islink(os.path.join(top, name, "master"))}
        return sorted(tuple(one) for one in data["addresses"] if one[0] not in ("lo", "docker0")), data["routes"], masters

    def undone(self):
        """Wait until the host has taken a change back."""
        for _ in range(100):
            if os.path.exists(self.host.path("run/netconfig/try/undone")):
                return

            time.sleep(0.1)

        self.fail("it was not taken back")


class OnAHost(Case):
    """Changes that the host makes, saves and takes back."""

    def test_import(self):
        self.host.write("sys/class/net/br_out/ifindex", "7")
        self.host.write("sys/class/net/br_out/flags", "0x1003")
        self.host.write("sys/class/net/br_out/uevent", "DEVTYPE=bridge\n")
        self.host.write("sys/class/net/br_out/bridge/stp_state", "0")
        os.symlink("../br_out", self.host.path("sys/class/net/eth1/master"))
        self.host.write("ip.json", json.dumps({"addresses": [["eth0", "10.0.20.7/24"]], "routes": ["default via 10.0.20.1 dev eth0"]}))
        odd = self.work.import_switch("vm", "")
        self.assertEqual(odd, [])
        lines = {line.name: line.options for line in self.config.of_kind("interface", "vm")}
        self.assertEqual(lines, {"br_out": {"type": "bridge", "ports": "eth1", "address": "none", "start": "no"}, "wg0": {"address": "10.0.99.1/24"}, "eth0": {"address": "10.0.20.7/24", "gateway": "10.0.20.1"}})
        plan = self.plan("vm")
        self.assertEqual(([step.text for step in plan.steps], plan.errors), ([], []))
        self.assertEqual(plan.warnings, [])

        # A line that does not say it only gets a hint
        self.config.put(read_line("interfaces.conf", "vm/br_out type=bridge ports=eth1 address=none", "test"))
        self.assertEqual(self.texts("vm"), [])
        self.assertTrue(any("br_out" in text and "no auto line" in text for text in self.plan("vm").warnings))

    def test_bridge_and_vlan(self):
        self.lines("eth0 address=none", "br0 type=bridge ports=eth0 address=10.0.20.7/24 gateway=10.0.20.1", "eth0.30 type=vlan parent=eth0 vlan=30 address=none", "br30 type=bridge ports=eth0.30 address=none stp=yes", "eth1 address=none")
        self.assertEqual(self.texts("vm"), [
            "eth0: address 10.0.20.7/24 to none, gateway 10.0.20.1 to none", "br0: new, bridge of eth0, address 10.0.20.7/24, gateway 10.0.20.1",
            "eth0.30: new, VLAN 30 on eth0, no address", "br30: new, bridge of eth0.30, with STP, no address", "eth1: address 198.51.100.7/24 to none",
        ])
        self.apply("vm")
        self.assertEqual(self.net(), ([("br0", "10.0.20.7/24")], ["default via 10.0.20.1 dev br0"], {"eth0": "br0", "eth0.30": "br30"}))
        self.assertEqual(self.host.read("sys/class/net/br30/bridge/stp_state").strip(), "1")
        self.assertEqual(self.texts("vm"), [])

        # Not before a save the file is another one
        self.assertEqual(self.host.read("etc/network/interfaces"), FILE)
        self.assertEqual(self.work.saved("vm"), (False, ["interfaces"]))
        self.work.save("vm")
        self.assertEqual(self.work.refresh("vm").saved, True)
        text = self.host.read("etc/network/interfaces")
        there = Interfaces({MAIN: text})
        self.assertEqual(there.names, ["lo", "eth0", "br_out", "wg0", "br0", "eth0.30", "br30", "eth1"])
        self.assertEqual(there.setup("br30"), Setup("bridge", ("eth0.30",), stp=True))
        self.assertIn(FILE[FILE.index("#auto br_out"):], text)
        self.assertEqual(self.host.read("etc/netconfig.d/before" + self.host.path("etc/network/interfaces")), FILE)
        self.assertEqual(self.texts("vm"), [])

        # What netconfig made goes with its line, and is made by nobody after that
        self.lines("eth0 address=10.0.20.7/24 gateway=10.0.20.1", "eth1 address=none")
        self.assertEqual(self.texts("vm"), ["eth0: address none to 10.0.20.7/24, gateway none to 10.0.20.1", "br0: removed", "eth0.30: removed", "br30: removed"])
        self.apply("vm", save=True)
        self.assertEqual(self.net(), ([("eth0", "10.0.20.7/24")], ["default via 10.0.20.1 dev eth0"], {}))
        self.assertEqual(Interfaces({MAIN: self.host.read("etc/network/interfaces")}).names, ["lo", "eth0", "br_out", "wg0", "eth1"])
        self.assertEqual(self.texts("vm"), [])

    def test_goes_back(self):
        self.work.refresh("vm")
        self.lines("br0 type=bridge ports=eth1 address=none", "eth1 address=none mtu=9500")

        with self.assertRaisesRegex(SwitchError, "mtu 9500.*Invalid argument.*as it was before"):
            self.apply("vm")

        self.undone()
        before = ([("eth0", "10.0.20.7/24"), ("eth1", "198.51.100.7/24")], ["default via 10.0.20.1 dev eth0"], {})
        self.assertEqual(self.net(), before)
        self.assertFalse(os.path.exists(self.host.path("sys/class/net/br0")))
        self.assertEqual(self.work.refresh("vm").saved, True)

        # The same when netconfig does not get there any more
        self.lines("eth0 address=none", "br0 type=bridge ports=eth0 address=10.0.20.7/24 gateway=10.0.20.1")
        self.config.put(read_line("firewall.conf", "vm/zone/lan interfaces=br0 input=accept output=accept forward=accept", "test"))
        self.config.put(read_line("firewall.conf", "vm/rule/shut do=drop from=any to=router proto=tcp port=22", "test"))
        Linux.undo_s = 2

        with self.assertRaisesRegex(SwitchError, "not reached|as it was before"):
            self.apply("vm")

        self.undone()
        self.assertEqual(self.net(), before)
        self.assertEqual(self.host.read("nft"), "")

    def test_changed_meanwhile(self):
        self.lines("eth1 address=none")
        self.apply("vm")
        self.host.write("etc/network/interfaces", FILE + "\n# Another one was here\n")

        with self.assertRaisesRegex(SwitchError, "changed there since the deploy.*NOT saved"):
            self.work.save("vm")

        self.assertIn("Another one", self.host.read("etc/network/interfaces"))

    def test_only_in_the_file(self):
        """The host runs as it should, but would start in another way."""
        self.lines("eth1 address=198.51.100.7/24")
        self.assertEqual(self.texts("vm"), ["eth1: it runs like that, but is not in /etc/network/interfaces: a save writes it there (save=no leaves the file as it is)"])
        self.apply("vm")
        self.assertEqual(self.work.saved("vm"), (False, ["interfaces"]))
        self.work.save("vm")
        self.assertEqual(Interfaces({MAIN: self.host.read("etc/network/interfaces")}).setup("eth1").addresses, ("198.51.100.7/24",))
        self.assertEqual((self.texts("vm"), self.work.saved("vm")), ([], (True, [])))

    def test_with_the_firewall(self):
        self.lines("br0 type=bridge ports= address=10.0.40.1/24".replace("ports= ", ""))
        self.config.put(read_line("firewall.conf", "vm/zone/lan interfaces=br0 input=accept output=accept forward=accept", "test"))
        plan = self.plan("vm")
        self.assertEqual([step.kind for step in plan.steps], ["net", "nft"])
        self.assertFalse(any("no interface br0" in text for text in plan.warnings))
        self.apply("vm", save=True)
        self.assertIn("br0", self.host.read("etc/netconfig.d/firewall.nft"))
        self.assertIn("iface br0 inet static", self.host.read("etc/network/interfaces"))

    def test_what_does_not_go(self):
        self.work.refresh("vm")

        for lines, wrong in (
            (["eth7 address=dhcp"], "no such interface"),
            (["br0 type=bridge ports=eth1 address=none"], "eth1 has an address .* does nothing in a bridge"),
            (["br0 type=bridge ports=eth7 address=none"], "no interface eth7"),
            (["br0 type=bridge ports=eth1 address=none", "br1 type=bridge ports=eth1 address=none", "eth1 address=none"], "eth1 is in br0 already"),
            (["docker0 address=none"], "needs type=bridge"),
            (["eth1 type=bridge address=none"], "another interface with this name"),
            (["eth0 address=none"], "netconfig reaches it at 10.0.20.7"),
            (["eth1 address=198.51.100.7/24 gateway=198.51.100.1"], "eth0 has the gateway"),
            (["eth1 address=none remove=yes"], "only a bridge, a VLAN or a dummy can be removed"),
            (["a type=vlan parent=b vlan=2 address=none", "b type=vlan parent=a vlan=3 address=none"], "go in a circle"),
        ):
            with self.subTest(lines=lines):
                self.work.states["vm"].facts["net"]["here"] = "10.0.20.7"
                self.lines(*lines)
                self.assertRegex(" | ".join(self.work.plan("vm").errors), wrong)

    def test_lists(self):
        self.work.refresh("vm")
        self.lines("br0 type=bridge ports=eth1 address=none")
        there = lambda _: []  # noqa: E731

        def known(line, key):
            """Return the values of the list for a field."""
            return [entry.split("  ")[0] for entry in suggest(self.work, "vm", line, KINDS["interface"].field(key), there)]

        new = Line("interface", "vm/x", {"type": "bridge"})
        self.assertEqual(known(new, "ports"), ["eth0", "eth1"])
        self.assertEqual(known(new, "parent"), ["br0", "eth0", "eth1"])
        self.assertEqual(known(new, "gateway")[0], "10.0.20.1")
        self.assertEqual(known(new, "address"), ["none", "dhcp", "other"])
        self.assertEqual([entry.split("  ")[0] for entry in free_cards(self.config, "vm", self.work.states["vm"], there)], ["eth0", "eth1"])

    def test_no_secrets_on_this_computer(self):
        key = "A" * 43 + "="
        self.host.write("etc/network/interfaces", FILE + f"\niface wlan0 inet dhcp\n\twpa-psk very secret\n\tup wg set wg0 peer {key}\n")
        state = self.work.refresh("vm")
        self.assertIn("very secret", str(state.facts))
        text = json.dumps(state.to_json())
        self.assertNotIn("very secret", text)
        self.assertNotIn(key, text)

        # What netconfig knows after a restart gives the same plan
        self.lines("eth1 address=none")
        old = self.work.plan("vm", State.from_json(json.loads(text)))
        self.assertEqual([step.text for step in old.steps], [step.text for step in self.work.plan("vm").steps])
        self.apply("vm", save=True)
        self.assertIn("wpa-psk very secret", self.host.read("etc/network/interfaces"))


MANY = """\
auto lo
iface lo inet loopback

#auto lan0
iface lan0_fixed inet static
\taddress 10.0.50.2
\tnetmask 255.255.255.0
#\tgateway 10.0.50.1
\tpre-up nameif $IFACE 02:00:00:00:00:01

iface eth0 inet dhcp
\tpre-up ifdown lan0_fixed 2>/dev/null || exit 0

iface usb0 inet dhcp

#auto wg0
iface wg0 inet static
\taddress 10.0.99.2
\tnetmask 255.255.255.0

\tpre-up  wg-quick up $IFACE || exit 0

\tpost-up ip route add default via 10.0.99.1 dev $IFACE table other || exit 0
\tpost-down wg-quick down $IFACE || exit 0

iface ap0 inet static
\taddress 10.0.51.1
\tnetmask 255.255.255.0

\tpre-up iw phy phy0 interface add ap0 type __ap
\tpost-up dnsmasq --interface=ap0 --dhcp-option=option:dns-server,10.0.51.1 || exit 0
\tpost-down iw dev ap0 del || exit 0

auto dum0
iface dum0 inet static
\taddress 10.0.100.1
\tnetmask 255.255.255.0

\tpre-up modprobe dummy
\tpre-up ip link add $IFACE type dummy || exit 0
\tpost-up ip rule add from 10.0.100.1 table other || exit 0

\tpre-down ip rule del from 10.0.100.1 table other || exit 0
\tpost-down ip link del $IFACE || exit 0

auto dum1
iface dum1 inet static
\taddress 10.0.101.1
\tnetmask 255.255.255.0
\tpre-up modprobe dummy
\tpre-up ip link add $IFACE type dummy || exit 0
\tpost-down ip link del $IFACE || exit 0
"""


class ManyKinds(Case):
    """Dummies, WireGuard, wireless cards, and what comes up by hand only."""

    file = MANY

    def setUp(self):
        super().setUp()

        for name, kind in (("dum0", ""), ("dum1", ""), ("wg0", "wireguard"), ("wlan0", "wlan")):
            self.host.card(name, 11, kind)

        # What tells a dummy is only there for one: the file does for the other
        self.host.write("sys/class/net/dum1/is_dummy", "")
        self.host.write("etc/wireguard/wg0.conf", "[Interface]\nPrivateKey = not to be seen\nAddress = 10.0.98.2/32, fd00::2/128\n")
        self.host.write("wg.json", json.dumps({"wg0": {"port": "", "private": "not to be seen", "peers": {}}}))
        self.host.write("proc/90/cmdline", "udhcpc\0-i\0eth0\0")
        self.host.write("ip.json", json.dumps({"addresses": [
            ["eth0", "10.0.20.7/24"], ["wg0", "10.0.99.2/24"], ["wg0", "10.0.98.2/32"], ["wg0", "fd00::2/128"], ["wlan0", "10.0.60.7/24"], ["dum0", "10.0.100.1/24"], ["dum1", "10.0.101.1/24"],
        ], "routes": []}))

    def file_now(self):
        """Return the file of the host."""
        return self.host.read("etc/network/interfaces")

    def change(self, name, **options):
        """Change options of a line, None takes one away."""
        line = next(line for line in self.config.of_kind("interface", "vm") if line.name == name)
        merged = {key: value for key, value in {**line.options, **options}.items() if value is not None}
        self.config.put(Line("interface", line.key, merged, line.text))

    def test_import(self):
        self.assertEqual(self.work.import_switch("vm", ""), [])
        lines = {line.name: (line.options, line.text) for line in self.config.of_kind("interface", "vm")}
        self.assertEqual(lines, {
            "dum0": ({"type": "dummy", "address": "10.0.100.1/24"}, ""),
            "dum1": ({"type": "dummy", "address": "10.0.101.1/24"}, ""),
            "eth0": ({"address": "dhcp", "start": "no"}, ""),
            "wlan0": ({"address": "other"}, "Wireless"),
            "lan0_fixed": ({"address": "10.0.50.2/24", "start": "no"}, ""),
            "usb0": ({"address": "dhcp", "start": "no"}, ""),
            "ap0": ({"address": "10.0.51.1/24", "start": "no"}, ""),
        })
        self.assertEqual([(line.key, line.options) for line in self.config.of_kind("tunnel")], [("wg0/vm", {"address": "10.0.99.2/24,10.0.98.2/32,fd00::2/128", "start": "no"})])
        plan = self.plan("vm")
        self.assertEqual(([step.text for step in plan.steps], plan.errors, plan.warnings), ([], [], []))
        self.assertNotIn("not to be seen", str(self.work.states["vm"].facts))

    def test_change(self):
        self.work.import_switch("vm", "")
        before = self.net()[0]
        self.change("lan0_fixed", address="10.0.52.2/24")
        self.change("usb0", start="yes")
        self.assertEqual(self.texts("vm"), ["lan0_fixed: not up now, in /etc/network/interfaces: address 10.0.50.2/24 to 10.0.52.2/24", "usb0: comes up when the host starts"])
        self.apply("vm")
        self.assertEqual((self.net()[0], self.file_now(), self.texts("vm")), (before, MANY, []))
        self.work.save("vm")
        self.assertEqual(self.file_now(), MANY.replace("address 10.0.50.2", "address 10.0.52.2").replace("iface usb0", "auto usb0\niface usb0"))
        self.assertEqual(self.texts("vm"), [])

        # A dummy keeps the rows that make it, in their order
        self.change("dum0", address="10.0.100.2/24")
        self.assertTrue(any("dum0: commands of it" in text for text in self.plan("vm").warnings))
        self.apply("vm", save=True)
        self.assertIn(("dum0", "10.0.100.2/24"), self.net()[0])
        stanza = self.file_now()
        stanza = stanza[stanza.index("iface dum0"):stanza.index("auto dum1")]
        self.assertEqual(stanza, """\
iface dum0 inet static
\taddress 10.0.100.2
\tnetmask 255.255.255.0
\tpre-up modprobe dummy
\tpre-up ip link add $IFACE type dummy || exit 0
\tpost-up ip rule add from 10.0.100.1 table other || exit 0
\tpre-down ip rule del from 10.0.100.1 table other || exit 0
\tpost-down ip link del $IFACE || exit 0

""")

        # That of wg-quick does not get into this file
        self.config.put(read_line("wireguard.conf", "wg0/vm address=10.0.97.2/24,10.0.98.2/32,fd00::2/128", "test"))
        self.apply("vm", save=True)
        there = Interfaces({MAIN: self.file_now()})
        self.assertEqual(there.setup("wg0").addresses, ("10.0.97.2/24",))
        self.assertIn("wg-quick up $IFACE", self.file_now())
        self.assertEqual(self.texts("vm"), [])

    def test_new_and_removed(self):
        self.work.import_switch("vm", "")
        self.change("dum1", remove="yes")
        self.change("ap0", remove="yes")
        self.change("dum0", start="no")
        self.config.put(read_line("interfaces.conf", "vm/dum2 type=dummy address=10.0.102.1/24", "test"))
        self.config.put(read_line("interfaces.conf", "vm/br9 type=bridge ports=usb0 address=none start=no", "test"))
        self.assertEqual(sorted(self.texts("vm")), [
            "ap0: removed", "br9: new in /etc/network/interfaces, bridge of usb0, no address", "dum0: comes up by hand only, no more when the host starts",
            "dum1: removed", "dum2: new, dummy, address 10.0.102.1/24",
        ])
        self.apply("vm", save=True)
        self.assertFalse(os.path.exists(self.host.path("sys/class/net/dum1")))
        self.assertFalse(os.path.exists(self.host.path("sys/class/net/br9")))
        self.assertIn(("dum2", "10.0.102.1/24"), self.net()[0])
        there = Interfaces({MAIN: self.file_now()})
        self.assertEqual(there.names, ["lo", "lan0_fixed", "eth0", "usb0", "wg0", "dum0", "dum2", "br9"])
        self.assertEqual([there.starts(name) for name in ("dum0", "dum2", "br9")], [False, True, False])
        self.assertIn("#auto dum0\niface dum0", self.file_now())
        self.assertEqual(there.setup("dum2"), Setup("dummy", addresses=("10.0.102.1/24",)))
        self.assertEqual(self.texts("vm"), [])

        # And back: the comment is an auto line again
        self.change("dum0", start="yes")
        self.apply("vm", save=True)
        self.assertIn("\nauto dum0\niface dum0", self.file_now())
        self.assertNotIn("#auto dum0", self.file_now())

        # The stanza of a bridge that is not up goes with its line
        line = next(line for line in self.config.of_kind("interface", "vm") if line.name == "br9")
        self.config.drop(line)
        self.apply("vm", save=True)
        self.assertNotIn("br9", self.file_now())
        self.assertEqual(self.texts("vm"), [])

    def test_goes_back(self):
        self.work.import_switch("vm", "")
        before = self.net()
        self.change("dum1", remove="yes")
        self.config.put(read_line("interfaces.conf", "vm/dum2 type=dummy address=10.0.102.1/24 mtu=9500", "test"))

        with self.assertRaisesRegex(SwitchError, "as it was before"):
            self.apply("vm")

        self.undone()
        self.assertEqual((sorted(self.net()[0]), self.net()[1:]), (sorted(before[0]), before[1:]))
        self.assertTrue(os.path.exists(self.host.path("sys/class/net/dum1")))
        self.assertFalse(os.path.exists(self.host.path("sys/class/net/dum2")))

    def for_now(self):
        """Give the host a setup by hand that is not in its file."""
        os.remove(self.host.path("proc/90/cmdline"))
        environment = dict(os.environ, FAKE_ROOT=self.host.root, PATH=os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"])

        for words in ("link add link eth0 name eth0.30 type vlan id 30", "link set dev eth0.30 up", "addr add 10.0.30.7/24 dev eth0.30"):
            subprocess.run(["ip", *words.split()], env=environment, check=True)

    def options(self, name):
        """Return the options of a line."""
        return next(line.options for line in self.config.of_kind("interface", "vm") if line.name == name)

    def test_import_of_what_is_there_for_now(self):
        self.for_now()
        self.work.import_switch("vm", "")
        self.assertEqual((self.options("eth0"), self.options("eth0.30")), ({"address": "10.0.20.7/24", "save": "no"}, {"type": "vlan", "parent": "eth0", "vlan": "30", "address": "10.0.30.7/24", "save": "no"}))
        self.assertTrue(any(note.startswith("Seen as temporary") for note in self.work.import_notes))
        self.assertIn("  eth0.30: not in the file", self.work.import_notes)
        self.assertIn("  eth0: address 10.0.20.7/24 now, address by DHCP in the file", self.work.import_notes)
        plan = self.plan("vm")
        self.assertEqual(([step.text for step in plan.steps], plan.errors, plan.warnings), ([], [], []))

        # It can be changed, and another one saved, with the file as it is
        self.change("eth0.30", address="10.0.31.7/24")
        self.change("dum1", address="10.0.101.9/24")
        self.assertEqual(self.texts("vm"), ["dum1: address 10.0.101.1/24 to 10.0.101.9/24", "eth0.30: address 10.0.30.7/24 to 10.0.31.7/24"])
        self.apply("vm", save=True)
        self.assertIn(("eth0.30", "10.0.31.7/24"), self.net()[0])
        self.assertEqual(self.file_now(), MANY.replace("address 10.0.101.1", "address 10.0.101.9"))
        self.assertEqual((self.texts("vm"), self.work.states["vm"].saved), ([], True))

        # Without save=no it is written
        self.change("eth0", save=None)
        self.assertEqual(len(self.texts("vm")), 1)
        self.apply("vm", save=True)
        self.assertIn("iface eth0 inet static\n\taddress 10.0.20.7\n", self.file_now())
        self.assertNotIn("eth0.30", self.file_now())

    def test_not_to_be_saved_after_all(self):
        self.for_now()
        self.work.import_switch("vm", "")
        self.change("eth0", save=None)
        self.change("eth0.30", save=None)
        self.apply("vm")
        self.assertFalse(self.work.refresh("vm").saved)
        self.change("eth0", save="no")
        self.change("eth0.30", save="no")
        self.assertEqual(self.texts("vm"), [f"{name}: a save does not write it into /etc/network/interfaces any more" for name in ("eth0", "eth0.30")])
        before = self.net()
        self.apply("vm", save=True)
        there, was = Interfaces({MAIN: self.file_now()}), Interfaces({MAIN: MANY})
        self.assertEqual((there.names, there.setup("eth0"), self.net(), self.texts("vm")), (was.names, was.setup("eth0"), before, []))

    def test_ignored(self):
        self.for_now()
        self.work.import_switch("vm", "")
        self.change("eth0", save=None)
        self.change("eth0.30", save=None)
        self.apply("vm")
        self.assertFalse(self.work.refresh("vm").saved)
        found = {line.key: line for line, *_ in view.ignorable(self.work, "vm")}
        self.assertIn("wg0/vm", found)
        self.work.ignore("vm", found["vm/eth0"], True)
        self.work.ignore("vm", found["vm/eth0.30"], True)
        self.assertEqual(self.texts("vm"), [f"{name}: a save does not write it into /etc/network/interfaces any more" for name in ("eth0", "eth0.30")])
        before = self.net()
        self.apply("vm", save=True)
        there, was = Interfaces({MAIN: self.file_now()}), Interfaces({MAIN: MANY})
        self.assertEqual((there.names, there.setup("eth0"), self.net(), self.texts("vm")), (was.names, was.setup("eth0"), before, []))
        self.assertEqual([row[1] for row in view.line_rows(self.work, "vm", "interface")[1] if " ignored " in row[2]], ["vm/eth0", "vm/eth0.30"])

        # Whatever it is now, nothing has to do with it, the import neither
        environment = dict(os.environ, FAKE_ROOT=self.host.root, PATH=os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"])
        subprocess.run(["ip", "addr", "add", "10.0.31.7/24", "dev", "eth0.30"], env=environment, check=True)
        lines = self.config.lines("interfaces/vm.conf")
        self.work.import_switch("vm", "")
        plan = self.plan("vm")
        self.assertEqual((self.config.lines("interfaces/vm.conf"), plan.steps, plan.errors, plan.warnings), (lines, [], [], []))

        # And it is taken care of again
        line = next(line for line in self.config.of_kind("interface", "vm") if line.name == "eth0.30")
        self.work.ignore("vm", line, False)
        self.assertEqual(self.texts("vm"), ["eth0.30: address 10.0.30.7/24, 10.0.31.7/24 to 10.0.30.7/24"])

    def test_ignored_before_it_is_in_the_files(self):
        self.work.refresh("vm")

        for line, ours, _, _ in view.ignorable(self.work, "vm"):
            self.assertFalse(ours)
            self.work.ignore("vm", line, True)

        self.work.import_switch("vm", "")
        self.assertEqual({line.ignored for kind in ("interface", "tunnel") for line in self.config.of_kind(kind, "vm") if not line["key"]}, {True})
        plan = self.plan("vm")
        self.assertEqual((plan.steps, plan.errors, plan.warnings), ([], [], []))

    def test_ignored_in_the_full_screen(self):
        self.for_now()
        self.work.import_switch("vm", "")
        self.change("eth0", save=None)
        self.change("eth0.30", save=None)
        screen = test_lists.Script(self.work)

        # From the changes, those that they are about are on top
        screen.keys = ["i", " ", " ", "enter", "esc"]
        screen.changes(["vm"], True)
        self.assertEqual(screen.keys, [])
        marks = [lines for title, lines in screen.boxes if title.startswith("What netconfig ignores")][-1]
        self.assertTrue(all(line.startswith(f" [x] {name} ") for name, line in zip(("eth0", "eth0.30"), marks[1:])), marks)
        self.assertIn("  [ ok ] nothing to change", screen.boxes[-1][1])
        self.assertEqual({line.name for line in self.config.of_kind("interface", "vm") if line.ignored}, {"eth0", "eth0.30"})

        # On its row, and a tunnel too
        screen.ignore_row("vm", "interface", "vm/eth0")
        screen.ignore_row("vm", "tunnel", "wg0/vm")
        self.assertEqual({line.key for kind in ("interface", "tunnel") for line in self.config.of_kind(kind, "vm") if line.ignored}, {"vm/eth0.30", "wg0/vm"})

    def test_ignored_after_it_was_made(self):
        self.work.import_switch("vm", "")
        self.config.put(read_line("interfaces.conf", "vm/dum2 type=dummy address=10.0.102.1/24", "test"))
        self.config.put(read_line("wireguard.conf", "vpn/vm address=10.0.103.1/24 interface=wg7", "test"))
        self.apply("vm", save=True)
        file, before = self.file_now(), self.net()

        for line in [line for line, *_ in view.ignorable(self.work, "vm") if line.key in ("vm/dum2", "vpn/vm")]:
            self.work.ignore("vm", line, True)

        self.assertEqual(self.texts("vm"), [])
        self.change("dum1", address="10.0.101.9/24")
        self.apply("vm", save=True)
        self.assertTrue(set(before[0]) - set(self.net()[0]) <= {("dum1", "10.0.101.1/24")})
        self.assertEqual(self.file_now(), file.replace("address 10.0.101.1\n", "address 10.0.101.9\n"))
        self.assertIn("wg7/", self.host.read("etc/netconfig.d/made"))
        self.assertEqual(self.texts("vm"), [])

    def test_new_for_now(self):
        self.work.import_switch("vm", "")
        self.config.put(read_line("interfaces.conf", "vm/dum2 type=dummy address=none save=no", "test"))
        self.config.put(read_line("interfaces.conf", "vm/br9 type=bridge ports=dum2 address=none", "test"))
        self.assertTrue(any("br9: a save writes it" in text and "dum2 has save=no" in text for text in self.plan("vm").warnings))
        self.config.drop(next(line for line in self.config.of_kind("interface", "vm") if line.name == "br9"))
        self.apply("vm", save=True)
        self.assertTrue(os.path.exists(self.host.path("sys/class/net/dum2")))
        self.assertEqual((self.file_now(), self.texts("vm")), (MANY, []))
        self.config.drop(next(line for line in self.config.of_kind("interface", "vm") if line.name == "dum2"))
        self.apply("vm", save=True)
        self.assertFalse(os.path.exists(self.host.path("sys/class/net/dum2")))
        self.assertEqual((self.file_now(), self.texts("vm")), (MANY, []))

        for text in ("vm/eth0 address=dhcp save=no start=no", "vm/eth0 address=dhcp save=no dns=10.0.20.1"):
            with self.assertRaisesRegex(ConfigError, "save=no"):
                read_line("interfaces.conf", text, "test")

    def test_left_alone(self):
        self.work.import_switch("vm", "")
        self.change("wlan0", address="none")
        self.assertEqual(self.plan("vm").errors, [])

        self.config.drop(self.config.of_kind("tunnel")[0])

        for manager in ("nm", "networkd"):
            with self.subTest(manager=manager):
                self.work.states["vm"].facts["net"]["manager"] = manager
                self.lines("wlan0 address=none")
                self.assertIn("another program sets it", self.work.plan("vm").errors[0])
                self.lines("wlan0 address=other", "dum1 type=dummy address=10.0.101.9/24")
                plan = self.work.plan("vm")
                self.assertEqual([step.text for step in plan.steps], ["dum1: address 10.0.101.1/24 to 10.0.101.9/24"])
                self.assertIn("dummy", "".join(text for text in plan.net.waiting.values() if text))


GUESTS = """\
auto lo
iface lo inet loopback
\tpre-up modprobe dummy numdummies=2

auto eth0
iface eth0 inet static
\taddress 10.0.20.7
\tnetmask 255.255.255.0
\tgateway 10.0.20.1

auto br_lab
iface br_lab inet static
\taddress 0.0.0.0
\tnetmask 0.0.0.0
\tbridge-ports eth1.30
\tbridge-stp off

auto br_host
iface br_host inet static
\taddress 10.0.40.1
\tnetmask 255.255.255.0
\tbridge-ports dummy0 tap0
"""


class Guests(Case):
    """Bridges with ports that come and go with virtual machines."""

    file = GUESTS

    def setUp(self):
        super().setUp()
        self.run_there("link add link eth1 name eth1.30 type vlan id 30", "link add name br_lab type bridge", "link add name br_host type bridge", "link add name dummy0 type dummy", "link add name dummy1 type dummy", "link set dev eth1.30 master br_lab", "link set dev dummy0 master br_host", "addr add 10.0.40.1/24 dev br_host", "addr del 198.51.100.7/24 dev eth1")
        self.guest("vif3.0", "br_lab")

    def run_there(self, *commands):
        """Run ip on the host."""
        environment = dict(os.environ, FAKE_ROOT=self.host.root, PATH=os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"])

        for words in commands:
            subprocess.run(["ip", *words.split()], env=environment, check=True)

    def guest(self, name, bridge, sort="xen"):
        """Start a guest with a card in a bridge."""
        self.host.card(name, 30, "card" if sort == "xen" else "")

        if sort == "xen":
            self.host.write(f"sys/class/net/{name}/device/modalias", "xen-backend:vif\n")
        elif sort == "tap":
            self.host.write(f"sys/class/net/{name}/tun_flags", "0x1002\n")
        else:
            self.host.write(f"sys/class/net/{name}/iflink", "77\n")

        self.run_there(f"link set dev {name} master {bridge}")

    def lines_now(self):
        """Return the options of the lines."""
        return {line.name: line.options for line in self.config.of_kind("interface", "vm")}

    def test_import(self):
        for name, sort in (("web", "xen"), ("mail", "tap"), ("files", "veth")):
            self.guest(name, "br_lab", sort)

        self.work.import_switch("vm", "")
        self.assertEqual(self.lines_now(), {
            "eth0": {"address": "10.0.20.7/24", "gateway": "10.0.20.1"},
            "eth1.30": {"type": "vlan", "parent": "eth1", "vlan": "30", "address": "none"},
            "br_lab": {"type": "bridge", "ports": "eth1.30", "address": "none"},
            "br_host": {"type": "bridge", "ports": "dummy0,tap0", "address": "10.0.40.1/24"},
            "dummy0": {"type": "dummy", "address": "none"}, "dummy1": {"type": "dummy", "address": "none"},
        })
        plan = self.plan("vm")
        self.assertEqual(([step.text for step in plan.steps], plan.errors, plan.warnings), ([], [], []))

        # Guests go and come, with other numbers
        shutil.rmtree(self.host.path("sys/class/net/vif3.0"))
        self.guest("vif4.0", "br_lab")
        self.guest("tap0", "br_host", "tap")
        plan = self.plan("vm")
        self.assertEqual(([step.text for step in plan.steps], plan.errors, plan.warnings), ([], [], []))

        # One that comes while a change is made is no reason to stop, and stays
        self.lines(*(f"{name} " + " ".join(f"{key}={value}" for key, value in options.items()) for name, options in {**self.lines_now(), "br_lab": {"type": "bridge", "ports": "eth1.30,dummy1", "address": "none"}}.items()))
        self.assertEqual(self.texts("vm"), ["br_lab: ports eth1.30 to eth1.30, dummy1"])
        self.guest("vif5.0", "br_lab")
        self.guest("other", "br_lab", "tap")
        self.apply("vm", save=True)
        masters = {name: os.path.basename(os.readlink(self.host.path(f"sys/class/net/{name}/master"))) for name in ("vif4.0", "vif5.0", "web", "mail", "files", "other", "dummy1", "eth1.30")}
        self.assertEqual(set(masters.values()), {"br_lab"})
        self.assertEqual(self.host.read("etc/network/interfaces"), GUESTS.replace("bridge-ports eth1.30", "bridge-ports eth1.30 dummy1"))
        self.assertEqual(self.texts("vm"), [])

    def test_lines_from_before(self):
        """Lines that an import made with a port of a guest, and with save=no."""
        shutil.rmtree(self.host.path("sys/class/net/vif3.0"))
        self.lines("eth0 address=10.0.20.7/24 gateway=10.0.20.1", "br_lab type=bridge ports=eth1.30,vif3.0 address=none save=no My words", "eth1.30 type=vlan parent=eth1 vlan=30 address=none save=no", "dummy0 type=dummy address=none save=no", "dummy1 type=dummy address=10.0.41.1/24 save=no")
        plan = self.plan("vm")
        self.assertEqual(([step.text for step in plan.steps], plan.errors), (["dummy1: address none to 10.0.41.1/24"], []))
        self.work.import_switch("vm", "")
        lines = self.lines_now()
        self.assertEqual(lines["br_lab"], {"type": "bridge", "ports": "eth1.30", "address": "none"})
        self.assertEqual([name for name, options in lines.items() if "save" in options], ["dummy1"])
        self.assertIn("Virtual machines and containers stay connected to br_lab. Netconfig leaves their ports to the host from now on, so nothing has to be changed when one starts or stops.", self.work.import_notes)
        self.assertTrue(any("as they run now: br_lab, dummy0, eth1.30." in note for note in self.work.import_notes), self.work.import_notes)
        self.assertEqual(self.work.import_notes[-1], "  dummy1: address 10.0.41.1/24 now, no address in the file")
        self.assertEqual(next(line.text for line in self.config.of_kind("interface", "vm") if line.name == "br_lab"), "My words")

    def test_a_port_that_is_not_there(self):
        self.lines("br_lab type=bridge ports=eth1.30,web address=none")
        self.assertIn("there is no interface web (if a virtual machine brought it", self.plan("vm").errors[0])

    def test_names_in_short(self):
        self.assertEqual(listed([]), "")
        self.assertEqual(listed(["br0", "br_a", *sorted(f"dummy{number}" for number in range(11)), "eth0.20", "eth0.21", "eth0.30", "wg01", "wg02", "wg03", "x"]), "br0, br_a, dummy0 to dummy10, eth0.20, eth0.21, eth0.30, wg01, wg02, wg03, x")

    def test_made_by_another_stanza(self):
        there = Interfaces({MAIN: "iface br0 inet manual\n\tpre-up vconfig add eth0 20\n\tpre-up ip link add link eth0 name lab type vlan id 40 || true\n\tpre-up brctl addbr br1\n\tpre-up modprobe dummy\n\niface dummy0 inet static\n\taddress 10.0.40.1/24\n"})
        self.assertEqual([there.implied(name) for name in ("eth0.20", "lab", "br1", "dummy1", "eth0.2", "br0", "br")], [Setup("vlan", parent="eth0", vid=20), Setup("vlan", parent="eth0", vid=40), Setup("bridge"), None, None, None, None])
        self.assertEqual(there.setup("dummy0"), Setup("dummy", addresses=("10.0.40.1/24",)))


class OtherPrograms(Case):
    """The files for hosts with systemd-networkd or NetworkManager."""

    file = ""

    def plan_of(self, manager, *lines):
        """Return the plan of a host with one of them."""
        self.work.refresh("vm")
        self.work.states["vm"].facts["net"]["manager"] = manager
        self.lines(*lines)
        return self.work.plan("vm")

    LINES = ("eth0 address=none", "br0 type=bridge ports=eth0 address=10.0.20.7/24 gateway=10.0.20.1 dns=10.0.20.2", "eth1 address=none", "eth1.30 type=vlan parent=eth1 vlan=30 address=dhcp mtu=1400")

    def test_nothing(self):
        for manager in ("networkd", "nm", "none"):
            plan = self.plan_of(manager, "eth0 address=10.0.20.7/24 gateway=10.0.20.1")
            self.assertEqual((plan.steps, plan.errors, plan.net), ([], [], None))

    def test_networkd(self):
        plan = self.plan_of("networkd", *self.LINES)
        self.assertEqual(plan.errors, [])
        files = {path.rpartition("netconfig-")[2]: text for path, text in plan.net.waiting.items()}
        self.assertEqual(sorted(files), ["br0.netdev", "br0.network", "eth0.network", "eth1.30.netdev", "eth1.30.network", "eth1.network"])
        self.assertIn("Kind=vlan\n\n[VLAN]\nId=30\n", files["eth1.30.netdev"])
        self.assertIn("VLAN=eth1.30\n", files["eth1.network"])
        self.assertIn("Bridge=br0\n", files["eth0.network"])
        self.assertIn("Address=10.0.20.7/24\nGateway=10.0.20.1\nDNS=10.0.20.2\n", files["br0.network"])
        self.assertIn("MTUBytes=1400", files["eth1.30.network"])
        self.assertIn("/run/systemd/network/04-netconfig-br0.network", plan.net.do)
        self.assertNotIn("/etc/", plan.net.do + plan.net.back)
        self.assertIn("ip link del dev br0", plan.net.back)

        self.assertTrue(any(text.startswith("eth0, eth1: from now on set by") for text in plan.warnings), plan.warnings)

        # The card under a VLAN names it in its file, so it needs a line
        self.assertIn("eth1 needs a line", self.plan_of("networkd", self.LINES[3]).errors[0])

    def test_network_manager(self):
        plan = self.plan_of("nm", *self.LINES)
        self.assertEqual(plan.errors, [])
        files = {path.rpartition("netconfig-")[2]: text for path, text in plan.net.waiting.items()}
        self.assertEqual(sorted(files), ["br0.nmconnection", "eth0.nmconnection", "eth1.30.nmconnection", "eth1.nmconnection"])
        self.assertIn("master=br0\nslave-type=bridge\n", files["eth0.nmconnection"])
        self.assertNotIn("[ipv4]", files["eth0.nmconnection"])
        self.assertIn("address1=10.0.20.7/24,10.0.20.1\ndns=10.0.20.2;\n", files["br0.nmconnection"])
        self.assertIn("[vlan]\nflags=1\nid=30\nparent=eth1\n", files["eth1.30.nmconnection"])

    def test_not_known(self):
        plan = self.plan_of("none", "eth1 address=none")
        self.assertEqual([step.text for step in plan.steps], ["eth1: address 198.51.100.7/24 to none"])
        self.assertIn("gone after a restart", plan.warnings[0])


class BadLines(Case):
    """What a line of interfaces.conf cannot have."""

    def test_bad_lines(self):
        for text, wrong in (
            ("br0 type=bridge", "address= is missing"),
            ("eth0 address=none ports=eth1", "goes with type=bridge"),
            ("eth0.30 type=vlan address=none", "needs parent= and vlan="),
            ("br0 type=bridge ports=br0 address=none", "made of itself"),
            ("lo address=none", "lo stays"),
            ("a-name-that-is-long address=none", "at most 15"),
            ("eth0 address=dhcp gateway=10.0.0.1", "DHCP gives its own"),
            ("eth0 address=10.0.0.2/24 gateway=10.0.1.1", "in no network"),
            ("wlan0 address=other gateway=10.0.0.1", "nothing else goes with it"),
            ("eth0 address=10.0.0.2", "ADDRESS/LENGTH|like 10"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ConfigError, wrong):
                read_line("interfaces.conf", f"vm/{text}", "test")

        with self.assertRaisesRegex(ConfigError, "no device with type=linux"):
            self.config.put(read_line("interfaces.conf", "gw/eth0 address=none", "test"))


if __name__ == "__main__":
    unittest.main()
