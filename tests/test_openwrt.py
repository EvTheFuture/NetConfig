#!/usr/bin/env python3
"""Tests against a stand-in for OpenWrt: python3 tests/test_openwrt.py"""

import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from fake_openwrt import FakeOpenWrt  # noqa: E402

from nclib import uci, view  # noqa: E402
from nclib.config import Config, GroupVlan  # noqa: E402
from nclib.drivers.openwrt import OpenWrt  # noqa: E402
from nclib.known import interfaces  # noqa: E402
from nclib.lines import KINDS, Line, head_of, read_line  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.model import ConfigError, LoginError, SwitchError  # noqa: E402
from nclib.work import Work, client_text  # noqa: E402

KEY = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="


class Case(unittest.TestCase):
    """A router and an empty directory for the files."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, "fake_openwrt.py")
        self.config = Config()
        self.password = "Secret-12345"
        self.master = ""
        self.asked = []
        self.said = []
        self.devices = {}
        self.router = self.device("gw")
        self.work = Work(self.config, self.answer)

        # The real times are far too long for a test
        times = (OpenWrt.settle_s, OpenWrt.undo_s)
        self.addCleanup(lambda: (setattr(OpenWrt, "settle_s", times[0]), setattr(OpenWrt, "undo_s", times[1])))
        OpenWrt.settle_s, OpenWrt.undo_s = 0, 30

    def device(self, name, **options):
        """Add a device."""
        device = FakeOpenWrt(name, **options)
        self.addCleanup(device.close)
        self.devices[name] = device
        self.config.put_switch(name, device.address, {"type": "openwrt"})
        return device

    def answer(self, _, question):
        """Answer a question for a password."""
        self.asked.append(question)
        return self.master if "aster password" in question else self.password

    def put(self, file, text):
        """Add a line to a file."""
        self.config.put(read_line(file, text, "test"))

    def vlans(self):
        """Give the router VLANs, with its LAN in VLAN 20."""
        self.config.put_vlans("home", [GroupVlan(20, "lan", ""), GroupVlan(30, "guest", ""), GroupVlan(40, "iot", "")])
        self.config.put_switch("gw", self.router.address, {"type": "openwrt", "groups": "home"})
        self.config.put_port("gw", "lan1", "tagged", "Cable to the switch")
        self.config.put_port("gw", "lan2", "access=20", "")
        self.config.put_port("gw", "lan3", "tagged=30/untagged=20", "")
        self.put("networks.conf", "gw/lan vlan=20 address=10.0.20.1/24 dhcp=100-249 lease=12h ip6=60")

    def plan(self, name="gw"):
        """Ask a device and return its plan."""
        self.work.refresh(name)
        return self.work.plan(name)

    def texts(self, name="gw"):
        """Return the steps of a plan without errors."""
        plan = self.plan(name)
        self.assertEqual(plan.errors, [])
        return [step.text for step in plan.steps]

    def apply(self, name="gw", save=False):
        """Make the changes of a device."""
        self.work.apply(name, self.texts(name), self.said.append, save)

    def section(self, package, name, device=None):
        """Return the options of a section of a device."""
        state = self.work.refresh((device or self.router).name)
        return next(one.options for one in uci.sections(state, package) if one.name == name)


class Devices(Case):
    """All that is not about the firewall alone."""

    # Reading and importing

    def test_read(self):
        state = self.work.refresh("gw")
        self.assertEqual((state.model, state.firmware, state.saved), ("Example Router AX", "25.12.7", True))
        self.assertEqual(state.ports, ["lan1", "lan2", "lan3", "lan4"])
        self.assertEqual(state.links["lan1"], "1000Mbps")
        self.assertFalse(state.vlan_enabled)
        self.assertEqual(self.asked, [])
        self.assertEqual(self.texts(), [])

    def add_interface(self, name, kind="device", link="1", speed="1000"):
        """Add a network device to the router."""
        for path, text in (("ifindex", "20"), ("carrier", link), ("speed", speed), ("uevent", f"DEVTYPE={kind}\nINTERFACE={name}")):
            self.router.write(f"sys/class/net/{name}/{path}", text)

    def bridge_ports(self, ports):
        """Put other ports into the bridge."""
        text = self.router.flash("network")
        lines = "".join(f"\tlist ports '{port}'\n" for port in ports)
        self.router.write("etc/config/network", text.replace("\tlist ports 'lan1'\n\tlist ports 'lan2'\n\tlist ports 'lan3'\n", lines))

    def shown_ports(self):
        """Return what the info box says about the ports."""
        return next(text for label, text, _ in view.info_facts(self.work, "gw") if label == "Ports")

    def test_vlan_devices_are_no_ports(self):
        virtual = [f"{port}.{vid}" for port in ("lan1", "lan2") for vid in (20, 30, 40)] + ["iot"]

        for name in virtual:
            self.add_interface(name, "vlan")

        self.bridge_ports(["lan1", "lan2", "lan3", *virtual])
        state = self.work.refresh("gw")

        # The four LAN ports and the WAN, of which one has a link
        self.assertEqual(self.shown_ports(), "5, 1 with a link")
        self.assertEqual(state.ports, ["lan1", "lan2", "lan3", "lan4"])
        self.assertIn("lan1.20  VLAN device", interfaces(state))
        self.assertNotIn("lan1.20  port", interfaces(state))

        # The bridge cannot get VLANs of its own like this, and it says why
        self.vlans()
        self.assertIn("VLAN devices in it (iot,lan1.20", self.plan().errors[0])

    def test_vlan_device_with_vlans_stays(self):
        self.add_interface("lan1.20", "vlan")
        self.bridge_ports(["lan1", "lan1.20"])
        text = self.router.flash("network")
        self.router.write("etc/config/network", text + "\nconfig bridge-vlan\n\toption device 'br-lan'\n\toption vlan '20'\n\tlist ports 'lan1.20:u*'\n")
        self.assertIn("lan1.20", self.work.refresh("gw").ports)
        self.assertEqual(self.shown_ports(), "5, 1 with a link")

    def test_ports_of_a_built_in_switch(self):
        shutil.rmtree(os.path.join(self.router.root, "sys/class/net"))

        for name in ("eth0", "eth1"):
            self.add_interface(name)
            os.makedirs(os.path.join(self.router.root, f"sys/class/net/{name}/device"))

        for vid in range(10, 24):
            self.add_interface(f"eth0.{vid}", "vlan")

        self.bridge_ports([f"eth0.{vid}" for vid in range(10, 24)])
        numbers = [{"num": 0, "device": "eth1"}, {"num": 1, "role": "wan"}] + [{"num": number, "role": "lan"} for number in (2, 3, 4, 5)] + [{"num": 6, "device": "eth0"}]
        self.router.write("etc/board.json", json.dumps({"switch": {"switch0": {"ports": numbers}}}))
        links = {0: "up speed:1000baseT full-duplex", 1: "up speed:1000baseT full-duplex", 3: "up speed:100baseT full-duplex", 6: "up speed:1000baseT full-duplex"}
        self.router.write("swconfig", "\n".join(f"\tlink: port:{number} link:{links.get(number, 'down')}" for number in range(7)))
        state = self.work.refresh("gw")
        self.assertEqual(self.shown_ports(), "5, 2 with a link")
        self.assertEqual(state.sockets["switch0 port 3"], "100Mbps")
        self.assertFalse([port for port in state.ports if "." in port])

    def test_info(self):
        info = self.work.refresh("gw").info
        self.assertEqual(info["Addresses"], "br-lan 10.0.20.1/24")
        self.assertRegex(info["Running for"], r"^\d+ (d|h) \d+ (h|min)$")

        # What it runs for changes, the plan does not see that
        self.assertEqual(self.texts(), [])

    def test_import_changes_nothing(self):
        odd = self.work.import_switch("gw", "")
        self.assertEqual(odd, [])
        self.assertEqual(self.config.lines_of["networks.conf"]["gw/lan"].options, {"device": "br-lan", "address": "10.0.20.1/24", "ip6": "60", "dhcp": "100-249", "lease": "12h"})
        self.assertIn("gw/rule/Allow-MLD", self.config.lines_of["firewall.conf"])
        self.assertEqual(self.config.lines_of["wifi.conf"]["gw/5g"]["width"], "80")
        plan = self.plan()
        self.assertEqual((plan.errors, plan.steps), ([], []))

        # Once more takes nothing twice
        before = self.config.lines("firewall/gw.conf")
        self.work.import_switch("gw", "")
        self.assertEqual(self.config.lines("firewall/gw.conf"), before)

    def test_import_of_all(self):
        self.vlans()
        self.put("networks.conf", "gw/guest vlan=30 address=10.0.30.1/24 dhcp=10-99")
        self.put("wifi.conf", "guest ssid=\"It's for guests\" vlan=30 security=wpa2+wpa3 on=gw isolate=yes roaming=yes")
        self.put("wireguard.conf", "vpn/gw address=10.0.99.1/24 port=51820 endpoint=vpn.example.org routes=10.0.20.0/24")
        self.put("wireguard.conf", f"vpn/phone address=10.0.99.10/24 key={KEY}")
        self.put("firewall.conf", "gw/rule/web do=accept from=wan to=lan proto=tcp port=80,443 dst=10.0.20.5")
        self.put("firewall.conf", "gw/redirect/web from=wan proto=tcp port=8443 to=lan host=10.0.20.5 toport=443")
        self.work.put_secret("wifi:guest", "correct horse")
        self.apply()

        for file in ("networks.conf", "wifi.conf", "wireguard.conf", "firewall/gw.conf", "ports.conf", "vlans.conf"):
            os.unlink(self.config.path(file)) if os.path.exists(self.config.path(file)) and file != "vlans.conf" else None

        self.config.load()
        self.work.secrets = {}
        odd = self.work.import_switch("gw", "home")
        self.assertEqual(odd, [])
        ssid = next(line for line in self.config.of_kind("ssid"))
        self.assertEqual((ssid["ssid"], ssid["vlan"], ssid["bands"], ssid["isolate"]), ("It's for guests", "30", "", "yes"))
        self.assertEqual(self.work.secret(f"wifi:{ssid.key}"), "correct horse")
        self.assertEqual(self.config.lines_of["wireguard.conf"]["vpn/phone"]["key"], KEY)
        plan = self.plan()
        self.assertEqual((plan.errors, [step.text for step in plan.steps]), ([], []))

    # VLANs

    def test_vlans(self):
        self.vlans()
        self.assertIn("VLAN 20 lan: new, port lan1 tagged, port lan2,lan3 untagged", self.texts())
        self.apply()
        state = self.work.states["gw"]
        self.assertEqual(state.vlans[20].ports, {"lan1": "T", "lan2": "U", "lan3": "U"})
        self.assertEqual(state.vlans[40].ports, {"lan1": "T"})
        self.assertEqual(self.section("network", "lan")["device"], "br-lan.20")
        self.assertEqual(self.texts(), [])
        self.assertIn("gw: checked, NOT saved on the switch (S saves)", self.said)
        self.config.put_port("gw", "lan2", "access=30", "")
        self.config.put_port("gw", "lan4", "access=40", "")
        self.assertEqual(self.texts(), ["bridge br-lan: port lan4 joins it", "VLAN 20 lan: port lan2 no member", "VLAN 30 guest: port lan2 untagged", "VLAN 40 iot: port lan4 untagged"])
        self.apply()
        self.assertEqual(self.section("network", "brvlan30")["ports"], ["lan1:t", "lan2:u*", "lan3:t"])

        # In two of them, the star is where its frames go
        self.config.put_port("gw", "lan2", "access=30+20", "")
        self.apply()
        self.assertIn("lan2:u", self.section("network", "brvlan20")["ports"])
        self.assertIn("lan2:u*", self.section("network", "brvlan30")["ports"])
        self.assertEqual(self.texts(), [])
        self.config.put_port("gw", "lan2", "access=20+30", "")
        self.assertEqual(self.texts(), ["VLAN 20 lan: PVID", "VLAN 30 guest: PVID"])

    def test_first_vlans_need_every_port(self):
        self.vlans()
        self.config.put_port("gw", "lan3", "-", "")
        self.assertIn("lan3 has none", self.plan().errors[0])
        self.config.put_port("gw", "lan3", "access=20", "")
        self.config.drop(self.config.lines_of["networks.conf"]["gw/lan"])
        self.assertIn("lan is on the bridge itself", self.plan().errors[0])

    def test_wan_is_no_port(self):
        self.vlans()
        self.config.put_port("gw", "wan", "access=20", "")
        self.assertIn("port wan is in ports.conf, the switch does not have it", self.plan().errors)

    # Saving and going back

    def test_deploy_does_not_save(self):
        before = self.router.flash("network")
        self.vlans()
        self.apply()
        self.assertEqual(self.router.flash("network"), before)
        saved, differ = self.work.saved("gw")
        self.assertIs(saved, False)
        self.assertIn("network", differ)
        self.assertIn("NOT SAVED", view.switch_status(self.work, "gw")[1])
        self.work.save("gw")
        self.assertIn("brvlan20", self.router.flash("network"))
        self.assertEqual(self.router.read("proc/mounts"), "")
        self.assertIs(self.work.saved("gw")[0], True)
        self.assertEqual(self.texts(), [])

    def test_second_change_before_saving(self):
        self.vlans()
        self.apply()
        self.config.put_port("gw", "lan2", "access=30", "")
        self.apply()
        self.assertEqual(self.router.flash("network").count("bridge-vlan"), 0)
        self.config.put_port("gw", "lan2", "access=40", "")
        self.apply(save=True)
        self.assertIn("lan2:u*", self.router.flash("network"))
        self.assertIn("gw: checked and saved", self.said)

    def test_goes_back_when_not_reached(self):
        before = self.router.read("etc/config/network")
        self.router.write("cut", "")
        self.vlans()
        OpenWrt.undo_s = 4

        with self.assertRaisesRegex(SwitchError, "not reached|as it was before"):
            self.apply()

        self.wait_for_undo()
        self.assertEqual(self.router.read("etc/config/network"), before)
        self.assertEqual(self.router.read("proc/mounts"), "")
        self.assertIn("cut", self.router.log())
        self.assertNotEqual(self.texts(), [])

    def wait_for_undo(self):
        """Wait until the device went back."""
        import time

        for _ in range(100):
            if os.path.exists(os.path.join(self.router.root, "tmp/netconfig/try/undone")):
                return

            time.sleep(0.1)

        self.fail("it did not go back")

    def test_firewall_that_is_refused(self):
        self.put("firewall.conf", "gw/rule/BROKEN do=accept from=wan to=router port=22")

        with self.assertRaisesRegex(SwitchError, "the firewall does not take it: syntax error"):
            self.apply()

        self.assertNotIn("BROKEN", self.router.read("etc/config/firewall"))

    def test_changed_since_read(self):
        self.vlans()
        texts = self.texts()
        self.router.write("etc/config/wireless", "")

        # What is asked right before the change is looked at once more
        self.work.apply("gw", texts, self.said.append)
        driver = OpenWrt(self.config.switches["gw"])
        driver.read()
        self.router.write("tmp/other", "")

        with open(os.path.join(self.router.root, "etc/config/dhcp"), "a", encoding="utf-8") as handle:
            handle.write("\n")

        self.config.put_port("gw", "lan2", "access=30", "")

        with self.assertRaisesRegex(SwitchError, "changed since they were read"):
            driver.deploy(self.work.plan("gw"), self.said.append)

    def test_uncommitted_changes_stop_it(self):
        self.router.write("pending", "")
        self.assertIn("not committed", self.plan().errors[0])

    def test_no_mount(self):
        self.router.write("nomount", "")
        self.vlans()

        with self.assertRaisesRegex(SwitchError, "could not be mounted"):
            self.apply()

        self.assertNotIn("bridge-vlan", self.router.read("etc/config/network"))

    # The login

    def test_password_when_no_key_fits(self):
        self.router.settings(password="it's $5")
        self.password = "it's $5"
        self.work.refresh("gw")
        self.assertEqual(len([text for text in self.asked if "gw: password for the user root" in text]), 1)
        self.router.settings(password="other")

        with self.assertRaises(LoginError):
            self.work.refresh("gw")

    def test_not_there(self):
        self.router.settings(down=True)

        with self.assertRaisesRegex(SwitchError, "No route to host"):
            self.work.refresh("gw")

    # Networks

    def test_network_and_its_end(self):
        self.vlans()
        self.put("networks.conf", "gw/guest vlan=30 address=10.0.30.1/24 dhcp=100-249 lease=1h Guests")
        self.assertIn("network guest: new, proto static, device br-lan.30, ipaddr 10.0.30.1/24", self.texts())
        self.apply()
        self.assertEqual(self.section("dhcp", "guest"), {"interface": "guest", "start": "100", "limit": "150", "leasetime": "1h"})
        self.config.drop(self.config.lines_of["networks.conf"]["gw/guest"])

        # Only what netconfig made goes with its line
        self.config.drop(self.config.lines_of["networks.conf"]["gw/lan"])
        self.assertEqual(sorted(self.texts()), ["dhcp guest: removed", "interface guest: removed"])
        self.apply()
        self.assertEqual(self.texts(), [])
        self.put("networks.conf", "gw/wan remove=yes")
        self.assertEqual(self.texts(), ["network wan: removed", "DHCP of wan: removed"])

    def test_the_way_in_stays(self):
        self.put("networks.conf", "gw/lan device=br-lan address=10.0.21.1/24")
        self.assertIn("netconfig reaches the device at 10.0.20.1", self.plan().errors[0])
        self.config.drop(self.config.lines_of["networks.conf"]["gw/lan"])
        self.put("networks.conf", "gw/lan device=br-lan address=10.0.20.1/24,10.0.21.1/24")
        self.assertEqual(self.plan().errors, [])

    # WiFi

    def test_wifi(self):
        self.vlans()
        self.put("wifi.conf", "guest ssid=\"Guests' net\" vlan=30 security=wpa2 on=gw bands=5g")
        self.assertIn("no password yet", self.plan().errors[0])
        self.work.put_secret("wifi:guest", "correct horse")
        texts = self.texts()
        self.assertIn("radio radio1: on", texts)
        self.assertIn("WiFi OpenWrt on radio1, which is open: off", texts)
        self.assertNotIn("correct horse", " ".join(texts))
        self.apply()
        section = self.section("wireless", "guest_radio1")
        self.assertEqual((section["ssid"], section["network"], section["encryption"], section["key"]), ("Guests' net", "vlan30", "psk2", "correct horse"))
        self.assertEqual(self.section("network", "vlan30"), {"proto": "none", "device": "br-lan.30"})
        self.work.put_secret("wifi:guest", "another horse")
        self.assertEqual(self.texts(), ["WiFi guest on 5g: key changed"])

        # With a network of its own the one that was made for WiFi goes
        self.put("networks.conf", "gw/guest vlan=30 address=10.0.30.1/24")
        self.assertIn("WiFi guest on 5g: network vlan30 to guest, key changed", self.texts())
        self.assertIn("interface vlan30: removed", self.texts())

    def test_no_secrets_on_the_disk(self):
        self.vlans()
        self.put("wifi.conf", "guest ssid=Guests vlan=30 security=wpa3 on=all")
        self.work.put_secret("wifi:guest", "correct horse")
        self.apply()

        for path in ("cache/gw.json",):
            with open(os.path.join(os.environ["NETCONFIG_STATE"], path), encoding="utf-8") as handle:
                self.assertNotIn("correct horse", handle.read())

        # From what was kept nothing seems to be different
        again = Work(self.config, self.answer)
        again.secrets = dict(self.work.secrets)
        self.assertEqual(again.plan("gw").steps, [])

    @unittest.skipUnless(AESGCM, "py3-cryptography is not installed")
    def test_saved_wifi_password(self):
        self.master = "a long master"
        self.vlans()
        self.put("wifi.conf", "guest ssid=Guests vlan=30 security=wpa3 on=gw")
        self.work.put_secret("wifi:guest", "correct horse")

        with open(self.work.logins.path, encoding="ascii") as handle:
            self.assertNotIn("horse", handle.read())

        self.work = Work(self.config, self.answer)
        self.work.unlock_for(["gw"])
        self.apply()
        self.assertEqual(self.section("wireless", "guest_radio0")["key"], "correct horse")

        # Nothing more is asked for than the master password
        self.assertTrue(all("aster password" in text for text in self.asked))

    def test_open_network_stays_off_the_air(self):
        self.vlans()
        self.work.import_switch("gw", "")
        self.assertEqual(self.config.of_kind("ssid"), [])
        self.put("wifi.conf", "guest ssid=Guests vlan=30 security=owe on=gw")
        self.assertIn("WiFi guest: the 5g radio is switched off, under Radios", self.plan().warnings)
        line = self.config.lines_of["wifi.conf"]["gw/5g"]
        self.config.put(Line("radio", line.key, {key: value for key, value in line.options.items() if key != "off"}))
        self.assertIn("WiFi OpenWrt on radio1, which is open: off", self.texts())
        self.apply()
        self.assertEqual(self.texts(), [])

    def test_radio(self):
        self.put("wifi.conf", "gw/5g channel=100 width=160 country=SE power=20")
        self.assertEqual(self.texts(), ["radio radio1: disabled 1 to -, channel 36 to 100, txpower - to 20, htmode HE80 to HE160"])
        self.apply()
        self.assertEqual(self.texts(), [])

    def test_import_joins_the_same_wifi(self):
        self.vlans()
        self.put("wifi.conf", "home ssid=Home vlan=20 security=wpa2 on=gw")
        self.work.put_secret("wifi:home", "correct horse")
        self.apply()
        self.device("ap1", files={"network": self.router.read("etc/config/network"), "wireless": self.router.read("etc/config/wireless")})
        self.work.import_switch("ap1", "home")
        self.assertEqual([line["on"] for line in self.config.of_kind("ssid")], ["gw,ap1"])
        self.assertEqual(self.texts("ap1"), [])

    # WireGuard

    def test_tunnel_between_two(self):
        self.device("office", server="10.0.50.1")
        self.put("wireguard.conf", "vpn/gw address=10.0.99.1/24 port=51820 endpoint=vpn.example.org routes=10.0.20.0/24")
        self.put("wireguard.conf", "vpn/office address=10.0.99.2/24 routes=10.0.50.0/24 keepalive=25")
        self.put("wireguard.conf", f"vpn/phone address=10.0.99.10/32 key={KEY} via=gw")
        plan = self.plan()
        self.assertTrue(any("public key is not known yet" in text for text in plan.warnings))
        self.assertTrue(any("opens UDP port 51820" in text for text in plan.warnings))
        self.apply()
        self.apply("office")
        self.assertEqual(self.texts("office"), [])
        self.assertEqual(self.texts(), [step for step in self.texts() if step.startswith("WireGuard vpn: peer office: new")])
        self.apply()
        self.assertIn("ifup vpn", self.router.log())
        peer = self.section("network", "vpn_gw", self.devices["office"])
        self.assertEqual(peer["allowed_ips"], ["10.0.99.1/32", "10.0.20.0/24", "10.0.99.10/32"])
        self.assertEqual((peer["endpoint_host"], peer["persistent_keepalive"]), ("vpn.example.org", "25"))
        self.assertEqual(peer["public_key"], self.work.states["gw"].facts["keys"]["vpn"])
        self.assertEqual(self.section("network", "vpn_office")["allowed_ips"], ["10.0.99.2/32", "10.0.50.0/24"])

        with open(os.path.join(os.environ["NETCONFIG_STATE"], "cache/gw.json"), encoding="utf-8") as handle:
            self.assertNotIn(self.section("network", "vpn")["private_key"], handle.read())

    def test_tunnel_ignored(self):
        self.put("wireguard.conf", "vpn/gw address=10.0.99.1/24 port=51820 endpoint=vpn.example.org")
        self.put("wireguard.conf", f"vpn/phone address=10.0.99.10/32 key={KEY} via=gw")
        self.apply()
        self.put("wireguard.conf", "vpn/gw address=10.0.98.1/24 port=51821 ignore=yes")
        self.assertEqual(self.texts(), [])

    @unittest.skipUnless(AESGCM, "py3-cryptography is not installed")
    def test_phone(self):
        self.put("wireguard.conf", "vpn/gw address=10.0.99.1/24 port=51820 endpoint=vpn.example.org routes=10.0.20.0/24")
        line = self.work.add_client("vpn", "phone", {"address": "10.0.99.10/32", "full": ""})

        with self.assertRaisesRegex(ConfigError, "not known yet"):
            client_text(self.work, line)

        self.apply()
        text = client_text(self.work, line)
        self.assertIn("Endpoint = vpn.example.org:51820", text)
        self.assertIn("AllowedIPs = 10.0.99.0/24, 10.0.20.0/24", text)
        self.assertEqual(len(text[1].partition(" = ")[2]), 44)
        self.assertEqual(self.section("network", "vpn_phone")["allowed_ips"], "10.0.99.10/32")
        self.config.drop(line)
        self.assertEqual(self.texts(), ["wireguard_vpn phone: removed"])

    def test_import_of_both_ends(self):
        self.test_tunnel_between_two()
        os.unlink(self.config.path("wireguard.conf"))
        self.config.load()
        self.work.import_switch("gw", "")
        self.assertEqual(sorted(self.config.lines_of["wireguard.conf"]), ["vpn/gw", "vpn/office", "vpn/phone"])
        self.assertTrue(self.config.lines_of["wireguard.conf"]["vpn/office"]["key"])
        self.work.import_switch("office", "")
        self.assertFalse(self.config.lines_of["wireguard.conf"]["vpn/office"]["key"])
        self.assertEqual(self.config.lines_of["wireguard.conf"]["vpn/office"]["routes"], "10.0.50.0/24")
        self.assertEqual([step for step in self.texts() if "WireGuard" in step], [])

    # The firewall

    def test_firewall(self):
        self.vlans()
        self.put("networks.conf", "gw/guest vlan=30 address=10.0.30.1/24")
        self.put("firewall.conf", "gw/zone/guest networks=guest input=reject output=accept forward=reject")
        self.put("firewall.conf", "gw/forward/guest-wan from=guest to=wan")
        self.put("firewall.conf", "gw/rule/guest-dns do=accept from=guest to=router port=53 DNS for guests")
        self.put("firewall.conf", "gw/rule/guest-dhcp do=accept from=guest to=router proto=udp port=67")
        self.put("firewall.conf", "gw/redirect/web from=wan proto=tcp port=443 to=lan host=10.0.20.5")
        self.apply()
        self.assertEqual(self.texts(), [])
        self.assertEqual(self.section("firewall", "rule_guest_dns"), {"name": "guest-dns", "src": "guest", "dest_port": "53", "target": "ACCEPT"})
        self.assertEqual(self.section("firewall", "redirect_web")["dest_ip"], "10.0.20.5")

        # The order of the file is that of the firewall
        lines = self.config.of_kind("rule")
        self.config.swap(lines[0], lines[1])
        self.assertEqual(self.texts(), ["the order of the rules of the firewall"])
        self.apply()
        names = [one.get("name") for one in uci.sections(self.work.states["gw"], "firewall", "rule")]
        self.assertEqual(names[-2:], ["guest-dhcp", "guest-dns"])
        self.config.drop(self.config.lines_of["firewall.conf"]["gw/rule/guest-dns"])
        self.assertEqual(self.texts(), ["rule guest-dns: removed"])

    def test_take_one_rule(self):
        state = self.work.refresh("gw")
        self.assertEqual(len(self.work.there("gw").lines), 10)
        self.work.import_router("gw", state, "gw/rule/Allow-Ping")
        self.work.import_router("gw", state, "gw/rule/Allow-DHCP-Renew")
        self.assertEqual([line.name for line in self.config.of_kind("rule")], ["Allow-DHCP-Renew", "Allow-Ping"])
        self.assertEqual(self.texts(), [])
        head, rows = view.line_rows(self.work, "gw", "rule")
        self.assertIn("NAME", head)
        self.assertEqual([row[0] for row in rows], ["line", "line", "there"])

    def test_remove_what_was_there_before(self):
        self.put("firewall.conf", "gw/rule/Allow-Ping remove=yes")
        self.assertEqual(self.texts(), ["rule Allow-Ping: removed"])
        self.assertEqual(self.work.on_devices(self.config.of_kind("rule")[0]), {"gw": "there"})
        self.apply()

        # Then the line has done what it is for
        self.assertEqual(self.config.of_kind("rule"), [])

    def test_zone_that_is_not_there(self):
        self.put("firewall.conf", "gw/rule/x do=accept from=nowhere to=router port=1")
        self.assertIn("there is no zone nowhere", self.plan().errors[0])

    # The files

    def test_lines(self):
        line = read_line("wifi.conf", 'home ssid="A \\"b\\" c" vlan=30 security=wpa2 on=gw  For all = of us', "here")
        self.assertEqual((line["ssid"], line.text), ('A "b" c', "For all = of us"))
        self.assertEqual(read_line("wifi.conf", line.write(), "here"), line)

        for file, text, wrong in (
            ("wifi.conf", "home ssid=x vlan=5000 security=wpa2 on=gw", "1 to 4094"),
            ("wifi.conf", "home ssid=x vlan=5 security=wep on=gw", "one of wpa2"),
            ("wifi.conf", "home ssid=x security=wpa2 on=gw", "vlan= is missing"),
            ("wifi.conf", "home sid=x", "unknown sid="),
            ("networks.conf", "gw/lan vlan=1 address=10.0.0.1", "size of its network"),
            ("networks.conf", "gw", "is not DEVICE/NAME"),
            ("networks.conf", "gw/a-b vlan=1 address=none", "letters, digits and _"),
            ("wireguard.conf", "vpn/x address=10.0.0.1/32 key=abc", "44 characters"),
            ("firewall.conf", "gw/rule/x do=accept from=wan to=router proto=icmp port=1", "only tcp and udp have ports"),
            ("firewall.conf", "gw/rule/x do=accept from=wan to=router port=99999", "ports like"),
        ):
            with self.assertRaisesRegex(ConfigError, wrong):
                read_line(file, text, "here")

    def test_unknown_device(self):
        with self.assertRaisesRegex(ConfigError, "nobody is no device"):
            self.put("networks.conf", "nobody/lan vlan=1 address=none")

        self.assertEqual(self.config.of_kind("network"), [])

    def test_nothing_gets_out_of_its_quotes(self):
        self.vlans()
        evil = "'; touch $(echo x) `id` #"
        self.put("wifi.conf", Line("ssid", "evil", {"ssid": evil, "vlan": "30", "security": "wpa2", "on": "gw"}).write())
        self.work.put_secret("wifi:evil", evil + "\\")
        self.apply()
        section = self.section("wireless", "evil_radio0")
        self.assertEqual((section["ssid"], section["key"]), (evil, evil + "\\"))
        self.assertEqual(self.texts(), [])

    def test_heads(self):
        for file in {kind.file for kind in KINDS.values()}:
            self.assertTrue(all(line.startswith("#") for line in head_of(file).splitlines()))

    def test_uci_show(self):
        text = "a.b=c\na.b.d='it'\\''s' 'two\nlines'\na.b.e='1'\n\na.f=g\n"
        self.assertEqual(uci.parse(text), [["b", "c", {"d": ["it's", "two\nlines"], "e": "1"}], ["f", "g", {}]])


if __name__ == "__main__":
    unittest.main()
