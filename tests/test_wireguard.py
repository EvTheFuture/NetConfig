#!/usr/bin/env python3
"""Tests of WireGuard on Linux hosts, and of QR codes: tests/test_wireguard.py"""

import json
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

import test_interfaces  # noqa: E402

from nclib import qr  # noqa: E402
from nclib.ifupdown import MAIN, Interfaces  # noqa: E402
from nclib.lines import read_line  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.model import ConfigError, SwitchError  # noqa: E402
from nclib.pages import client_lines  # noqa: E402
from nclib.wg_linux import Conf  # noqa: E402

ONE, TWO, THREE = ("ABC"[number] * 42 + "A=" for number in range(3))
PRIVATE, SHARED, OLD = ("XYZ"[number] * 42 + "A=" for number in range(3))
FILE = f"""\
# The way out
[Interface]
PrivateKey={PRIVATE}
#PrivateKey = {OLD}
Table = off
PostUp = /etc/firewall  # a comment

# Provider
[Peer]
PresharedKey = {SHARED}
PublicKey = {ONE}
AllowedIPs = 0.0.0.0/0,::/0
Endpoint = vpn.example.org:51820
PersistentKeepalive = 25

[Peer]
PublicKey = {TWO}
AllowedIPs = 10.0.99.3/32
"""
STANZA = """\
#auto wg0
iface wg0 inet static
\taddress 10.0.99.2
\tnetmask 255.255.255.0
\tpre-up wg-quick up $IFACE || exit 0
\tpost-down wg-quick down $IFACE || exit 0
"""


class Pictures(unittest.TestCase):
    """The QR codes."""

    def test_size_and_marks(self):
        rows = qr.rows_of("x" * 17)
        self.assertEqual((len(rows), {len(row) for row in rows}), (21 + 8, {21 + 8}))
        self.assertEqual(rows[0], "0" * 29)
        self.assertEqual([row[4:11] for row in rows[4:11]], ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"])
        self.assertEqual(len(qr.rows_of("x" * 18)), 25 + 8)
        self.assertEqual(len(qr.rows_of("x" * 2953)), 177 + 8)
        self.assertEqual(qr.rows_of("x" * 2954), [])

    def test_check_bytes(self):
        """The example of the standard for version 1-M."""
        data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]
        self.assertEqual(qr.check_bytes(data, 10), [196, 35, 39, 119, 235, 215, 231, 226, 93, 23])

    def test_terminal(self):
        lines = qr.picture("text")
        self.assertEqual((len(lines), {len(line) for line in lines}), (13, {25}))
        self.assertEqual(lines[0], "\u2588" * 25)

    @unittest.skipUnless(shutil.which("zbarimg"), "needs zbarimg")
    def test_a_reader_reads_it(self):
        for length in (1, 90, 330, 700):
            with self.subTest(length=length):
                text = ("[Interface]\nKey = a+b/c=\n" * 40)[:length]
                rows = qr.rows_of(text)
                dots = b"".join(bytes(dot for one in row for dot in [0 if one == "1" else 255] * 4) * 4 for row in rows)
                image = b"P5 %d %d 255\n" % (len(rows) * 4, len(rows) * 4) + dots
                done = subprocess.run(["zbarimg", "-q", "--raw", "-Sbinary", "-"], input=image, capture_output=True, check=False)

                if not done.stdout:
                    self.skipTest("this zbarimg reads no standard input")

                self.assertEqual(done.stdout.decode("utf-8"), text)


class TheFile(unittest.TestCase):
    """The files of wg-quick."""

    def test_nothing_is_lost(self):
        conf = Conf(FILE)
        self.assertEqual(conf.text(), FILE)
        self.assertEqual(list(conf.peers), [ONE, TWO])
        self.assertEqual([part.comment for part in conf.peers.values()], ["Provider", ""])
        self.assertEqual(conf.interface.get("PostUp"), "/etc/firewall")

    def test_changes(self):
        conf = Conf(FILE)
        conf.remove_peer(ONE)
        conf.peers[TWO].put("Endpoint", "10.0.20.9:1")
        conf.add_peer(THREE, "phone").put("AllowedIPs", "10.0.99.4/32")
        head = FILE[:FILE.index("# Provider")]
        self.assertEqual(conf.text(), head + f"[Peer]\nPublicKey = {TWO}\nAllowedIPs = 10.0.99.3/32\nEndpoint = 10.0.20.9:1\n\n# phone\n[Peer]\nPublicKey = {THREE}\nAllowedIPs = 10.0.99.4/32\n")


class OnAHost(test_interfaces.Case):
    """Tunnels that the host makes, saves and takes back."""

    file = ""

    def start(self):
        """Give the host a tunnel that is up, and started by hand."""
        self.host.write("etc/wireguard/wg0.conf", FILE)
        self.host.write("etc/network/interfaces", STANZA)
        environment = dict(os.environ, FAKE_ROOT=self.host.root, PATH=os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"])
        subprocess.run(["wg-quick", "up", self.host.path("etc/wireguard/wg0.conf")], env=environment, check=True)
        subprocess.run(["ip", "addr", "add", "10.0.99.2/24", "dev", "wg0"], env=environment, check=True)
        self.work.import_switch("vm", "")

    def tunnel(self, text):
        """Add or change a line."""
        self.config.put(read_line("wireguard.conf", text, "test"))

    def drop(self, key):
        """Remove a line."""
        self.config.drop(next(line for line in self.config.of_kind("tunnel") if line.key == key))

    def conf(self, name="wg0"):
        """Return the saved file."""
        return self.host.read(f"etc/wireguard/{name}.conf")

    def up(self):
        """Return the tunnels that are up."""
        return json.loads(self.host.read("wg.json") or "{}")

    def test_new(self):
        self.tunnel("vpn/vm address=10.0.99.1/24 port=51820 endpoint=vpn.example.org interface=wg0")
        self.tunnel(f"vpn/office key={ONE} address=10.0.99.5/24 routes=10.9.0.0/16 via=vm keepalive=25")
        self.assertEqual(self.texts("vm"), ["WireGuard vpn: new, address 10.0.99.1/24, port 51820", "WireGuard vpn: peer office: new, 10.0.99.5/32, 10.9.0.0/16, keepalive 25"])
        self.apply("vm")
        self.assertEqual((self.texts("vm"), self.conf(), self.work.saved("vm")), ([], "", (False, ["interfaces"])))
        self.assertEqual(self.up()["wg0"]["peers"][ONE]["nets"], ["10.0.99.5/32", "10.9.0.0/16"])
        self.assertIn(("wg0", "10.0.99.1/24"), self.net()[0])
        key = self.up()["wg0"]["private"]
        self.work.save("vm")
        self.assertTrue(self.work.refresh("vm").saved)
        self.assertEqual(self.conf(), f"[Interface]\nPrivateKey = {key}\nAddress = 10.0.99.1/24\nListenPort = 51820\n\n# office\n[Peer]\nPublicKey = {ONE}\nAllowedIPs = 10.0.99.5/32, 10.9.0.0/16\nPersistentKeepalive = 25\n")
        self.assertEqual(os.stat(self.host.path("etc/wireguard/wg0.conf")).st_mode & 0o777, 0o600)
        there = Interfaces({MAIN: self.host.read("etc/network/interfaces")})
        self.assertTrue(there.starts("wg0"))
        self.assertIn("\tpre-up wg-quick up wg0\n", there.texts()[MAIN])
        self.assertEqual(self.texts("vm"), [])

        # A peer goes with its line, and then the tunnel with its own
        self.drop("vpn/office")
        self.assertEqual(self.texts("vm"), ["WireGuard vpn: peer office: removed"])
        self.apply("vm", save=True)
        self.assertEqual((self.up()["wg0"]["peers"], "Peer" in self.conf()), ({}, False))
        self.assertFalse(any("10.9.0.0" in route for route in self.net()[1]))
        self.drop("vpn/vm")
        self.assertEqual(self.texts("vm"), ["WireGuard wg0: removed"])
        self.apply("vm", save=True)
        self.assertEqual((self.up(), self.conf(), self.texts("vm")), ({}, "", []))
        self.assertNotIn("wg0", self.host.read("etc/network/interfaces"))

    def test_import(self):
        self.config.put(read_line("interfaces.conf", "vm/wg0 address=10.0.99.2/24 start=no My words", "test"))
        self.start()
        lines = {line.key: (line.options, line.text) for line in self.config.of_kind("tunnel")}
        self.assertEqual(lines, {
            "wg0/vm": ({"address": "10.0.99.2/24", "start": "no"}, "My words"),
            "wg0/Provider": ({"endpoint": "vpn.example.org", "port": "51820", "routes": "0.0.0.0/0,::/0", "keepalive": "25", "key": ONE, "via": "vm", "noroute": "yes"}, ""),
            "wg0/peer2": ({"address": "10.0.99.3/24", "key": TWO, "via": "vm", "noroute": "yes"}, ""),
        })
        self.assertEqual([line.name for line in self.config.of_kind("interface")], ["eth0", "eth1"])
        plan = self.plan("vm")
        self.assertEqual([step.text for step in plan.steps if "WireGuard" in step.text] + plan.errors, [])

        # No secret came along, not even one in a comment
        for secret in (PRIVATE, SHARED, OLD):
            self.assertNotIn(secret, str(self.work.states["vm"].facts))

        self.assertIn(ONE, json.dumps(self.work.states["vm"].to_json()))

    def test_change(self):
        self.start()
        self.tunnel(f"wg0/phone key={THREE} address=10.0.99.4/24 via=vm")
        self.tunnel("wg0/vm address=10.0.97.2/24 start=yes port=51820")
        self.assertEqual([text for text in self.texts("vm") if "WireGuard" in text], [
            "WireGuard wg0: address 10.0.99.2/24 to 10.0.97.2/24, port 40000 to 51820", "WireGuard wg0: peer phone: new, 10.0.99.4/32", "WireGuard wg0: comes up when the host starts",
        ])
        self.apply("vm", save=True)

        # Only what is another now, with every secret where it was
        after = FILE.replace("a comment\n", "a comment\nListenPort = 51820\n")
        self.assertEqual(self.conf(), after + f"\n# phone\n[Peer]\nPublicKey = {THREE}\nAllowedIPs = 10.0.99.4/32\n")
        self.assertEqual(self.host.read("etc/netconfig.d/before" + self.host.path("etc/wireguard/wg0.conf")), FILE)
        text = self.host.read("etc/network/interfaces")
        self.assertTrue(text.startswith(STANZA.replace("#auto", "auto").replace("10.0.99.2", "10.0.97.2")))
        self.assertEqual((self.up()["wg0"]["port"], self.up()["wg0"]["peers"][ONE]["psk"]), ("51820", SHARED))
        self.assertEqual(self.texts("vm"), [])

    def test_goes_back(self):
        self.start()
        before = self.up(), self.net()
        self.tunnel(f"wg0/bad key={THREE} address=10.0.99.4/24 endpoint=nobody.invalid via=vm")
        provider = next(line for line in self.config.of_kind("tunnel") if line["key"] == ONE)
        self.tunnel(provider.write().replace(" via=vm", " via=vm remove=yes"))

        with self.assertRaisesRegex(SwitchError, "does not resolve.*as it was before"):
            self.apply("vm")

        self.undone()
        self.assertEqual((self.up(), self.net(), self.conf()), (*before, FILE))

    def test_not_up(self):
        """Only the file is changed then."""
        self.host.write("etc/wireguard/wg0.conf", FILE)
        self.host.write("etc/network/interfaces", STANZA)
        self.work.import_switch("vm", "")
        self.tunnel(f"wg0/phone key={THREE} address=10.0.99.4/24 via=vm")
        self.assertTrue(any("not up now" in text for text in self.plan("vm").warnings))
        self.apply("vm", save=True)
        self.assertEqual(self.up(), {})
        self.assertIn(THREE, self.conf())

    def test_systemd(self):
        """Without ifupdown a service starts it."""
        self.tunnel("vpn/vm address=10.0.99.1/24")
        self.work.refresh("vm")
        net = self.work.states["vm"].facts["net"]

        for manager in ("networkd", "nm", "none"):
            with self.subTest(manager=manager):
                net["manager"], net["wireguard"]["systemd"] = manager, True
                change = self.work.plan("vm").net
                self.assertEqual((change.starts, list(change.waiting), change.only_tunnels), ({"vpn": True}, ["/etc/wireguard/vpn.conf"], True))
                net["wireguard"]["systemd"] = False
                self.assertTrue(any("nothing is known" in text for text in self.work.plan("vm").warnings))

    def test_what_does_not_go(self):
        self.start()

        for text, wrong in (
            ("eth1/vm address=10.0.96.1/24", "that is no tunnel"),
            ("wg0/vm address=10.0.90.2/24", "a line in interfaces/vm.conf too"),
        ):
            with self.subTest(text=text):
                self.tunnel(text)
                self.config.put(read_line("interfaces.conf", "vm/wg0 address=none", "test"))
                self.assertRegex(" ".join(self.plan("vm").errors), wrong)

        self.config.drop(next(line for line in self.config.of_kind("interface") if line.name == "wg0"))
        self.drop("eth1/vm")
        self.work.states["vm"].facts["net"]["wireguard"]["tools"] = False
        self.assertIn("not installed", " ".join(self.work.plan("vm").errors))

        with self.assertRaises(ConfigError):
            self.tunnel("a-name-that-is-long/vm address=10.0.96.1/24")

    @unittest.skipUnless(AESGCM, "needs cryptography")
    def test_client(self):
        self.tunnel("vpn/vm address=10.0.99.1/24 port=51820 endpoint=vpn.example.org interface=wg0")
        line = self.work.add_client("vpn", "phone", {"via": "vm", "address": "10.0.99.4/24", "full": "yes"})
        self.apply("vm")
        lines = client_lines(self.work, line)
        start = lines.index("[Interface]")
        self.assertIn("\u2588" * 20, lines[0])
        self.assertIn("Endpoint = vpn.example.org:51820", lines)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", lines)

        # Nobody says that a Linux host answers questions for names
        self.assertFalse(any(row.startswith("DNS") for row in lines))
        self.assertEqual(qr.picture("\n".join(lines[start:])), lines[:start - 2])
        self.assertIn("smaller letters", lines[start - 2])

        # Without its private key there is nothing to scan
        self.tunnel(f"vpn/other key={TWO} address=10.0.99.5/24 via=vm")
        other = next(one for one in self.config.of_kind("tunnel") if one["key"] == TWO)
        self.assertEqual(client_lines(self.work, other)[0], "[Interface]")


if __name__ == "__main__":
    unittest.main()
