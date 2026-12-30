#!/usr/bin/env python3
"""Tests of the ways to a device: python3 tests/test_routes.py

Those through a jump host use real ssh servers of this computer, on ports of
their own, and are skipped where sshd is not installed.
"""

import getpass
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from fake_openwrt import FakeOpenWrt  # noqa: E402
from fake_switch import FakeSwitch  # noqa: E402

from nclib import view  # noqa: E402
from nclib.config import Config  # noqa: E402
from nclib.drivers.openwrt import OpenWrt  # noqa: E402
from nclib.model import ConfigError, LoginError, SwitchError  # noqa: E402
from nclib.routes import free_port, read_routes, split_address, write_routes  # noqa: E402
from nclib.work import Work  # noqa: E402

SSHD = shutil.which("sshd") or shutil.which("sshd", path="/usr/sbin:/usr/local/sbin")
USER = getpass.getuser()


def routes_of(address, words):
    """Return the routes of a line as plain values."""
    return [(route.name, route.address, route.via, route.wait) for route in read_routes(address, words.split(), "test")]


class Words(unittest.TestCase):
    """What a line of switches.conf says about the way."""

    def test_routes(self):
        self.assertEqual(routes_of("10.0.0.1", ""), [("primary", "10.0.0.1", "", 5)])
        self.assertEqual(routes_of("10.0.0.1", "wait=1 alt=10.9.0.1 alt-wait=2 alt=10.0.0.1 alt-via=root@gw,admin@in:2222"), [
            ("primary", "10.0.0.1", "", 1), ("alt", "10.9.0.1", "", 2), ("alt2", "10.0.0.1", "root@gw,admin@in:2222", 5),
        ])

        # Only another jump host: the address stays; its place does not count
        self.assertEqual(routes_of("10.0.0.1", "via=a alt-via=b")[1], ("alt", "10.0.0.1", "b", 5))
        self.assertEqual(len(routes_of("10.0.0.1", "alt-via=b alt=10.9.0.1")), 2)

        # The port of the usual address counts for the others too
        self.assertEqual([route[1] for route in routes_of("10.0.0.1:2222", "alt=10.9.0.1 alt=10.9.0.2:22 alt=fd00::1")], ["10.0.0.1:2222", "10.9.0.1:2222", "10.9.0.2:22", "[fd00::1]:2222"])

    def test_wrong(self):
        for words in ("via=a,,b", "via=", "via=-oProxyCommand=x", "via=a,-b", "via=root@-b", "wait=x", "wait=0", "alt=", "alt=root@10.0.0.2", "alt-via=a alt-via=b", "alt-wait=1 alt-wait=2"):
            with self.subTest(words), self.assertRaises(ConfigError):
                read_routes("10.0.0.1", words.split(), "test")

    def test_split(self):
        for text, found in (("a", ("a", 22)), ("a:80", ("a", 80)), ("fd00::1", ("fd00::1", 22)), ("[fd00::1]", ("fd00::1", 22)), ("[fd00::1]:80", ("fd00::1", 80))):
            self.assertEqual(split_address(text, 22), found)


class Case(unittest.TestCase):
    """An empty directory for the files."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.config = Config()
        self.said = []
        self.asked = []
        self.restart()

    def restart(self):
        """Start the program again."""
        self.work = Work(self.config, self.answer)
        self.work.tell = self.said.append

    def answer(self, _, question):
        """Answer a question for a password."""
        self.asked.append(question)
        return "" if "aster password" in question else "Secret-12345"

    def line(self, text):
        """Write switches.conf."""
        os.makedirs(self.config.directory, exist_ok=True)

        with open(self.config.path("switches.conf"), "w", encoding="utf-8") as handle:
            handle.write(text + "\n")

        self.config.load()

    def switch(self):
        """Return a stand-in for an Omada switch."""
        switch = FakeSwitch("sw1", {1: ("VLAN1", {port: "U" for port in range(1, 11)})})
        self.addCleanup(switch.server.server_close)
        return switch


class Direct(Case):
    """Other addresses, without a jump host."""

    def test_line_stays(self):
        words = "wait=1 alt=10.9.0.1 alt-wait=2 alt=10.0.0.1 alt-via=root@gw"
        self.line(f"sw1 10.0.0.1 {words}")
        switch = self.config.switches["sw1"]
        self.config.put_switch("sw1", switch.address, dict(switch.options, user="me"))
        self.assertEqual(self.config.lines("switches.conf")[0].split(None, 2)[2], f"{words} user=me")
        routes = self.config.switches["sw1"].routes
        self.config.put_switch("sw1", switch.address, {**switch.options, **write_routes(routes)})
        self.assertEqual(self.config.switches["sw1"].routes, routes)
        routes.pop(1)
        self.config.put_switch("sw1", switch.address, {**switch.options, **write_routes(routes)})
        self.assertEqual([route.via for route in self.config.switches["sw1"].routes], ["", "root@gw"])

    def test_alternative(self):
        switch = self.switch()
        self.line(f"sw1 127.0.0.1:{free_port()} wait=1 alt=127.0.0.1:{free_port()} alt={switch.address}")
        self.work.refresh("sw1")
        self.assertEqual(len(self.said), 3)
        self.assertIn("does not answer", self.said[0])
        self.assertIn(f"taking the alternative, {switch.address}", self.said[2])
        self.assertIn(f"reached by {switch.address}", view.overview(self.work)[1][0][4])

        # The next time it is the first, also after a restart
        self.said.clear()
        self.restart()
        self.work.refresh("sw1")
        self.assertEqual(len(self.said), 1)

        self.work.route = "primary"

        with self.assertRaisesRegex(SwitchError, "no answer"):
            self.work.refresh("sw1")

        self.work.route = "alt7"

        with self.assertRaisesRegex(SwitchError, "no route alt7 .its routes: primary alt alt2"):
            self.work.refresh("sw1")

    def test_none(self):
        self.line(f"sw1 127.0.0.1:{free_port()} alt=127.0.0.1:{free_port()}")

        with self.assertRaisesRegex(SwitchError, "neither route answered: .*refused; .*refused"):
            self.work.refresh("sw1")

        self.assertEqual(self.asked, [])


@unittest.skipUnless(SSHD and shutil.which("ssh"), "needs ssh and sshd")
class Jump(Case):
    """Through real ssh servers."""

    def setUp(self):
        super().setUp()
        self.top = self.dir.name

        for name in ("client", "wrong", "host-jump", "host-inner", "host-ap1", "host-new"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(self.top, name)], check=True)

        # The files of the user are not touched
        self.known = os.path.join(self.top, "known")
        self.write("config", f"Host *\n    IdentityFile {self.top}/client\n    IdentitiesOnly yes\n    UserKnownHostsFile {self.known}\n    GlobalKnownHostsFile /dev/null\n")
        self.write("ssh", f'#!/bin/sh\nexec ssh -F {self.top}/config "$@"\n', 0o700)
        os.environ["NETCONFIG_SSH"] = os.path.join(self.top, "ssh")
        self.addCleanup(os.environ.pop, "NETCONFIG_SSH")
        self.jump, self.jump_port = self.server("jump")
        settle, undo = OpenWrt.settle_s, OpenWrt.undo_s
        self.addCleanup(lambda: (setattr(OpenWrt, "settle_s", settle), setattr(OpenWrt, "undo_s", undo)))
        OpenWrt.settle_s, OpenWrt.undo_s = 0, 30

    def tearDown(self):
        # Nothing stays open
        left = subprocess.run(["pgrep", "-af", f"^ssh -F {self.top}"], capture_output=True, text=True, check=False).stdout
        self.assertEqual(left, "")

    def write(self, name, text, mode=0o600):
        """Write a file of the test."""
        path = os.path.join(self.top, name)

        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8") as handle:
            handle.write(text)

        return path

    def server(self, name, more="", key=None, port=None):
        """Start an ssh server; return it and its port."""
        port = port or free_port()
        config = self.write(f"sshd-{name}", f"ListenAddress 127.0.0.1\nPort {port}\nHostKey {self.top}/{key or f'host-{name}'}\nAuthorizedKeysFile {self.top}/client.pub\nStrictModes no\nPidFile none\nPermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n{more}")

        if os.getuid() == 0:
            os.makedirs("/run/sshd", exist_ok=True)

        server = subprocess.Popen([SSHD, "-D", "-f", config, "-E", os.path.join(self.top, f"{name}.log")])
        self.addCleanup(lambda: (server.kill(), server.wait()))

        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.05)

        return server, port

    def logins(self, name):
        """Return how many logins an ssh server had."""
        with open(os.path.join(self.top, f"{name}.log"), encoding="utf-8") as handle:
            return handle.read().count("Accepted publickey")

    def device(self):
        """Start an OpenWrt device; return it and its address."""
        device = FakeOpenWrt("ap1")
        self.addCleanup(device.close)
        command = f'{sys.executable} {HERE}/fake_openwrt.py {device.address} "$SSH_ORIGINAL_COMMAND"'
        return device, f"127.0.0.1:{self.server('ap1', f'ForceCommand {command}')[1]}"

    def test_switch(self):
        switch = self.switch()
        self.line(f"sw1 {switch.address} via={USER}@127.0.0.1:{self.jump_port}")
        self.work.refresh("sw1")
        self.assertEqual(self.logins("jump"), 1)
        self.assertEqual(self.work.states["sw1"].hostname, "sw1")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_https(self):
        """The certificate is that of the switch, not of this computer."""
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", f"{self.top}/tls.key", "-out", f"{self.top}/tls.crt"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{self.top}/tls.crt", f"{self.top}/tls.key")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.switch().server.RequestHandlerClass)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        way = f"localhost:{server.server_port} https=yes via={USER}@127.0.0.1:{self.jump_port}"
        self.line(f"sw1 {way}")

        with self.assertRaisesRegex(SwitchError, "certificate verify failed"):
            self.work.refresh("sw1")

        # With the certificate trusted its name has to fit, and it does
        os.environ["SSL_CERT_FILE"] = f"{self.top}/tls.crt"
        self.addCleanup(os.environ.pop, "SSL_CERT_FILE")
        self.work.refresh("sw1")

    def test_two_jump_hosts(self):
        switch = self.switch()
        inner = self.server("inner")[1]
        self.line(f"sw1 {switch.address} via={USER}@127.0.0.1:{self.jump_port},{USER}@127.0.0.1:{inner}")
        self.work.refresh("sw1")
        self.assertEqual((self.logins("jump"), self.logins("inner")), (1, 1))

        with open(self.known, encoding="utf-8") as handle:
            self.assertEqual({line.split()[0] for line in handle}, {f"[127.0.0.1]:{self.jump_port}", f"[127.0.0.1]:{inner}"})

    def test_openwrt(self):
        device, address = self.device()
        self.line(f"ap1 {address} type=openwrt user={USER} via={USER}@127.0.0.1:{self.jump_port}")
        self.work.import_switch("ap1", "")
        self.assertEqual(self.logins("jump"), 1)
        self.assertGreater(self.logins("ap1"), 1)
        self.config.put_line("networks.conf", "", "ap1/new", "ap1/new address=10.0.77.1/24 device=lan4")
        self.work.refresh("ap1")
        self.work.apply("ap1", [step.text for step in self.work.plan("ap1").steps], self.said.append)
        self.assertIn("10.0.77.1", device.read("etc/config/network"))

        # The key of the device is known by its name
        with open(self.known, encoding="utf-8") as handle:
            self.assertIn("ap1", {line.split()[0] for line in handle})

    def test_tunnel_breaks(self):
        address = self.device()[1]
        self.line(f"ap1 {address} type=openwrt user={USER} via={USER}@127.0.0.1:{self.jump_port}")
        driver = self.work.connect("ap1")
        driver.through.control("exit", *driver.through.open_hops[0])
        self.assertEqual(driver.read().hostname, "ap1")
        self.work.leave(driver)
        self.assertEqual(self.logins("jump"), 2)

    def test_alternative_through_jump(self):
        address = self.device()[1]
        self.line(f"ap1 127.0.0.1:{free_port()} type=openwrt user={USER} wait=1 alt={address} alt-via={USER}@127.0.0.1:{self.jump_port}")
        self.work.refresh("ap1")
        self.assertIn("taking the alternative", self.said[-1])

    def test_wrong_ways(self):
        switch = self.switch()
        jump = f"{USER}@127.0.0.1:{self.jump_port}"
        closed = f"127.0.0.1:{free_port()}"
        strict = self.server("inner", "AllowTcpForwarding no")[1]

        for line, words in (
            (f"sw1 {closed} via={jump}", f"{jump} cannot reach {closed}: connect failed: Connection refused"),
            (f"sw1 {switch.address} via={USER}@{closed}", "Connection refused"),
            (f"sw1 {switch.address} via={USER}@127.0.0.1:{strict}", "does not allow forwarding"),
            (f"sw1 {switch.address} via={jump},{USER}@{closed}", f"{jump} cannot reach {USER}@{closed}"),
            (f"sw1 {closed} via={jump} alt=127.0.0.1:{free_port()}", f"neither route answered: .*{jump} cannot reach"),
        ):
            with self.subTest(line):
                self.line(line)

                with self.assertRaisesRegex(SwitchError, words.replace("[", "\\[")):
                    self.work.refresh("sw1")

        self.write("config", f"Host *\n    IdentityFile {self.top}/wrong\n    IdentitiesOnly yes\n    UserKnownHostsFile {self.known}\n")
        self.line(f"sw1 {switch.address} via={jump}")

        with self.assertRaisesRegex(SwitchError, "no ssh key fits"):
            self.work.refresh("sw1")

    def test_changed_key(self):
        """Another device at the address is no reason for another route."""
        address = self.device()[1]
        other = self.server("other", key="host-new")[1]
        jump = f"{USER}@127.0.0.1:{self.jump_port}"
        self.line(f"ap1 {address} type=openwrt user={USER} via={jump}")
        self.work.refresh("ap1")
        self.line(f"ap1 127.0.0.1:{other} type=openwrt user={USER} via={jump} alt={address}")

        with self.assertRaisesRegex(SwitchError, "ssh-keygen -R 'ap1'"):
            self.work.refresh("ap1")

    def test_password_not_for_jump(self):
        """The password of a device is asked for, and never sent elsewhere."""
        port = self.server("other", key="host-new")[1]
        self.line(f"ap1 127.0.0.1:{port} type=openwrt user=nobody-{USER} via={USER}@127.0.0.1:{self.jump_port}")

        with self.assertRaises(LoginError):
            self.work.refresh("ap1")

        self.assertIn("password for the user", self.asked[-1])
        self.assertEqual(self.logins("jump"), 1)


if __name__ == "__main__":
    unittest.main()
