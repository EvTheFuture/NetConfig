#!/usr/bin/env python3
"""Tests of finding out what a new device is: python3 tests/test_detect.py"""

import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_routes  # noqa: E402
import test_web  # noqa: E402
from fake_linux import FakeLinux  # noqa: E402
from fake_netgear import FakeNetgear  # noqa: E402
from fake_openwrt import FakeOpenWrt  # noqa: E402
from fake_switch import FakeSwitch  # noqa: E402
from test_lists import Script  # noqa: E402

from nclib import detect as detect_module  # noqa: E402
from nclib.config import Config  # noqa: E402
from nclib.detect import detect  # noqa: E402
from nclib.drivers import labels  # noqa: E402
from nclib.routes import free_port  # noqa: E402
from nclib.work import Work  # noqa: E402

# Nothing here is far away, so nobody has to be waited for that long
detect_module.BANNER_S = 0.3
detect_module.ANSWER_S = 2

LUCI = b'<html><head><meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" /></head></html>'


class Case(unittest.TestCase):
    """An empty directory for the files, and devices of all kinds."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.ssh("fake_openwrt.py")
        self.addCleanup(os.environ.pop, "NETCONFIG_SSH", None)

    @staticmethod
    def ssh(name):
        """Choose what is ssh."""
        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, name)

    def omada(self):
        """Start an Omada switch."""
        switch = FakeSwitch("sw1", {1: ("VLAN1", {port: "U" for port in range(1, 11)})})
        self.addCleanup(switch.server.server_close)
        return switch

    def netgear(self):
        """Start a Netgear switch."""
        switch = FakeNetgear()
        self.addCleanup(switch.server.server_close)
        return switch

    def web(self, pages, context=None):
        """Start a web server with pages, or with places to send on to.

        Return its address, and the list of the paths it was asked for.
        """
        asked = []

        class Handler(http.server.BaseHTTPRequestHandler):
            """Answer with one of the pages."""

            def log_message(self, *args):
                """Stay quiet."""

            def do_GET(self):
                """Send a page."""
                asked.append(self.path)
                page = pages.get(self.path)
                self.send_response(404 if page is None else 302 if isinstance(page, str) else 200)

                if isinstance(page, str):
                    self.send_header("Location", page)

                self.end_headers()
                self.wfile.write(page if isinstance(page, bytes) else b"")

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)

        # A browser that leaves in the middle is no reason for a trace
        server.handle_error = lambda *args: None

        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)

        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"127.0.0.1:{server.server_port}", asked

    def speaker(self, line):
        """Start a server that says a line first, like that of ssh."""
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def serve():
            """Say it to everybody."""
            while True:
                try:
                    connection = server.accept()[0]
                except OSError:
                    return

                connection.sendall(line)
                connection.close()

        threading.Thread(target=serve, daemon=True).start()
        return f"127.0.0.1:{server.getsockname()[1]}"

    def certificate(self):
        """Return a context with a certificate that nobody trusts."""
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=switch", "-keyout", f"{self.dir.name}/key", "-out", f"{self.dir.name}/crt"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{self.dir.name}/crt", f"{self.dir.name}/key")
        return context


class Look(Case):
    """What is found at an address."""

    def test_switches(self):
        for switch, kind in ((self.omada(), "omada-es"), (self.netgear(), "netgear-gs")):
            with self.subTest(kind):
                found = detect("new", switch.address)
                self.assertEqual((found.kind, found.sure, found.options), (kind, True, {}))
                self.assertEqual((switch.logins, switch.writes), (0, []))

    def test_ssh_with_a_key(self):
        router = FakeOpenWrt("gw")
        self.addCleanup(router.close)
        found = detect("new", router.address)
        self.assertEqual((found.kind, found.sure), ("openwrt", True), found.notes)
        self.assertIn("OpenWrt 25.12.7", found.notes[-1])
        host = FakeLinux("vm")
        self.addCleanup(host.close)
        self.ssh("fake_linux.py")
        found = detect("new", host.address)
        self.assertEqual((found.kind, found.sure), ("linux", True), found.notes)
        self.assertIn("Alpine", found.notes[-1])

    def test_ssh_without_a_key(self):
        """Then only the greeting is known, and that is no proof."""
        script = os.path.join(self.dir.name, "ssh")

        with open(os.open(script, os.O_WRONLY | os.O_CREAT, 0o700), "w", encoding="utf-8") as handle:
            handle.write('#!/bin/sh\n[ -z "$SSH_ASKPASS" ] || exit 9\necho "root@x: Permission denied (publickey)." >&2\nexit 255\n')

        os.environ["NETCONFIG_SSH"] = script

        for line, kind in ((b"SSH-2.0-dropbear\r\n", "openwrt"), (b"SSH-2.0-OpenSSH_10.2\r\n", "linux"), (b"SSH-2.0-Cisco-1.25\r\n", "")):
            with self.subTest(line):
                found = detect("new", self.speaker(line))
                self.assertEqual((found.kind, found.sure), (kind, False))
                self.assertIn("no key fits", " ".join(found.notes))

    def test_unknown(self):
        found = detect("new", self.web({"/": b"<title>A\nprinter \x1b[31m</title>"})[0])
        self.assertEqual((found.kind, found.sure), ("", False))
        self.assertEqual(found.notes, ["web page (http): A printer [31m", "netconfig knows no such device"])

        # Another switch of Netgear, with a login of its own
        page = b'<form action="/base/cheetah_login.html"><input type="password" name="pwd"></form>'
        self.assertEqual(detect("new", self.web({"/": page})[0]).kind, "")

    def test_nothing(self):
        found = detect("new", f"127.0.0.1:{free_port()}")
        self.assertEqual((found.kind, found.sure), ("", False))
        self.assertIn("nothing answers", found.notes[0])

    def test_sent_on(self):
        """Another page of the same device counts, another device does not."""
        page = b'<title>Easy Managed Switch</title><script src="js/main.js"></script>'
        self.assertTrue(detect("new", self.web({"/": "/index.html", "/index.html": page})[0]).sure)
        other, asked = self.web({"/": page})
        self.assertFalse(detect("new", self.web({"/": f"http://{other}/"})[0]).sure)
        self.assertEqual(asked, [])
        around, asked = self.web({"/": "/"})
        self.assertFalse(detect("new", around).sure)
        self.assertLess(len(asked), 20)

    def test_luci_at_a_port(self):
        """The port of a web page is not one for ssh."""
        self.assertFalse(detect("new", self.web({"/": LUCI})[0]).sure)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_https(self):
        page = b'<title>Easy Managed Switch</title><script src="js/main.js"></script>'
        found = detect("new", self.web({"/": page}, self.certificate())[0])
        self.assertEqual((found.kind, found.sure, found.options, found.odd_certificate), ("omada-es", True, {"https": "yes"}, True))


class Through(test_routes.Jump):
    """Through a real jump host. The tests of the class are run elsewhere."""

    def test_detect(self):
        switch = self.switch()
        jump = f"{test_routes.USER}@127.0.0.1:{self.jump_port}"
        self.assertEqual(detect("sw1", switch.address, jump).kind, "omada-es")
        found = detect("ap1", self.device()[1], jump, test_routes.USER)
        self.assertEqual((found.kind, found.sure), ("openwrt", True), found.notes)
        closed = f"127.0.0.1:{free_port()}"
        self.assertIn("cannot reach", detect("x", closed, jump).notes[-1])
        self.assertIn("jump host", detect("x", closed, f"{test_routes.USER}@{closed}").notes[0])


for one in dir(test_routes.Jump):
    if one.startswith("test_"):
        setattr(Through, one, None)


class Screen(Case):
    """Adding a switch in the full screen."""

    def setUp(self):
        super().setUp()
        self.config = Config()
        self.asked = []
        self.work = Work(self.config, self.answer)
        self.screen = Script(self.work)

    def answer(self, _, question):
        """Answer a question for a password."""
        self.asked.append(question)
        return "" if "aster password" in question else "Secret-12345"

    def add(self, *keys):
        """Add a switch with these keys."""
        self.screen.keys = list(keys)
        self.screen.add_switch()
        self.assertEqual(self.screen.keys, [])

    def test_known(self):
        # Directly, on its own, and the user
        self.add("sw1", self.omada().address, "enter", "enter", "admin")
        self.assertEqual(self.config.switches["sw1"].kind, "omada-es")
        self.assertIn("sw1", self.work.states)
        self.add("sw2", self.netgear().address, "enter", "enter")
        self.assertEqual(self.config.switches["sw2"].kind, "netgear-gs")
        self.assertIn("sw2", self.work.states)
        router = FakeOpenWrt("gw")
        self.addCleanup(router.close)
        self.add("gw", router.address, "enter")
        self.assertEqual(self.config.switches["gw"].kind, "openwrt")
        self.assertNotIn("What is gw?", [title for title, _ in self.screen.boxes])

    def test_unknown(self):
        address = f"127.0.0.1:{free_port()}"
        self.add("sw1", address, "enter", "esc")
        self.assertEqual(self.config.switches, {})
        title, lines = self.screen.boxes[-1]
        lines = [line.strip() for line in lines if line]
        self.assertEqual((title, lines[:4]), ("What is sw1?", list(labels().values())))
        self.assertIn("nothing answers", lines[-1])

        # It can be added all the same, no user for a Netgear. The
        # last Enter closes the box that says why the login failed
        self.add("sw1", address, "enter", "enter", "enter", "enter")
        self.assertEqual(self.config.switches["sw1"].kind, "netgear-gs")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_certificate(self):
        page = b'<title>Easy Managed Switch</title><script src="js/main.js"></script>'
        address = self.web({"/": page}, self.certificate())[0]
        self.add("sw1", address, "enter", "n")
        self.assertEqual((self.config.switches, self.asked), ({}, []))
        self.add("sw1", address, "enter", "y", "enter", None)
        options = self.config.switches["sw1"].options
        self.assertEqual((options["https"], options["insecure"]), ("yes", "yes"))


class Page(test_web.Web, Case):
    """The same on the web page."""

    def setUp(self):
        super().setUp()
        self.serve()
        self.assertEqual(self.page.login(), 200)

    def test_look(self):
        switch = self.omada()
        found = self.job("/api/look", {"address": switch.address})["found"]
        self.assertEqual((found["kind"], found["sure"], found["https"], found["warning"]), ("omada-es", True, False, ""))
        self.assertEqual(Config().switches, {})
        self.good("/api/add", {"name": "sw1", "address": switch.address, "kind": found["kind"], "https": True, "insecure": True})
        self.assertEqual(Config().switches["sw1"].options, {"https": "yes", "insecure": "yes"})
        self.assertFalse(self.job("/api/look", {"address": f"127.0.0.1:{free_port()}"})["found"]["sure"])
        self.assertEqual([one["kind"] for one in self.good("/api/state")["kinds"]], list(labels()))


if __name__ == "__main__":
    unittest.main()
