#!/usr/bin/env python3
"""Tests of the web page's certificate: python3 tests/test_tls.py"""

import datetime
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, ROOT]

# The path has to be set before these can be found
from web_key import Key, Passkey  # noqa: E402

from nclib.model import ConfigError  # noqa: E402
from nclib.web import accounts, server, tls  # noqa: E402

WORD = "a long password"
NAME = "net.example.org"


class Files(unittest.TestCase):
    """A directory of its own for each test."""

    def setUp(self):
        self.place = tempfile.TemporaryDirectory()
        self.addCleanup(self.place.cleanup)

        for key, name in (("NETCONFIG_DIR", "config"), ("NETCONFIG_STATE", "state")):
            old = os.environ.get(key)
            os.environ[key] = os.path.join(self.place.name, name)
            self.addCleanup(lambda key=key, old=old: os.environ.pop(key) if old is None else os.environ.update({key: old}))

    def pem(self, path):
        """Return a file."""
        with open(path, "rb") as handle:
            return handle.read()

    def given(self, names=(NAME,), days=90):
        """Return a certificate of another CA, that CA, and the key."""
        ca, ca_key = tls.make_ca(tls.clean_names(names))
        key = tls.ec.generate_private_key(tls.ec.SECP256R1())
        subject = tls.x509.Name([])
        cert = tls.sign(subject, key, ca.subject, ca_key, days, [(tls.x509.SubjectAlternativeName([tls.x509.DNSName(name) for name in names]), True)] if names else [])
        return tls.as_pem(cert), tls.as_pem(ca), tls.key_pem(key)

    def soon(self, days):
        """Make now a time some days ahead."""
        old = tls.now
        tls.now = lambda: old() + datetime.timedelta(days=days)
        self.addCleanup(setattr, tls, "now", old)


class Certificates(Files):
    """Making, installing and renewing."""

    def test_names(self):
        self.assertEqual(tls.clean_names(["Net.Example.org.", "10.0.0.5"])[:2], [NAME, "10.0.0.5"])

        for name in ("", "a b", "*.example.org", "10.0.0.555", "-x", "https://x", "a_b", "x\n"):
            with self.assertRaises(ConfigError, msg=name):
                tls.clean_names([name])

    def test_made_here(self):
        cert, ca, new = tls.make([NAME, "10.0.0.5"])
        self.assertTrue(new)
        self.assertEqual(tls.names_of(cert), [NAME, "localhost", "10.0.0.5", "127.0.0.1", "::1"])
        self.assertLess(tls.days_left(cert), 398)

        for path in (tls.cert_file(), tls.ca_file()):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

        # The same names keep the CA that the phones know, others need one
        self.assertEqual(tls.make([NAME])[1:], (ca, False))
        self.assertTrue(tls.make([NAME, "other.example"])[2])

    def test_ca_is_good_for_its_names_only(self):
        tls.make([NAME])
        ca, _, ca_key = tls.read(tls.ca_file())
        ca_path, path = (os.path.join(self.place.name, name) for name in ("ca", "cert"))

        with open(ca_path, "wb") as handle:
            handle.write(tls.as_pem(ca))

        for names, good in (([NAME], True), (["bank.example"], False), (["10.9.9.9"], False)):
            with open(path, "wb") as handle:
                handle.write(tls.as_pem(tls.write_own(names, ca, ca_key)))

            done = subprocess.run(["openssl", "verify", "-x509_strict", "-purpose", "sslserver", "-CAfile", ca_path, path], capture_output=True, text=True, check=False)
            self.assertEqual(done.returncode == 0, good, done.stderr)

    def test_renewed_before_its_end(self):
        old, ca, _ = tls.make([NAME])
        self.assertFalse(tls.renew())
        self.soon(tls.CERT_DAYS - 10)
        self.assertTrue(tls.renew())
        cert = tls.read(tls.cert_file())[0]
        self.assertEqual(tls.names_of(cert), tls.names_of(old))
        self.assertGreater(tls.days_left(cert), 300)
        self.assertEqual(tls.own_ca(cert), ca)

    def test_a_given_one_is_left_alone(self):
        tls.make([NAME])
        cert, ca, key = self.given()
        tls.install(cert + ca + key)
        self.soon(80)
        self.assertFalse(tls.renew())
        self.assertIsNone(tls.own_ca(tls.read(tls.cert_file())[0]))
        page = tls.Tls()
        self.assertIn("ends", page.warning())
        self.assertEqual(page.warning(), "")

    def test_what_is_refused(self):
        cert, ca, key = self.given()
        tls.install(key + ca + cert)
        kept = self.pem(tls.cert_file())

        # The certificate itself comes first, whatever the order was
        self.assertTrue(kept.startswith(cert))
        locked = tls.serialization.load_pem_private_key(key, None).private_bytes(tls.serialization.Encoding.PEM, tls.serialization.PrivateFormat.PKCS8, tls.serialization.BestAvailableEncryption(b"x"))
        ended = self.given(days=0)

        for data, words in (
            (b"", "0 certificates"),
            (cert, "0 keys"),
            (cert + self.given()[2], "does not belong"),
            (cert + locked, "has a password"),
            (cert.replace(b"M", b"N", 3) + key, "damaged"),
            (ended[0] + ended[2], "ended on"),
            (b"".join(self.given(names=())), "names no host"),
        ):
            with self.assertRaisesRegex(ConfigError, words):
                tls.install(data)

        self.assertEqual(self.pem(tls.cert_file()), kept)

    def test_commands(self):
        def run(*options, data=b""):
            done = subprocess.run([sys.executable, os.path.join(ROOT, "netconfig-web"), *options], input=data, capture_output=True, check=False, timeout=30)
            return done.returncode, (done.stdout + done.stderr).decode()

        self.assertIn("no certificate", run("--cert")[1])
        accounts.Users(server.users_file()).add("admin", WORD)
        code, text = run("--listen", "0.0.0.0", "--port", "0")
        self.assertEqual(code, 1)
        self.assertIn("needs a certificate", text)
        self.assertEqual(run("--make-cert", NAME)[0], 0)
        self.assertIn("SHA-256", run("--cert")[1])
        self.assertTrue(run("--ca")[1].startswith("-----BEGIN CERTIFICATE"))
        cert, _, key = self.given()
        code, text = run("--install-cert", "-", data=cert + key)
        self.assertEqual(code, 0, text)
        self.assertIn("fullchain", text)
        self.assertIn("not made here", run("--ca")[1])
        self.assertEqual(run("--remove-cert")[0], 0)
        self.assertEqual(run("--remove-cert")[0], 1)


class Page(Files):
    """The page over HTTPS."""

    def setUp(self):
        super().setUp()
        tls.make([NAME, "10.0.0.5"])
        users = accounts.Users(server.users_file())
        users.add("admin", WORD)
        self.key = Key()
        self.app = server.App(users, tls.Tls())
        self.httpd = server.Server(("127.0.0.1", 0), type("Bound", (server.Handler,), {"app": self.app}), self.app)
        self.port = self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def send(self, path, body=None, host=NAME, origin=None, **headers):
        """Send a request; return the answer, its body and the certificate."""
        context = ssl.create_default_context(cadata=self.app.tls.ca.decode())
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        plain = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        connection.sock = context.wrap_socket(plain, server_hostname=NAME)
        serial = connection.sock.getpeercert()["serialNumber"]
        where = f"{host}:{self.port}"
        text = None if body is None else json.dumps(body)
        every = {"Host": where, "X-Netconfig-Proof": self.key.proof("GET" if body is None else "POST", path, text or ""), **headers}

        if body is not None:
            every.update({"Origin": origin or f"https://{where}", "Content-Type": "application/json"})

        connection.request("GET" if body is None else "POST", path, text, every)
        answer = connection.getresponse()
        raw = answer.read()
        connection.close()
        return answer, raw, serial

    def login(self, password=WORD, user="admin", **more):
        """Log in; return the answer."""
        return self.send("/api/login", {"user": user, "password": password, "key": self.key.text}, **more)[0]

    def test_login(self):
        answer = self.login()
        self.assertEqual(answer.status, 200)
        cookie = answer.getheader("Set-Cookie")
        self.assertTrue(cookie.startswith("__Host-netconfig_session="))
        self.assertIn("; Secure", cookie)
        self.assertEqual(self.send("/api/session", Cookie=cookie.split(";")[0])[0].status, 200)

    def test_passkey_of_a_name(self):
        def ask(path, body=None):
            """Send a request; return the code and the answer."""
            answer, raw, _ = self.send(path, body, Cookie=cookie, **{"X-Netconfig-Token": token})
            return answer.status, json.loads(raw)

        cookie, token = self.login().getheader("Set-Cookie").split(";")[0], ""
        token = ask("/api/session")[1]["token"]
        phone = Passkey(f"https://{NAME}:{self.port}", NAME)
        made = ask("/api/new_passkey", {"password": WORD})[1]
        self.assertEqual(made["host"], NAME)
        self.assertEqual(ask("/api/add_passkey", phone.make(made))[0], 200)
        cookie = ""
        login = {"key": self.key.text, "passkey": phone.sign(ask("/api/session")[1]["passkey"])}
        self.assertEqual(ask("/api/login", login)[0], 200)

        # At another name of the page there is none to offer
        self.assertIsNone(json.loads(self.send("/api/session", host="localhost")[1])["passkey"])

    def test_names(self):
        for host, code in ((NAME, 200), (NAME.upper(), 200), ("10.0.0.5", 200), ("[::1]", 200), ("localhost", 200), ("evil.example", 421), ("[x]", 421), ("", 421)):
            self.assertEqual(self.send("/", host=host)[0].status, code, host)

        # http, another port and another host are other pages
        for origin in (f"http://{NAME}:{self.port}", f"https://{NAME}:8480", "https://evil.example", "null"):
            self.assertEqual(self.login(origin=origin).status, 403, origin)

    def test_ca_for_phones(self):
        answer, raw, _ = self.send("/ca.crt")
        self.assertEqual(answer.getheader("Content-Type"), "application/x-x509-ca-cert")
        self.assertEqual(raw, tls.as_pem(tls.read(tls.ca_file())[0]))
        self.assertNotIn(b"PRIVATE", raw)

    def test_plain_http(self):
        for host, code in ((f"{NAME}:{self.port}", 307), ("evil.example", 421)):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            connection.request("GET", "/", headers={"Host": host})
            answer = connection.getresponse()
            self.assertEqual(answer.status, code)
            self.assertEqual(answer.getheader("Location"), f"https://{host}/" if code == 307 else None)
            connection.close()

    def test_new_certificate_while_running(self):
        first = self.send("/")[2]
        tls.make([NAME])
        self.app.tend_certificate()
        second = self.send("/")[2]
        self.assertNotEqual(first, second)

        # A damaged one changes nothing
        with open(tls.cert_file(), "wb") as handle:
            handle.write(b"nothing")

        self.app.tend_certificate()
        self.assertIn("not used", self.app.said)
        self.assertEqual(self.send("/")[2], second)

    def test_silent_connections_do_not_block(self):
        silent = [socket.create_connection(("127.0.0.1", self.port)) for _ in range(server.FROM_ONE - 5)]
        self.assertEqual(self.send("/")[0].status, 200)

        # More than that from one address are closed at once
        silent += [socket.create_connection(("127.0.0.1", self.port), timeout=5) for _ in range(5)]
        time.sleep(0.3)
        late = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.assertEqual(late.recv(1), b"")

        for one in [*silent, late]:
            one.close()

        until = time.monotonic() + 5

        while self.httpd.counts and time.monotonic() < until:
            time.sleep(0.05)

        self.assertFalse(self.httpd.counts)
        self.assertEqual(self.send("/")[0].status, 200)

    def test_many_guesses_at_once(self):
        got = []
        threads = [threading.Thread(target=lambda: got.append(self.login("wrong password").status)) for _ in range(20)]

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()

        self.assertEqual((got.count(401), got.count(429)), (accounts.TRIES, 20 - accounts.TRIES))
        self.assertEqual(self.login().status, 429)

        with open(os.path.join(os.environ["NETCONFIG_STATE"], "web-audit.log"), encoding="utf-8") as handle:
            text = handle.read()

        self.assertEqual(text.count("login failed"), accounts.TRIES)
        self.assertLessEqual(text.count("too many"), 2)

    def test_others_do_not_lock_out_the_user(self):
        self.assertEqual(self.login().status, 200)

        for _ in range(accounts.TRIES):
            self.app.limiter.fail("user:admin")

        self.assertEqual(self.login().status, 200)
        self.app.known.clear()
        self.assertEqual(self.login().status, 429)

    def test_what_failures_are_counted_for(self):
        self.assertEqual(accounts.net_of("::ffff:10.0.0.7"), "10.0.0.7")
        self.assertEqual(accounts.net_of("2001:db8::1"), accounts.net_of("2001:db8::2"))
        self.assertNotEqual(accounts.net_of("10.0.0.7"), accounts.net_of("10.0.0.8"))
        self.assertEqual(accounts.net_of("fe80::1%eth0"), "fe80::/64")


if __name__ == "__main__":
    unittest.main()
