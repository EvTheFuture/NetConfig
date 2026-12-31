#!/usr/bin/env python3
"""Tests of codes, passkeys and remembered browsers: python3 tests/test_strong.py"""

import json
import os
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_web  # noqa: E402
from web_key import Key, Passkey  # noqa: E402

from nclib.model import ConfigError  # noqa: E402
from nclib.web import accounts, server, strong  # noqa: E402

WORD = test_web.WORD


class Codes(unittest.TestCase):
    """The codes alone."""

    def test_of_the_rfc(self):
        # The key and the last six digits of RFC 6238, appendix B
        key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

        for when, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
            self.assertEqual(strong.totp(key, when // 30), code)

    def test_names_of_browsers(self):
        for agent, name in (("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux"), ("Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36", "Chrome on Android"), ("", "A browser")):
            self.assertEqual(strong.browser_name(agent), name)


@unittest.skipUnless(strong.usable(), "needs cryptography")
class Logins(test_web.Web, unittest.TestCase):
    """The page with an account that has more than a password."""

    write = test_all.Case.write

    def setUp(self):
        test_all.Case.setUp(self)
        self.serve()
        self.assertEqual(self.page.login(), 200)
        self.origin = f"http://localhost:{self.page.port}"

    def other(self):
        """Return another browser."""
        return test_web.Browser(self.page.port)

    def code(self, key, steps=0):
        """Return a code that was not used yet."""
        self.app.strong.change("admin", lambda one: one["totp"].update(step=0))
        return strong.totp(key, int(time.time() // 30) + steps)

    def totp(self):
        """Set up codes; return the key and the recovery codes."""
        made = self.good("/api/new_totp", {"password": WORD})
        self.bad(409, "not the code", "/api/set_totp", {"code": "abc"})
        self.assertFalse(self.app.strong.needs_second("admin"))
        codes = self.good("/api/set_totp", {"code": strong.totp(made["key"], int(time.time() // 30))})["codes"]
        return made["key"], codes

    def passkey(self):
        """Add a passkey."""
        phone = Passkey(self.origin)
        self.good("/api/add_passkey", {**phone.make(self.good("/api/new_passkey", {"password": WORD})), "name": "phone"})
        return phone

    def ask(self, browser):
        """Return what a passkey has to sign for a login."""
        return browser.send("/api/session")[1]["passkey"]

    def test_a_code_is_asked_for(self):
        self.bad(403, "again", "/api/new_totp", {})
        key, codes = self.totp()
        self.assertEqual(len(set(codes)), strong.CODES)
        one = self.other()
        code, values = one.send("/api/login", {"user": "admin", "password": WORD, "key": one.key.text})
        self.assertEqual((code, values["second"]), (401, {"code": True, "passkey": None}))
        self.assertEqual(one.send("/api/state")[0], 401)

        # A wrong password tells nothing about the code
        self.assertNotIn("second", one.send("/api/login", {"user": "admin", "password": "wrong password", "key": one.key.text})[1])
        now = self.code(key)
        self.assertEqual(one.login(code=now), 200)
        self.assertEqual(self.other().login(code=now), 401)
        self.assertEqual(self.other().login(code=self.code(key, -5)), 401)

        # A recovery code is good once
        self.assertEqual(self.other().login(code=codes[0].upper().replace("-", " ")), 200)
        self.assertEqual(self.other().login(code=codes[0]), 401)
        self.assertEqual(self.good("/api/strong")["codes"], strong.CODES - 1)
        fresh = self.good("/api/recovery", {})["codes"]
        self.assertEqual(self.other().login(code=codes[1]), 401)
        self.assertEqual(self.other().login(code=fresh[1]), 200)
        self.good("/api/drop_totp", {})
        self.assertEqual(self.other().login(), 200)
        self.assertEqual(self.good("/api/strong")["codes"], 0)

    def test_guessing_codes(self):
        key, _ = self.totp()
        self.app.known.clear()

        # The right password in between does not start the count again
        for _ in range(accounts.TRIES):
            self.assertEqual(self.other().login(code="000000x"), 401)
            self.other().login()

        self.assertEqual(self.other().login(code=self.code(key)), 429)

    def test_a_copied_cookie(self):
        thief = self.other()
        thief.cookie, thief.token = self.page.cookie, self.page.token
        self.assertEqual(thief.send("/api/state")[0], 401)
        self.assertEqual(thief.send("/api/state", X_Netconfig_Proof=None)[0], 401)
        self.assertEqual(thief.send("/api/location", {"names": ["sw1"], "location": "x"})[0], 401)

        # It does not keep the login alive either
        session = next(iter(self.app.sessions.live.values()))
        before = session.used = session.used - 100
        thief.send("/api/state")
        self.assertEqual(session.used, before)

        # A signed request is good for itself, once and for a short time
        proof = self.page.key.proof("GET", "/api/state")
        self.assertEqual(thief.send("/api/strong", X_Netconfig_Proof=proof)[0], 401)
        self.assertEqual(thief.send("/api/state", X_Netconfig_Proof=proof)[0], 200)
        self.assertEqual(thief.send("/api/state", X_Netconfig_Proof=proof)[0], 401)

        for late in (-100, 100):
            code, values = self.page.send("/api/state", X_Netconfig_Proof=self.page.key.proof("GET", "/api/state", late=late))
            self.assertEqual(code, 401)
            self.assertAlmostEqual(values["clock"], time.time(), delta=5)

        # The body is signed too
        body = {"names": ["sw1"], "location": "x"}
        proof = self.page.key.proof("POST", "/api/location", json.dumps({**body, "location": "y"}))
        self.bad(401, "not from the browser", "/api/location", body, X_Netconfig_Proof=proof)

        for wrong in ("", "1.2.3", "a.b", "." * 5, "1" * 5000):
            self.assertEqual(self.page.send("/api/state", X_Netconfig_Proof=wrong)[0], 401)

    def test_no_login_without_a_key(self):
        one = self.other()

        for key in ("", None, 5, "AAAA", "x y"):
            self.assertEqual(one.login(key=key), 400, key)

        # The key of somebody else, which it cannot sign with
        self.assertEqual(one.login(key=Key().text), 401)

    def test_a_proof_in_the_address(self):
        path = "/api/ports?stack=st1"
        self.good(f"{path}&proof={self.page.key.proof('GET', path)}", None)
        proof = self.page.key.proof("GET", "/api/state")
        self.assertEqual(self.page.send(f"/api/state?proof={proof}", X_Netconfig_Proof=None)[0], 200)

    def test_remembered(self):
        one = self.other()
        self.assertEqual(one.send("/api/resume", {"key": one.key.text})[0], 401)
        self.assertEqual(one.login(remember=True), 200)
        self.app.sessions.clear()
        self.assertEqual(one.send("/api/state")[0], 401)

        def resume(browser):
            """Come in again with the key alone."""
            browser.cookie = ""
            code, values = browser.send("/api/resume", {"key": browser.key.text})
            browser.token = values.get("token", "")
            return code

        self.assertEqual(resume(one), 200)
        self.assertEqual(one.send("/api/state")[0], 200)

        # A deploy still wants the password
        self.assertEqual(one.send("/api/ways", {"name": "sw1", "ways": [{"address": "10.0.0.1"}]})[0], 403)

        # The public half, which is no secret, is not enough
        thief = self.other()
        self.assertEqual(thief.send("/api/resume", {"key": one.key.text})[0], 401)

        # Removed in the list: that login ends as well
        self.page.login()
        browsers = self.good("/api/strong")["browsers"]
        self.assertEqual([entry["here"] for entry in browsers], [False])
        self.good("/api/drop_browser", {"id": browsers[0]["id"]})
        self.assertEqual(one.send("/api/state")[0], 401)
        self.assertEqual(resume(one), 401)
        self.good("/api/state")

        # Who logs out is not let in by itself
        one.login(remember=True)
        one.send("/api/logout", {})
        self.assertEqual(resume(one), 401)

        # Not for ever, and not after a new password
        for change in (lambda entry: entry.update(used=entry["used"] - strong.UNUSED_S), lambda entry: entry.update(made=entry["made"] - strong.REMEMBER_S)):
            one.login(remember=True)
            self.assertEqual(resume(one), 200)
            self.app.strong.change("admin", lambda now, change=change: change(now["browsers"][0]))
            self.assertEqual(resume(one), 401)

        one.login(remember=True)
        self.app.strong.forget_browsers("admin")
        self.assertEqual(resume(one), 401)

        # An account that is gone
        one.login(remember=True)
        self.app.users.remove("admin")
        self.assertEqual(resume(one), 401)

    def test_everywhere_else(self):
        one, two = self.other(), self.other()
        one.login(remember=True)
        two.login()
        self.good("/api/drop_browser", {"id": "others"})
        self.assertEqual([browser.send("/api/state")[0] for browser in (one, two)], [401, 401])
        self.assertEqual(self.good("/api/strong")["browsers"], [])

    def test_passkeys(self):
        self.assertIsNone(self.ask(self.other()))
        phone = self.passkey()
        one = self.other()

        # The password alone is not enough any more, the passkey alone is
        values = one.send("/api/login", {"user": "admin", "password": WORD, "key": one.key.text})[1]
        self.assertFalse(values["second"]["code"])
        self.assertEqual(one.login(user="", password="", passkey=phone.sign(values["second"]["passkey"])), 200)
        self.assertEqual(one.send("/api/session")[1]["user"], "admin")

        def refused(answer):
            """Try a login that has to fail."""
            self.app.limiter.seen.clear()
            self.assertEqual(self.other().login(user="", password="", passkey=answer), 401)

        # Used twice, no fingerprint or PIN, another page, another thing asked
        ask = self.ask(self.other())
        self.assertEqual(self.other().login(user="", password="", passkey=phone.sign(ask)), 200)
        refused(phone.sign(ask))
        refused(phone.sign(self.ask(self.other()), flags=1))
        refused(phone.sign(self.ask(self.other()), kind="webauthn.create"))
        refused(phone.sign({"challenge": strong.pack(bytes(56))}))
        refused({**phone.sign(self.ask(self.other())), "signature": strong.pack(bytes(70))})
        refused({"id": phone.name})
        refused({"id": 5})
        refused("text")
        phone.origin = "http://evil.example"
        refused(phone.sign(self.ask(self.other())))
        phone.origin = self.origin
        stranger = Passkey(self.origin)
        stranger.name = phone.name
        stranger.count = 50
        refused(stranger.sign(self.ask(self.other())))

        # A copy of it that lags behind
        phone.count = 0
        refused(phone.sign(self.ask(self.other())))

    def test_a_passkey_confirms(self):
        phone = self.passkey()
        next(iter(self.app.sessions.live.values())).password_until = 0
        body = {"name": "sw1", "ways": [{"address": "10.0.0.1"}]}
        ask = self.page.send("/api/ways", body)[1]["passkey"]

        # What was asked for a login does not do
        self.bad(403, "not good", "/api/ways", {**body, "passkey": phone.sign(self.ask(self.other()))})
        self.good("/api/ways", {**body, "passkey": phone.sign(ask)})

        # Nor does a passkey for a new one that was asked by somebody else
        self.bad(409, "not taken", "/api/add_passkey", Passkey(self.origin).make(self.ask(self.other())))
        self.bad(409, "known already", "/api/add_passkey", phone.make(self.good("/api/new_passkey", {})))
        self.good("/api/drop_passkey", {"id": phone.name})
        self.assertEqual(self.other().login(), 200)

    def test_a_number_has_no_passkeys(self):
        for host, name in (("localhost:8481", "localhost"), ("127.0.0.1:8481", ""), ("[::1]:8481", ""), ("net.example.org", "net.example.org")):
            self.assertEqual(strong.passkey_host(host), name)

    def test_a_damaged_file_lets_nobody_in(self):
        self.totp()

        with open(self.app.strong.path, "w", encoding="utf-8") as handle:
            handle.write("{")

        self.assertEqual(self.other().login(), 409)
        self.assertRaises(ConfigError, self.app.strong.load)

    def test_after_a_lost_phone(self):
        self.totp()
        self.assertEqual(os.stat(self.app.strong.path).st_mode & 0o777, 0o600)
        done = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "netconfig-web"), "--reset-login", "admin"], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.other().login(), 200)

    def test_without_the_package(self):
        kept, strong.ec = strong.ec, None
        self.addCleanup(setattr, strong, "ec", kept)
        one = self.other()
        one.key = type("NoKey", (), {"text": "", "proof": lambda *_: ""})()
        self.assertFalse(one.send("/api/session")[1]["keys"])
        self.assertEqual(one.login(remember=True), 200)
        self.assertEqual(one.send("/api/strong")[1]["browsers"], [])
        self.page = one
        key, _ = self.totp()
        self.assertEqual(one.login(), 401)
        self.assertEqual(one.login(code=self.code(key)), 200)


if __name__ == "__main__":
    unittest.main()
