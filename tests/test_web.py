#!/usr/bin/env python3
"""Tests of the web page's server: python3 tests/test_web.py"""

import http.client
import json
import os
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_openwrt  # noqa: E402
from fake_linux import FakeLinux  # noqa: E402
from web_key import Key  # noqa: E402

from nclib import qr  # noqa: E402
from nclib.config import Config  # noqa: E402
from nclib.drivers.omada_es import OmadaEs  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.web import accounts, server, strong  # noqa: E402
from nclib.work import Work  # noqa: E402

WORD = "a long password"


class Browser:
    """What a browser with the page open sends."""

    def __init__(self, port):
        self.port = port
        self.cookie = self.token = ""
        self.key = Key()

    def send(self, path, body=None, **headers):
        """Send a request; return the code and the answer."""
        raw = None if body is None else json.dumps(body)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        every = {"Host": f"localhost:{self.port}", "Cookie": self.cookie}

        if strong.usable():
            every["X-Netconfig-Proof"] = self.key.proof("GET" if body is None else "POST", path, raw or "")

        if body is not None:
            every.update({"Origin": f"http://localhost:{self.port}", "Content-Type": "application/json", "X-Netconfig-Token": self.token})

        every.update({name.replace("_", "-"): value for name, value in headers.items()})
        connection.request("GET" if body is None else "POST", path, raw, {name: value for name, value in every.items() if value is not None})
        answer = connection.getresponse()
        raw = answer.read()
        cookie = answer.getheader("Set-Cookie")
        connection.close()

        if cookie:
            self.cookie = cookie.split(";")[0]

        return answer.status, json.loads(raw) if answer.getheader("Content-Type") == "application/json" else raw

    def login(self, password=WORD, **more):
        """Log in."""
        code, values = self.send("/api/login", {"user": "admin", "password": password, "key": self.key.text, **more})
        self.token = values.get("token", "")
        return code


class Web:
    """A server with an account, for the cases below."""

    answer = test_all.Case.answer

    def serve(self):
        """Start it."""
        users = accounts.Users(server.users_file())
        users.add("admin", WORD)
        self.httpd = server.Server(("127.0.0.1", 0), None)
        port = self.httpd.server_port
        self.app = server.App(users)
        self.httpd.RequestHandlerClass = type("Bound", (server.Handler,), {"app": self.app})
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.page = Browser(port)
        self.answers = {}

    def good(self, path, body=None):
        """Send a request that has to work."""
        code, values = self.page.send(path, body)
        self.assertEqual(code, 200, values)
        return values

    def bad(self, code, words, path, body=None, **headers):
        """Send one that has to be refused."""
        got, values = self.page.send(path, body, **headers)
        self.assertEqual(got, code, values)
        self.assertIn(words, values["error"])

    def job(self, path, body, state="done"):
        """Start a job, answer its questions and return how it ended."""
        number = self.good(path, body)["job"]
        until = time.monotonic() + 50

        while time.monotonic() < until:
            job = self.good(f"/api/job?id={number}")

            if job["question"]:
                word = next(text for part, text in self.answers.items() if part in job["question"]["text"])
                self.good("/api/answer", {"job": number, "text": word})
            elif job["state"] != "running":
                self.assertEqual(job["state"], state, job)
                return job

            time.sleep(0.02)

        self.fail("the job did not end")

    def text(self, job):
        """Return the lines of a job."""
        return "\n".join(line["text"] for line in job["lines"])


class Switches(Web, unittest.TestCase):
    """The two Omada switches of the other tests."""

    write = test_all.Case.write

    def setUp(self):
        test_all.Case.setUp(self)
        self.serve()
        self.answers = {"password for the user": "Secret-12345", "aster password": None}

    def row(self, name):
        """Return a switch of the overview."""
        return next(one for one in self.good("/api/state")["switches"] if one["name"] == name)

    def test_copy(self):
        self.page.login()
        self.job("/api/import", {"name": "sw1", "group": "home"})
        self.assertEqual(self.good("/api/copy?name=sw2")["known"], ["sw1"])
        texts = [note["text"] for note in self.good("/api/copy?name=sw2&source=sw1")["notes"]]
        self.assertIn("port 5   access=20", texts)
        self.bad(404, "no such switch", "/api/copy", {"source": "sw9", "name": "sw2"})
        self.bad(409, "cannot be copied", "/api/copy", {"source": "sw2", "name": "sw2"})
        self.good("/api/copy", {"source": "sw1", "name": "sw2"})
        self.assertEqual(Config().ports["sw2", 5].text, "access=20")
        self.assertEqual(self.new.writes, [])

    def test_who_gets_in(self):
        self.assertIn(b"<title>netconfig</title>", self.page.send("/")[1])
        self.bad(404, "nothing", "/../server.py")
        self.bad(401, "log in", "/api/state")
        self.assertEqual(self.page.login("wrong password"), 401)
        self.assertEqual(self.page.login(), 200)
        self.good("/api/state")

        # Another name for this computer, another page, no token
        self.bad(421, "not served", "/api/state", Host="evil.example")
        body = {"names": ["sw1"], "location": "x"}
        self.bad(403, "this page", "/api/location", body, Origin="http://evil.example")
        self.bad(403, "this page", "/api/location", body, Origin=None)
        self.bad(403, "this page", "/api/location", body, Sec_Fetch_Site="cross-site")
        self.bad(403, "out of date", "/api/location", body, X_Netconfig_Token="other")
        self.bad(415, "JSON", "/api/location", body, Content_Type="text/plain")
        self.bad(404, "nothing", "/api/session", {})
        self.bad(404, "nothing", "/api/__class__")
        self.good("/api/logout", {})
        self.bad(401, "log in", "/api/state")

    def test_failed_logins(self):
        for _ in range(accounts.TRIES):
            self.assertEqual(self.page.login("wrong password"), 401)

        self.assertEqual(self.page.login(), 429)

    def test_a_session_ends(self):
        self.page.login()
        session = next(iter(self.app.sessions.live.values()))
        session.used -= accounts.IDLE_S + 1
        self.app.sessions.sweep()
        self.assertTrue(session.desk.closed)
        self.assertFalse(session.desk.work.logins.is_open)
        self.bad(401, "log in", "/api/state")

    def test_from_import_to_deploy(self):
        self.page.login()
        self.assertEqual(self.row("sw1")["note"], "never asked")
        self.job("/api/import", {"name": "sw1", "group": "home"})
        self.assertEqual(self.row("sw1")["note"], "ok")
        self.job("/api/refresh", {"names": ["sw2"]})
        self.good("/api/port", {"ports": [["sw2", 9]], "mode": "all", "text": "Cable to sw1"})
        self.good("/api/port", {"ports": [["sw2", 1], ["sw2", 2]], "mode": "some", "tagged": [21, 22], "untagged": 20})
        self.good("/api/port", {"ports": [["sw2", 3]], "mode": "one", "untagged": 22})
        self.assertEqual(Config().ports["sw2", 1].text, "tagged=21-22/untagged=20")
        self.assertEqual((Config().ports["sw2", 3].text, Config().ports["sw2", 9].description), ("access=22", "Cable to sw1"))
        ports = {one["label"]: one for one in self.good("/api/ports?stack=st1")["ports"]}
        self.assertEqual((ports["2/3"]["now"], ports["2/3"]["after"], ports["1/9"]["after"]), ("U 1", "U 22", ""))
        choice = self.good("/api/port?name=sw2&port=1")
        self.assertEqual((choice["mode"], choice["untagged"], choice["tagged"]), ("some", 20, [21, 22]))

        shown = self.job("/api/changes", {"names": ["sw2", "sw1"]})
        self.assertTrue(shown["ready"])
        self.assertIn("VLAN 50 VLAN50: new, port 9 tagged", self.text(shown))
        self.assertEqual(self.new.writes, [])

        # A deploy wants the password of the page again
        body = {"job": shown["id"], "save": False}
        self.bad(403, "password again", "/api/deploy", body)
        self.bad(403, "wrong password", "/api/deploy", {**body, "password": "wrong password"})
        self.assertEqual(self.new.writes, [])
        self.job("/api/deploy", {**body, "password": WORD})
        self.assertEqual(self.new.vlans[22][1], {1: "T", 2: "T", 3: "U", 9: "T"})
        self.assertEqual((self.new.saved, self.old.writes), (0, []))
        self.assertIs(self.row("sw2")["saved"], False)
        self.bad(409, "nothing to deploy", "/api/deploy", body)

        # For a short time it is not asked for once more
        self.job("/api/save", {"names": ["sw2"]})
        self.assertEqual(self.new.saved, 1)
        self.assertIs(self.row("sw2")["saved"], True)
        ports = self.good("/api/table?stack=st1")["ports"]
        self.assertEqual("".join(port["now"].get("22", "-") for port in ports), "TTTT--TTTTTTU-----T-")

        with open(os.path.join(os.environ["NETCONFIG_STATE"], "web-audit.log"), encoding="utf-8") as handle:
            text = handle.read()

        self.assertIn("deploy done: Deploy to sw2", text)
        self.assertNotIn(WORD, text)
        self.assertNotIn("Secret", text)

    def test_the_grid(self):
        self.page.login()
        self.job("/api/import", {"name": "sw1", "group": "home"})
        self.job("/api/refresh", {"names": ["sw2"]})
        ports = {(one["switch"], one["port"]): one for one in self.good("/api/table?stack=st1")["ports"]}
        base = ports["sw2", 3]["base"]
        self.assertEqual((ports["sw2", 3]["marks"], ports["sw1", 5]["marks"]), ({"1": "U"}, {"20": "U"}))

        def change(marks, port=3, base=base):
            """Return the request for one port."""
            return {"stack": "st1", "changes": [{"port": ["sw2", port], "base": base, "marks": marks}]}

        self.bad(409, "in no VLAN", "/api/grid", change({}))
        self.bad(400, "which one has the PVID", "/api/grid", change({"20": "U", "21": "U"}))
        self.bad(409, "in no group", "/api/grid", change({"99": "T"}))
        self.bad(400, "T or U", "/api/grid", change({"20": "X"}))
        self.bad(400, "T or U", "/api/grid", change({"x": "T"}))
        self.bad(400, "T or U", "/api/grid", change(["20"]))
        self.bad(404, "no such port", "/api/grid", change({"20": "U"}, port=11))
        self.assertNotIn(("sw2", 3), Config().ports)
        self.assertEqual(self.good("/api/grid", change({"1": "U", "20": "T"})), {"count": 1, "notes": []})
        self.assertEqual(Config().ports["sw2", 3].text, "tagged=20/untagged=1")

        port = {(one["switch"], one["port"]): one for one in self.good("/api/table?stack=st1")["ports"]}["sw2", 3]
        several = change({"20": "U", "21": "U", "22": "T"}, base=port["base"])
        several["changes"][0]["first"] = 21
        self.good("/api/grid", several)
        self.assertEqual(Config().ports["sw2", 3].text, "tagged=22/untagged=21+20")
        choice = self.good("/api/port?name=sw2&port=3")
        self.assertEqual((choice["mode"], choice["untagged"], choice["also"]), ("some", 21, [20]))
        self.good("/api/port", {"ports": [["sw2", 3]], "mode": "some", "tagged": [], "untagged": 21, "also": [20, 22]})
        self.assertEqual(Config().ports["sw2", 3].text, "access=21+20,22")
        self.bad(400, "one of them has the PVID", "/api/port", {"ports": [["sw2", 3]], "mode": "some", "tagged": [], "untagged": 0, "also": [20]})
        self.assertEqual(self.good("/api/copy?name=sw1&source=sw2")["several"], ["port 3: untagged in VLAN 20-22, its PVID is 21"])

        # The same page again, with what was there before
        self.bad(409, "somebody else", "/api/grid", change({"21": "U"}))

    def test_a_change_that_was_not_shown(self):
        self.page.login()
        self.job("/api/import", {"name": "sw1", "group": "home"})
        self.job("/api/refresh", {"names": ["sw2"]})
        shown = self.job("/api/changes", {"names": ["sw2"]})

        # Somebody else, in a full screen, gives a port another VLAN
        config = Config()
        config.put_port("sw2", 4, "access=25", "")
        job = self.job("/api/deploy", {"job": shown["id"], "save": True, "password": WORD}, "failed")
        self.assertIn("nothing was done", self.text(job))
        self.assertEqual(self.new.writes, [])

    @unittest.skipUnless(AESGCM, "needs cryptography")
    def test_the_master_password(self):
        self.page.login()
        self.answers["aster password"] = "correct horse"
        self.job("/api/refresh", {"names": ["sw1"]})
        self.assertEqual(self.good("/api/state")["logins"], {"usable": True, "exists": True, "open": True})

        # Another login has to open them itself, with that password alone
        other, self.page = self.page, Browser(self.page.port)
        self.page.login()
        self.assertFalse(self.good("/api/state")["logins"]["open"])

        # A wrong one never leads to the password of the switch
        self.answers = {"Wrong": None, "Master password": "wrong horse"}
        self.assertIn("master password", self.text(self.job("/api/refresh", {"names": ["sw1"]}, "failed")))
        self.answers = {"Master password": "correct horse"}
        self.job("/api/refresh", {"names": ["sw1"]})
        self.answers = {"Master password": None, "Wrong": None}
        self.good("/api/logout", {})
        self.page = other
        self.assertTrue(self.good("/api/state")["logins"]["open"])
        self.job("/api/logins", {"what": "clear", "password": WORD})
        self.assertFalse(self.good("/api/state")["logins"]["exists"])

    def test_backups(self):
        # The real times are far too long for a test
        for thing, name in ((OmadaEs, "look_s"), (Work, "retry_s")):
            self.addCleanup(setattr, thing, name, getattr(thing, name))
            setattr(thing, name, 0)

        self.page.login()
        self.job("/api/import", {"name": "sw1", "group": "home"})
        self.job("/api/backup", {"names": ["sw1", "sw2"]})
        self.assertEqual({one["name"] for one in self.good("/api/backups")["backups"]}, {"sw1", "sw2"})
        first = self.good("/api/backups?name=sw1")["backups"][0]
        self.assertFalse(first["encrypted"])
        self.assertNotIn("E encrypts", first["note"])
        self.assertIn("Nothing", self.text(self.job("/api/compare", {"id": first["id"]})))
        self.old.vlans[20] = ("other", self.old.vlans[20][1])
        self.assertIn("other", self.text(self.job("/api/compare", {"id": first["id"]})))

        # The file has the passwords of the device in it
        self.bad(403, "again", "/api/export", {"id": first["id"]})
        job = self.job("/api/export", {"id": first["id"], "password": WORD})
        self.assertTrue(job["file"].startswith(first["id"]))
        code, content = self.page.send(f"/api/download?id={job['id']}")
        self.assertEqual((code, isinstance(content, bytes) and bool(content)), (200, True))

        self.assertIn("RESTARTS", self.good(f"/api/restore?id={first['id']}")["notes"][0]["text"])
        self.assertIn("restored", self.text(self.job("/api/restore", {"id": first["id"]})))
        self.assertEqual(self.old.vlans[20][0], "VLAN20")
        self.good("/api/deletebackup", {"id": first["id"]})
        self.bad(404, "no such backup", "/api/deletebackup", {"id": "../../conf/switches.conf"})

    def test_no_password_given(self):
        self.page.login()
        self.answers = {"aster password": None, "password for the user": None}
        self.assertIn("cancelled", self.text(self.job("/api/refresh", {"names": ["sw1"]}, "failed")))
        self.answers["password for the user"] = "wrong"
        self.job("/api/refresh", {"names": ["sw1"]}, "failed")
        self.assertEqual(self.row("sw1")["severity"], 2)

    def test_jobs_side_by_side(self):
        self.page.login()
        number = self.good("/api/refresh", {"names": ["sw1"]})["job"]

        # The master password is for all of them, the other one for sw1 only
        while "for the user" not in ((question := self.good(f"/api/job?id={number}")["question"]) or {}).get("text", ""):
            if question:
                self.good("/api/answer", {"job": number, "text": ""})

            time.sleep(0.02)

        # The same switch has to wait, another one goes on
        second = self.good("/api/changes", {"names": ["sw1"]})["job"]
        self.job("/api/refresh", {"names": ["sw2"]})
        shown = self.good(f"/api/job?id={second}")
        self.assertEqual((shown["state"], shown["waits"], shown["stops"]), ("running", True, True))
        self.assertIn("waits until this is done: Ask sw1", self.text(shown))
        self.good("/api/stop", {"job": second})

        while self.good(f"/api/job?id={second}")["state"] == "running":
            time.sleep(0.02)

        self.bad(409, "cannot be stopped", "/api/stop", {"job": second})

        # The files can be changed meanwhile
        self.good("/api/location", {"names": ["sw2"], "location": "Attic"})
        self.good("/api/logout", {})
        until = time.monotonic() + 5

        while "refresh failed" not in open(os.path.join(os.environ["NETCONFIG_STATE"], "web-audit.log"), encoding="utf-8").read():
            self.assertLess(time.monotonic(), until)
            time.sleep(0.05)

    def test_the_files(self):
        self.page.login()
        self.good("/api/group", {"group": "home"})
        self.good("/api/vlan", {"group": "home", "vid": "30", "name": "iot", "text": "Lamps\nsw9 10.0.0.9", "new": True})
        self.bad(409, "in the group already", "/api/vlan", {"group": "home", "vid": "30", "new": True})
        self.bad(409, "1 to 4094", "/api/vlan", {"group": "home", "vid": "5000"})
        self.good("/api/groups", {"stack": "st1", "groups": ["home", "lab"]})
        self.good("/api/location", {"names": ["sw1", "sw2"], "location": "Attic, \"rack\" 2\nsw9 10.0.0.9"})
        self.good("/api/add", {"name": "sw3", "address": "10.0.0.3", "kind": "omada-es", "stack": "st1/3", "user": "", "via": "root@10.0.0.9"})
        self.bad(409, "there already", "/api/add", {"name": "sw3", "address": "10.0.0.3", "kind": "omada-es"})
        self.bad(400, "letters", "/api/add", {"name": "#sw4", "address": "10.0.0.3", "kind": "omada-es"})
        self.bad(400, "no spaces", "/api/add", {"name": "sw4", "address": "10.0.0.3 user=x", "kind": "omada-es"})
        self.bad(409, "same number", "/api/add", {"name": "sw4", "address": "10.0.0.3", "kind": "omada-es", "stack": "st1/3"})
        config = Config()
        self.assertEqual(list(config.switches), ["sw1", "sw2", "sw3"])
        self.assertEqual(config.groups["home"][30].description, "Lamps sw9 10.0.0.9")
        self.assertEqual(config.switches["sw1"].location, "Attic, \"rack\" 2 sw9 10.0.0.9")
        self.assertEqual(config.switches["sw2"].groups, ["home", "lab"])
        ways = [{"address": "10.0.0.3", "via": "", "wait": 1}, {"address": "10.9.0.3", "via": "root@10.0.0.9", "wait": 5}]
        self.bad(403, "again", "/api/ways", {"name": "sw3", "ways": ways})
        self.good("/api/ways", {"name": "sw3", "ways": ways, "password": WORD})
        self.assertEqual(self.good("/api/ways?name=sw3")["ways"], ways)
        self.assertEqual(Config().switches["sw3"].options["stack"], "st1/3")

    def test_rename_a_stack(self):
        self.page.login()
        self.good("/api/add", {"name": "sw3", "address": "10.0.0.3", "kind": "omada-es"})
        self.bad(404, "no such stack", "/api/stackname", {"stack": "st9", "name": "attic"})
        self.bad(400, "no spaces", "/api/stackname", {"stack": "st1", "name": "my attic"})
        self.bad(409, "letters", "/api/stackname", {"stack": "st1", "name": "attic/1"})
        self.bad(409, "name of a switch", "/api/stackname", {"stack": "st1", "name": "sw3"})
        self.bad(409, "on its own", "/api/stackname", {"stack": "sw3", "name": "attic"})
        self.good("/api/stackname", {"stack": "st1", "name": "attic"})
        self.assertEqual([one["name"] for one in self.good("/api/state")["stacks"]], ["attic", "sw3"])
        self.assertEqual([switch.options["stack"] for switch in Config().stacks()["attic"]], ["attic/1", "attic/2"])

    def test_a_file_as_text(self):
        self.page.login()
        file = self.good("/api/file?name=vlans.conf")
        self.bad(404, "no such", "/api/file?name=logins.enc")
        body = {**file, "text": "[home]\n30 iot\n", "password": WORD}
        self.good("/api/file", body)
        self.bad(409, "somebody else", "/api/file", body)
        file = self.good("/api/file?name=vlans.conf")
        self.bad(409, "vlans.conf line 2", "/api/file", {**file, "text": "[home]\nfoo\n"})
        self.assertEqual(self.good("/api/file?name=vlans.conf"), file)

        # No way out of the directory
        self.bad(404, "no such", "/api/file?name=firewall/../web-users")

        # A mistake made in an editor is told, and can be put right here
        self.write("vlans.conf", "[home]\nfoo\n")
        self.assertIn("vlans.conf line 2", self.good("/api/state")["broken"])
        self.page.login()
        self.assertIn("vlans.conf line 2", self.good("/api/state")["broken"])
        file = self.good("/api/file?name=vlans.conf")
        self.good("/api/file", {**file, "text": "[home]\n40 lab\n", "password": WORD})
        state = self.good("/api/state")
        self.assertEqual((state["broken"], len(state["switches"])), ("", 2))

    def test_events(self):
        self.page.login()
        connection = http.client.HTTPConnection("127.0.0.1", self.page.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request("GET", "/api/events", headers={"Host": f"localhost:{self.page.port}", "Cookie": self.page.cookie, "X-Netconfig-Proof": self.page.key.proof("GET", "/api/events")})
        answer = connection.getresponse()

        def event():
            """Return the next event."""
            kind = answer.readline()

            while not kind.startswith(b"event:"):
                kind = answer.readline()

            return kind.split()[1].decode(), json.loads(answer.readline()[len(b"data:"):])

        self.assertEqual(event()[1]["switches"][0]["location"], "")
        Config().put_location("sw1", "Attic")
        self.assertEqual(event()[1]["switches"][0]["location"], "Attic")
        self.good("/api/logout", {})
        self.assertEqual(event()[0], "over")


class Routers(Web, unittest.TestCase):
    """The OpenWrt router of the other tests."""

    device = test_openwrt.Case.device
    vlans = test_openwrt.Case.vlans
    put = test_openwrt.Case.put

    def setUp(self):
        test_openwrt.Case.setUp(self)
        self.serve()
        self.page.login()
        self.answers = {"aster password": None}

    def lines(self, kind):
        """Return the lines of a kind."""
        return {one["key"]: one for one in self.good(f"/api/lines?name=gw&kind={kind}")["rows"]}

    def test_lines(self):
        self.vlans()
        self.job("/api/refresh", {"names": ["gw"]})
        self.assertFalse(self.lines("zone")["gw/zone/lan"]["ours"])
        self.job("/api/take", {"name": "gw", "key": "gw/zone/lan"})
        self.assertTrue(self.lines("zone")["gw/zone/lan"]["ours"])

        # A new network, and what is wrong with one
        form = self.good("/api/form?name=gw&kind=network")
        vlan = next(field for field in form["fields"] if field["key"] == "vlan")
        self.assertIn({"value": "30", "text": "guest"}, vlan["known"])
        body = {"kind": "network", "name": "gw", "short": "guest", "options": {"vlan": "30", "address": "10.0.30.1"}, "text": "Guests"}
        self.bad(409, "with the size", "/api/line", body)
        body["options"]["address"] = "10.0.30.1/24"
        self.good("/api/line", body)
        self.bad(409, "there already", "/api/line", body)
        self.assertEqual(self.lines("network")["gw/guest"]["mark"], "waits")

        # Changed, with another name
        form = self.good("/api/form?name=gw&kind=network&key=gw/guest")
        body.update(key="gw/guest", was=form["was"], short="visitors")
        self.good("/api/line", body)
        self.bad(404, "not there", "/api/line", body)
        body.update(key="gw/visitors")
        self.bad(409, "somebody else", "/api/line", body)
        self.good("/api/remove", {"kind": "network", "key": "gw/visitors"})
        self.assertNotIn("gw/visitors", self.lines("network"))

    def test_rules_move(self):
        self.job("/api/refresh", {"names": ["gw"]})

        for name in ("one", "two"):
            self.good("/api/line", {"kind": "rule", "name": "gw", "short": name, "options": {"do": "accept", "from": "wan", "to": "router"}})

        self.good("/api/move", {"key": "gw/rule/two"})
        self.assertEqual([line.name for line in Config().of_kind("rule", "gw")], ["two", "one"])
        self.good("/api/move", {"key": "gw/rule/two"})
        self.good("/api/move", {"key": "gw/rule/two", "down": True})
        self.assertEqual([line.name for line in Config().of_kind("rule", "gw")], ["one", "two"])
        self.bad(400, "no order", "/api/move", {"kind": "zone", "key": "gw/zone/lan"})

    def test_table_of_rules(self):
        self.job("/api/refresh", {"names": ["gw"]})
        self.good("/api/line", {"kind": "address", "name": "gw", "short": "admins", "options": {"is": "10.0.20.5"}})
        self.good("/api/line", {"kind": "rule", "name": "gw", "short": "ssh", "options": {"do": "accept", "from": "lan", "to": "router", "proto": "tcp", "port": "22"}})

        def rows(kind="rule"):
            """Return the rules of the table by their name."""
            table = self.good(f"/api/lines?name=gw&kind={kind}")["table"]
            return {one["key"]: one for one in table["rows"] if one["sort"] == "rule"}

        def change(path, key, **more):
            """Change a rule as it is shown now."""
            return self.good(path, {"kind": "rule", "key": key, "was": rows()[key]["was"], **more})

        change("/api/cell", "gw/rule/ssh", column="src", values=["@admins"])
        self.assertEqual(rows()["gw/rule/ssh"]["cells"]["src"], [{"text": "admins", "value": "@admins", "sort": "name", "title": "10.0.20.5"}])
        body = {"kind": "rule", "key": "gw/rule/ssh", "was": rows()["gw/rule/ssh"]["was"], "column": "service", "values": ["tcp/22", "tcp/2222"]}
        self.good("/api/cell", body)
        self.assertEqual(Config().of_kind("rule", "gw")[0]["port"], "22,2222")

        # As it was before, and what does not go into a cell
        self.bad(409, "somebody else", "/api/cell", body)
        body["was"] = rows()["gw/rule/ssh"]["was"]
        self.bad(400, "without spaces", "/api/cell", {**body, "values": ["tcp/22 do=drop"]})
        self.bad(400, "without spaces", "/api/cell", {**body, "values": [22]})
        self.bad(409, "services like", "/api/cell", {**body, "values": ["22"]})
        self.bad(409, "no @nobody", "/api/cell", {**body, "column": "dst", "values": ["@nobody"]})
        self.bad(409, "takes no objects", "/api/cell", {**body, "column": "do", "values": ["accept"]})
        self.bad(400, "no rule", "/api/cell", {**body, "kind": "zone"})

        # New ones, a copy, on and off, and to another place
        key = self.good("/api/newrule", {"name": "gw", "kind": "rule", "beside": "gw/rule/ssh", "below": False})["key"]
        copy = self.good("/api/newrule", {"kind": "rule", "beside": "gw/rule/ssh", "copy": True})["key"]
        self.assertEqual([(one, row["off"]) for one, row in rows().items()], [(key, True), ("gw/rule/ssh", False), (copy, False)])
        change("/api/off", key, off=False)
        self.assertFalse(rows()[key]["off"])
        self.good("/api/move", {"kind": "rule", "key": key, "beside": copy, "below": True})
        self.assertEqual(list(rows()), ["gw/rule/ssh", copy, key])
        self.bad(400, "not in the group", "/api/newrule", {"name": "gw", "group": "others"})

        # A port forward goes next to another one, NAT rules are in the same table
        body = {"kind": "redirect", "name": "gw", "short": "web", "options": {"from": "wan", "proto": "tcp", "port": "80", "host": "@admins"}}
        self.good("/api/line", body)
        self.assertEqual(self.good("/api/line", {**body, "short": "first", "beside": "gw/redirect/web", "below": False})["key"], "gw/redirect/first")
        self.bad(409, "there already", "/api/line", {**body, "beside": "gw/redirect/first"})
        self.good("/api/line", {"kind": "nat", "name": "gw", "short": "keep", "options": {"do": "keep", "to": "wan"}})
        self.assertEqual(list(rows("nat")), ["gw/redirect/first", "gw/redirect/web", "gw/nat/keep"])

        # Another name for an object is written where it is used
        form = self.good("/api/form?name=gw&kind=address&key=admins")
        self.good("/api/line", {"kind": "address", "name": "gw", "key": "admins", "was": form["was"], "short": "staff", "options": form["options"]})
        self.assertEqual(rows()["gw/rule/ssh"]["cells"]["src"][0]["value"], "@staff")
        table = self.good("/api/lines?name=gw&kind=rule")["table"]
        self.assertIn("gw/rule/ssh", next(one for one in table["objects"] if one["kind"] == "address")["entries"][0]["users"])

    def test_linux(self):
        host = FakeLinux("vm")
        self.addCleanup(host.close)
        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, "fake_linux.py")
        self.good("/api/add", {"name": "vm", "address": host.address, "kind": "linux"})
        self.job("/api/refresh", {"names": ["vm"]})
        self.good("/api/fwgroups", {"name": "vm", "groups": ["servers"]})
        lines = self.good("/api/lines?name=vm&kind=rule")
        self.assertEqual(([one["kind"] for one in lines["kinds"]][:2], lines["fw"]["chosen"]), (["interface", "tunnel"], ["servers"]))
        self.good("/api/line", {"kind": "address", "name": "vm", "short": "admins", "options": {"is": "10.0.20.5"}})
        form = self.good("/api/form?name=vm&kind=rule")
        self.assertEqual(form["groups"], ["servers"])
        self.assertIn({"value": "@admins", "text": "10.0.20.5"}, next(field for field in form["fields"] if field["key"] == "src")["known"])
        self.good("/api/line", {"kind": "zone", "name": "vm", "short": "lan", "options": {"interfaces": "eth0", "input": "reject", "output": "accept", "forward": "reject"}})
        body = {"kind": "rule", "name": "vm", "short": "ssh", "group": "servers", "options": {"do": "accept", "from": "lan", "to": "router", "proto": "tcp", "port": "22", "src": "@admins"}}
        self.assertEqual(self.good("/api/line", body)["key"], "[servers]/rule/ssh")
        self.bad(400, "not in the group", "/api/line", dict(body, short="x", group="others"))
        self.bad(409, "no @admins", "/api/remove", {"kind": "address", "key": "admins"})
        rows = self.good("/api/lines?name=vm&kind=rule")["rows"]
        self.assertEqual([(one["label"], one["mark"]) for one in rows], [("ssh [servers]", "waits")])
        self.assertEqual(self.good("/api/lines?name=vm&kind=address")["rows"][0]["mark"], "used")

        # Names for services and times
        self.good("/api/line", {"kind": "service", "name": "vm", "short": "web", "options": {"is": "tcp/80,tcp/443"}})
        self.good("/api/line", {"kind": "time", "name": "vm", "short": "work", "options": {"is": "mon-fri/08:00-17:00"}})
        form = self.good("/api/form?name=vm&kind=rule")
        known = {field["key"]: [one["value"] for one in field["known"]] for field in form["fields"]}
        self.assertEqual((known["service"][0], known["time"][0]), ("@web", "@work"))
        self.good("/api/line", {"kind": "rule", "name": "vm", "short": "web", "options": {"do": "accept", "from": "lan", "to": "router", "service": "@web", "time": "@work", "cut": "yes"}})
        self.assertEqual(self.good("/api/lines?name=vm&kind=time")["rows"][0]["mark"], "used")
        self.bad(409, "no @work", "/api/remove", {"kind": "time", "key": "work"})

    def test_wifi_and_a_phone(self):
        self.job("/api/refresh", {"names": ["gw"]})
        body = {"kind": "ssid", "name": "gw", "short": "guest", "options": {"ssid": "Our guests", "vlan": "30", "security": "wpa2", "on": "gw"}}
        self.assertTrue(self.good("/api/line", body)["password"])
        self.bad(409, "8 to 63", "/api/password", {"key": "guest", "text": "short"})
        self.job("/api/password", {"key": "guest", "text": "guests are fine"})
        was = self.good("/api/form?name=gw&kind=ssid&key=guest")["was"]
        answer = self.good("/api/line", {**body, "key": "guest", "was": was, "short": "visitors"})
        self.assertFalse(answer["password"] and answer.get("job") is None)

        self.good("/api/line", {"kind": "tunnel", "name": "gw", "tunnel": "vpn", "short": "gw", "options": {"address": "10.0.99.1/24", "port": "51820", "endpoint": "vpn.example.org"}})
        until = time.monotonic() + 5

        while next(iter(self.app.sessions.live.values())).desk.running:
            self.assertLess(time.monotonic(), until)

        self.job("/api/phone", {"name": "gw", "tunnel": "vpn", "member": "phone", "address": "10.0.99.10/32", "full": True})
        self.bad(403, "again", "/api/client", {"key": "vpn/phone"})
        job = self.job("/api/client", {"key": "vpn/phone", "password": WORD}, "failed")
        self.assertIn("deploy gw first", self.text(job))

    def linux_tunnel(self):
        """Give a Linux host a tunnel, and a phone in it."""
        host = FakeLinux("vm")
        self.addCleanup(host.close)
        os.environ["NETCONFIG_SSH"] = os.path.join(HERE, "fake_linux.py")
        self.good("/api/add", {"name": "vm", "address": host.address, "kind": "linux"})
        self.job("/api/refresh", {"names": ["vm"]})
        self.good("/api/line", {"kind": "tunnel", "name": "vm", "tunnel": "vpn", "short": "vm", "options": {"address": "10.0.99.1/24", "port": "51820", "endpoint": "vpn.example.org", "interface": "wg0"}})
        self.job("/api/phone", {"name": "vm", "tunnel": "vpn", "member": "phone", "address": "10.0.99.10/24", "full": True})
        shown = self.job("/api/changes", {"names": ["vm"]})
        self.job("/api/deploy", {"job": shown["id"], "save": False, "password": WORD})

    def test_ignored_from_the_changes(self):
        self.linux_tunnel()
        self.job("/api/import", {"name": "vm", "group": ""})
        shown = self.job("/api/changes", {"names": ["vm"]})
        self.assertEqual((shown["names"], shown["ignorable"]), (["vm"], True))
        rows = self.good(f"/api/ignorable?id={shown['id']}")["rows"]
        self.assertEqual({(one["key"], one["ignored"]) for one in rows}, {("vm/eth0", False), ("vm/eth1", False), ("vpn/vm", False)})
        self.good("/api/ignore", {"rows": [{**one, "ignored": True} for one in rows if one["key"] != "vpn/vm"]})
        self.bad(404, "no such line", "/api/ignore", {"rows": [{"name": "vm", "kind": "tunnel", "key": "vpn/phone", "ignored": True}]})
        rows = self.good("/api/lines?name=vm&kind=interface")["rows"]
        self.assertEqual([(one["key"], one["mark"], one["ignored"], one["ignorable"]) for one in rows], [("vm/eth0", "ignored", True, True), ("vm/eth1", "ignored", True, True)])
        self.good("/api/ignore", {"rows": [{"name": "vm", "kind": "interface", "key": "vm/eth1", "ignored": False}]})
        self.assertEqual([one["mark"] for one in self.good("/api/lines?name=vm&kind=interface")["rows"]], ["ignored", "ok"])

    def test_picture_for_a_phone(self):
        self.linux_tunnel()
        job = self.job("/api/client", {"key": "vpn/phone", "password": WORD})
        self.assertIn("Endpoint = vpn.example.org:51820", self.text(job))
        self.assertEqual(job["picture"], qr.rows_of(self.text(job)))
        self.assertGreater(len(job["picture"]), 50)


if __name__ == "__main__":
    unittest.main()
