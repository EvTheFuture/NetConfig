"""The web server: the page, and what it asks and changes under /api.

Without a certificate it listens on this computer alone, with one it speaks
HTTPS and may listen on the network.
"""

import argparse
import base64
import functools
import getpass
import gzip
import hashlib
import hmac
import http.cookies
import http.server
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.parse
from collections import Counter

from .. import policy, qr, view
from ..clone import clone, clone_plan
from ..config import NAME_RE, GroupVlan, Port, clean_folder, config_dir, group_name, locked, move_old_files, number_list, parse_vid, stamp_of, state_dir, wrong_group_name
from ..desk import Desk, add_client, change_master, clear_master, encrypt, export, forget, look_at, open_logins, rename_secret, rename_switch, show_client, take, wifi_password
from ..drivers import labels
from ..grid import Grid
from ..lines import FIREWALL, KINDS, NAMES, ORDERED, ROUTERS, WORD_RE, Line, check_line
from ..model import TAGGED, UNTAGGED, ConfigError, SwitchError, port_key
from ..move import read_target
from ..pages import check_password, front_of, password_there
from ..places import find_cities
from ..routes import WAIT_S, Route, write_routes
from . import data, strong, tls
from .accounts import STEP_UP_S, USER_RE, Limiter, Session, Sessions, Users, net_of

STATIC = os.path.join(os.path.dirname(os.path.realpath(__file__)), "static")
PORT = 8481
COOKIE = "netconfig_session"

# A browser takes a cookie of this name over HTTPS only, from this host only
SAFE_COOKIE = "__Host-" + COOKIE
MIN_PASSWORD = 10
BODY_MAX = 1024 * 1024

# Connections at a time, from one address and from all of them
FROM_ONE = 40
FROM_ALL = 200

# So long a new connection has to say something
HELLO_S = 10

# The Host of a request: a name or an address, and perhaps a port
HOST_RE = re.compile(r"(?:\[(?P<six>[0-9A-Fa-f:.]+)\]|(?P<name>[A-Za-z0-9.-]+))(?::[0-9]{1,5})?")

# What wants the password of the page again
CONFIRM = ("client", "deletebackup", "deploy", "drop_passkey", "drop_totp", "export", "file", "logins", "new_passkey", "new_totp", "recovery", "restore", "save", "ways")

# What the page consists of: nothing else is served from the disk
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/map.js": ("map.js", "text/javascript; charset=utf-8"),
    "/map/detail.json": ("map/detail.json", "application/json"),
    "/map/names.json": ("map/names.json", "application/json"),
    "/map/world.json": ("map/world.json", "application/json"),
}

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


@functools.lru_cache(maxsize=8)
def packed(name, _):
    """Return a file of the page with gzip, and a mark of what it has.

    The second argument is the stamp of the file, so that a newer one is read.
    """
    with open(os.path.join(STATIC, name), "rb") as handle:
        content = handle.read()

    return gzip.compress(content, mtime=0), f'"{hashlib.sha256(content).hexdigest()[:32]}"'


class Refused(Exception):
    """The answer is an error."""

    def __init__(self, code, text, **more):
        super().__init__(text)
        self.code = code
        self.more = more


def text_of(body, key, longest=1000):
    """Return a text of a request, on one line and without control signs.

    It goes into a file with a thing on each line, so nothing in it may start
    a new one.
    """
    value = body.get(key, "")

    if not isinstance(value, str) or len(value) > longest:
        raise Refused(400, f"{key} is no text, or too long")

    return " ".join("".join(char if char.isprintable() else " " for char in value).split())


def word_of(body, key, needed=True):
    """Return a text without spaces."""
    text = text_of(body, key)

    if " " in text or (needed and not text):
        raise Refused(400, f"{key} is needed, and has no spaces")

    return text


def list_of(body, key, longest=500):
    """Return a list of a request."""
    value = body.get(key)

    if not isinstance(value, list) or len(value) > longest:
        raise Refused(400, f"{key} is no list")

    return value


class App:
    """What all requests share."""

    def __init__(self, users, certificate=None, verbose=False):
        self.users = users
        self.strong = strong.Strong(strong_file())
        self.challenges = strong.Challenges()
        self.sessions = Sessions()
        self.limiter = Limiter()
        self.verbose = verbose
        self.tls = certificate
        self.said = ""
        self.audit_lock = threading.Lock()

        # One password at a time: each takes 32 MB, and many at once would
        # all be tried before the first failure counts
        self.login_lock = threading.Lock()

        # Where a user has logged in from. Failures from elsewhere do not
        # lock them out there
        self.known = set()

    @property
    def scheme(self):
        """Return http or https."""
        return "https" if self.tls else "http"

    @property
    def cookie(self):
        """Return the name of the cookie."""
        return SAFE_COOKIE if self.tls else COOKIE

    def set_cookie(self, value, more=""):
        """Return the header that sets the cookie."""
        return "Set-Cookie", f"{self.cookie}={value}; Path=/; {more}HttpOnly; SameSite=Strict" + ("; Secure" if self.tls else "")

    def serves(self, host):
        """Tell whether the Host of a request is a name of this page."""
        match = HOST_RE.fullmatch(host)

        if not match:
            return False

        name = (match["name"] or "").lower().rstrip(".")

        if match["six"]:
            try:
                name = str(ipaddress.IPv6Address(match["six"]))
            except ValueError:
                return False

        return name in tls.LOCAL or bool(self.tls and self.tls.serves(name))

    def audit(self, user, address, what):
        """Write down who did what."""
        # Names and titles come from a page, and may not make a line of theirs
        what = "".join(char if char.isprintable() else "?" for char in what)
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} user={user or '-'} from={address} {what}\n"
        path = os.path.join(state_dir(), "web-audit.log")

        with self.audit_lock:
            try:
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)

                with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as handle:
                    handle.write(line)
            except OSError as error:
                print(f"netconfig-web: audit log: {error}", file=sys.stderr)

    def tend(self):
        """End the sessions that nobody uses, also when nobody asks."""
        while True:
            time.sleep(20)
            self.sessions.sweep()
            self.limiter.sweep()

            if self.tls:
                self.tend_certificate()

    def tend_certificate(self):
        """Take a new certificate, or say that one is needed."""
        try:
            if self.tls.refresh():
                print("netconfig-web: has a new certificate now", flush=True)

            text = self.tls.warning()
        except Exception as error:
            # The one it has goes on, whatever is wrong with the new one
            text = f"the new certificate is not used: {error}"

        if text and text != self.said:
            print(f"netconfig-web: {text}", file=sys.stderr, flush=True)

        self.said = text or self.said

    def finish(self, seconds):
        """Let what runs at the switches come to its end."""
        desks = [session.desk for session in self.sessions.live.values()]
        self.sessions.clear()
        until = time.monotonic() + seconds

        while any(desk.running for desk in desks) and time.monotonic() < until:
            time.sleep(0.2)


class Handler(http.server.BaseHTTPRequestHandler):
    """One request."""

    protocol_version = "HTTP/1.1"
    timeout = 60
    app = None

    # The body as it came, for the signature
    raw = b""

    def version_string(self):
        """Do not name the version of Python."""
        return "netconfig-web"

    def log_message(self, format, *args):
        """Write a line for each request when that is wanted."""
        if self.app.verbose:
            print(f"{self.address_string()} {format % args}", file=sys.stderr)

    # Answers

    def reply(self, code, body, kind="application/json", more=()):
        """Send a whole answer."""
        self.send_response(code)

        own = {name for name, _ in more}

        for name, value in [*((name, value) for name, value in HEADERS.items() if name not in own), ("Content-Type", kind), *([] if code == 304 else [("Content-Length", str(len(body)))]), *more]:
            self.send_header(name, value)

        self.end_headers()

        if self.command != "HEAD":
            self.wfile.write(body)

    def say(self, values, code=200, more=()):
        """Send an answer as JSON."""
        self.reply(code, json.dumps(values, separators=(",", ":")).encode("utf-8"), more=more)

    def answer(self, what):
        """Send what a function returns, or what went wrong in words."""
        try:
            values = what()
        except Refused as error:
            self.say({"error": str(error), **error.more}, error.code)
        except (ConfigError, SwitchError) as error:
            self.say({"error": str(error)}, 409)
        else:
            if values is not None:
                self.say(values)

    # Who asks

    def session(self, use=True):
        """Return the session of the cookie."""
        try:
            jar = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            jar = {}

        session = self.app.sessions.get(jar[self.app.cookie].value if self.app.cookie in jar else "", False)

        if not session:
            raise Refused(401, "log in first", **self.ways_in())

        if session.key and not session.fresh(self.proof(session.key), 2 * strong.PROOF_S + 1):
            raise Refused(401, "this request came before")

        # A copied cookie does not keep a login alive
        if use:
            session.used = time.time()

        return session

    def proof(self, key):
        """Check that the key of the browser signed this request; return its nonce."""
        # What starts by itself, like a download, has it in the address
        path, _, late = self.path.partition("&proof=" if "&proof=" in self.path else "?proof=")

        try:
            when, nonce = strong.check_proof(key, late or self.headers.get("X-Netconfig-Proof", ""), self.command, path, self.raw)
        except ValueError as error:
            raise Refused(401, "not from the browser that logged in: log in again", **self.ways_in()) from error

        if abs(time.time() - when) > strong.PROOF_S:
            # The clock of the browser may be wrong, it signs again with this one
            raise Refused(401, "the clock of this browser is wrong", clock=time.time())

        return nonce

    @property
    def passkey_host(self):
        """Return the name that a passkey is made for here, "" for none."""
        return strong.passkey_host(self.headers.get("Host", "").lower()) if strong.usable() else ""

    def ways_in(self):
        """Tell the login form what it can offer."""
        host = self.passkey_host
        there = host and any(entry["host"] == host for one in self.app.strong.load().values() for entry in one.get("passkeys", []))
        return {"keys": strong.usable(), "passkey": self.passkey_ask("login") if there else None}

    def passkey_ask(self, purpose):
        """Return what the page hands to a passkey."""
        return {"host": self.passkey_host, "challenge": self.app.challenges.new(purpose)}

    def check_passkey(self, answer, purpose, user=None):
        """Return whose passkey signed, None when it is not good."""
        if not strong.usable() or not isinstance(answer, dict):
            return None

        owner, entry = self.app.strong.find_passkey(answer.get("id"))

        if not entry or (user and owner != user):
            return None

        try:
            count = strong.check_passkey(entry, answer, purpose, self.app.challenges, self.origins(), self.passkey_host)
        except ValueError:
            return None

        self.app.strong.use_passkey(owner, entry["id"], count)
        return owner

    def origins(self):
        """Return where the page is, as a browser says it. The host was checked."""
        return (f"{self.app.scheme}://{self.headers.get('Host', '')}".lower(),)

    def check_host(self):
        """Refuse another name that leads to this computer."""
        if not self.app.serves(self.headers.get("Host", "")):
            self.close_connection = True
            raise Refused(421, "this name is not served here: use one of the certificate" if self.app.tls else "this name is not served here, use http://localhost and the port that netconfig-web says")

    def check_page(self):
        """Refuse a change that does not come from the page itself."""
        # The host was checked before, so this is the page with its port
        if self.headers.get("Origin", "").lower() not in self.origins() or self.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
            self.close_connection = True
            raise Refused(403, "not from this page")

    def body(self):
        """Return the JSON object of a request."""
        size = self.headers.get("Content-Length", "")

        if not size.isascii() or not size.isdigit() or int(size) > BODY_MAX:
            self.close_connection = True
            raise Refused(413, "no body, or too much of it")

        raw = self.raw = self.rfile.read(int(size))

        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            raise Refused(415, "JSON only")

        try:
            values = json.loads(raw)
        except (RecursionError, ValueError):
            values = None

        if not isinstance(values, dict):
            raise Refused(400, "not a JSON object")

        return values

    def step_up(self, session, body, what):
        """Ask for the password again, unless it was given just now."""
        if time.time() < session.password_until:
            return

        password, passkey = body.get("password"), body.get("passkey")
        key = "confirm:" + session.user
        host = self.passkey_host
        purpose = "confirm:" + session.token

        def refuse(text):
            """Say what is wrong, and what can be given."""
            there = host and any(entry["host"] == host for entry in self.app.strong.of(session.user)["passkeys"])
            raise Refused(403, text, password=True, passkey=self.passkey_ask(purpose) if there else None)

        if not passkey and (not isinstance(password, str) or not password):
            refuse("your password again, to confirm")

        with self.app.login_lock:
            wait = self.app.limiter.blocked(key)

            if wait:
                good = False
            elif passkey:
                good = self.check_passkey(passkey, purpose, session.user)
            else:
                good = len(password) <= 1024 and self.app.users.verify(session.user, password)

            if good:
                self.app.limiter.good(key)
            elif not wait:
                self.app.limiter.fail(key)

        if wait:
            refuse(f"too many wrong passwords: try again in {wait // 60 + 1} minutes")

        if not good:
            self.audit(session, f"{what} refused, wrong {'passkey' if passkey else 'password'}")
            time.sleep(0.5)
            refuse("this passkey is not good here" if passkey else "wrong password")

        session.password_until = time.time() + STEP_UP_S

    def audit(self, session, what):
        """Write down what a session did."""
        self.app.audit(session.user, self.client_address[0], what)

    # Looking

    def do_GET(self):
        """Send the page, or something for it."""
        self.answer(self.get)

    do_HEAD = do_GET

    def get(self):
        """Answer a GET."""
        self.raw = b""
        self.check_host()
        url = urllib.parse.urlsplit(self.path)
        path = url.path

        if path in FILES:
            self.page(*FILES[path])
            return None

        if path == "/ca.crt" and self.app.tls and self.app.tls.ca:
            # For a phone: it has no secret in it, and comes before any login
            self.reply(200, self.app.tls.ca, "application/x-x509-ca-cert", [("Content-Disposition", 'attachment; filename="netconfig-ca.crt"')])
            return None

        if path == "/api/events":
            # Looking on is no use of the session: it ends as without
            self.events(self.session(use=False))
            return None

        if not path.startswith("/api/"):
            raise Refused(404, "nothing here")

        session = self.session()
        look = getattr(self, "get_" + path[len("/api/"):], None) if re.fullmatch(r"/api/[a-z]+", path) else None

        if not look:
            raise Refused(404, "nothing here")

        words = {key: values[0] for key, values in urllib.parse.parse_qs(url.query).items()}

        with session.desk.lock:
            session.desk.sync()
            return look(session, words)

    def page(self, name, kind):
        """Send a file of the page."""
        if not name.startswith("map/"):
            with open(os.path.join(STATIC, name), "rb") as handle:
                self.reply(200, handle.read(), kind)

            return

        # The map is large and has no secret: a browser may keep it, and asks
        # only whether it is still the same
        content, mark = packed(name, stamp_of(os.path.join(STATIC, name)))
        more = [("Cache-Control", "no-cache"), ("ETag", mark)]

        if self.headers.get("If-None-Match") == mark:
            self.reply(304, b"", kind, more)
        else:
            self.reply(200, content, kind, [*more, ("Content-Encoding", "gzip")])

    def events(self, session):
        """Send the overview anew whenever something changed."""
        self.send_response(200)

        for name, value in [*HEADERS.items(), ("Content-Type", "text/event-stream; charset=utf-8"), ("X-Accel-Buffering", "no"), ("Connection", "close")]:
            self.send_header(name, value)

        self.end_headers()
        self.close_connection = True
        count = -1

        try:
            while True:
                if session.desk.closed or session.over:
                    self.wfile.write(b"event: over\ndata: {}\n\n")
                    self.wfile.flush()
                    return

                now = session.desk.wait(count, 10)

                if session.desk.closed:
                    continue

                if now == count:
                    self.wfile.write(b": still here\n\n")
                    self.wfile.flush()
                    continue

                with session.desk.lock:
                    values = data.state(session.desk)

                count = values["count"]
                self.wfile.write(f"event: state\ndata: {json.dumps({**values, 'clock': time.time()}, separators=(',', ':'))}\n\n".encode("utf-8"))
                self.wfile.flush()
        except OSError:
            # The page was closed
            return

    @staticmethod
    def switch(session, name):
        """Return the name of a switch there is."""
        if not isinstance(name, str) or name not in session.desk.work.config.switches:
            raise Refused(404, "there is no such device any more")

        return name

    def device(self, session, name):
        """Return the name of an OpenWrt device or a Linux host."""
        if session.desk.work.config.switches[self.switch(session, name)].kind not in ROUTERS:
            raise Refused(400, f"{name} is no OpenWrt device and no Linux host")

        return name

    @staticmethod
    def kind(name):
        """Return a kind of line there is."""
        if name not in KINDS:
            raise Refused(400, "no such kind")

        return name

    def get_session(self, session, _):
        """Who is logged in."""
        return {"user": session.user, "token": session.page_token}

    def get_state(self, session, _):
        """The overview."""
        return {**data.state(session.desk), "clock": time.time()}

    def get_info(self, session, words):
        """About a switch."""
        return {"facts": data.info(session.desk.work, self.switch(session, words.get("name")))}

    def get_cities(self, _, words):
        """The cities with a name that begins like a text."""
        return {"cities": [{"position": position, "name": name} for position, name in find_cities(words.get("text", "")[:100])]}

    def get_ports(self, session, words):
        """The ports of a stack."""
        return {"ports": data.ports(session.desk.work, words.get("stack", ""))}

    def get_table(self, session, words):
        """The grid: which port is in which VLAN."""
        return data.grid(session.desk.work, words.get("stack", ""))

    def get_port(self, session, words):
        """What can be chosen for a port."""
        name, port = self.port(session, [words.get("name"), port_key(words.get("port", ""))])
        return data.port_choice(session.desk.work, name, port)

    def get_groups(self, session, words):
        """The groups of a stack."""
        return data.group_choice(session.desk.work, self.stack(session, words.get("stack")))

    def get_copy(self, session, words):
        """The switches to copy from, or what a copy of one would write."""
        work = session.desk.work
        name = self.switch(session, words.get("name"))

        if not words.get("source"):
            return {"known": work.copy_sources(name)}

        source = self.switch(session, words.get("source"))
        return {
            "several": [f"port {port}: untagged in VLAN {number_list({line.vid, *line.also})}, its PVID is {line.vid}" for port, line in work.copy_several(source, name).items()],
            "notes": [{"text": text, "warn": text.startswith("[warn]")} for text in work.copy_plan(source, name, words.get("several") == "yes")[2]],
        }

    def get_clone(self, session, words):
        """What a copy of a device to a new one would write."""
        name = self.switch(session, words.get("name"))
        notes = clone_plan(session.desk.work.config, name, word_of(words, "new"), word_of(words, "address"), word_of(words, "user", False))[1]
        return {"notes": [{"text": text, "warn": text.startswith("[warn]")} for text in notes]}

    def get_ways(self, session, words):
        """The ways to a switch, or the jump hosts for a new one."""
        name = words.get("name", "")
        return data.ways(session.desk.work, self.switch(session, name) if name else "")

    def get_place(self, session, words):
        """Where a switch is, for a move to another place."""
        return data.place(session.desk.work, self.switch(session, words.get("name")))

    def get_lines(self, session, words):
        """The lines of a kind for a device."""
        kind = words.get("kind")

        # The ports are no lines, then only the numbers are wanted
        return data.lines(session.desk.work, self.device(session, words.get("name")), kind if kind == "ports" else self.kind(kind))

    def get_form(self, session, words):
        """The fields of a line."""
        return data.form(session.desk.work, self.device(session, words.get("name")), self.kind(words.get("kind")), words.get("key", ""))

    def get_file(self, session, words):
        """One of the files as a text."""
        config = session.desk.work.config
        name = words.get("name")
        heads = config.heads()

        if name not in heads:
            raise Refused(404, "no such file")

        found = config.lines(name)
        return {"name": name, "text": "\n".join(found) + "\n" if found else heads[name], "was": self.sum(found)}

    @staticmethod
    def sum(lines):
        """Return what tells whether a file is still the same."""
        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()

    def get_job(self, session, words):
        """A job with all of its lines."""
        return data.job_all(session.desk.job(self.number(words.get("id"))))

    def get_backups(self, session, words):
        """The backups of a device, or all of them."""
        return {"backups": data.backups(session.desk.work, words.get("name", ""))}

    def get_restore(self, session, words):
        """What to know before a backup is restored."""
        return {"notes": [{"text": data.without_keys(text), "warn": text.startswith("[warn]")} for text in session.desk.work.restore_notes(self.backup(session, words.get("id")))]}

    def get_download(self, session, words):
        """The file of an export."""
        name, content = session.desk.job(self.number(words.get("id"))).file or (None, None)

        if name is None:
            raise Refused(404, "there is no file")

        self.audit(session, f"downloaded {name}")
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
        self.reply(200, content, "application/octet-stream", [("Content-Disposition", f'attachment; filename="{name}"')])

    @staticmethod
    def backup(session, wanted):
        """Return a backup by its id."""
        found = next((backup for backup in session.desk.work.backups.list() if backup.id == wanted), None)

        if not found:
            raise Refused(404, "there is no such backup any more")

        return found

    @staticmethod
    def number(value):
        """Return the number of a job."""
        if isinstance(value, int) or (isinstance(value, str) and value.isascii() and value.isdigit()):
            return int(value)

        raise Refused(400, "no number")

    # Changing

    def do_POST(self):
        """Change something."""
        self.answer(self.post)

    def post(self):
        """Answer a POST."""
        self.check_host()
        self.check_page()
        body = self.body()
        path = self.path

        if path == "/api/login":
            return self.login(body)

        if path == "/api/resume":
            return self.resume(body)

        session = self.session()

        if not hmac.compare_digest(self.headers.get("X-Netconfig-Token", "").encode("utf-8"), session.page_token.encode("utf-8")):
            raise Refused(403, "the page is out of date: load it again")

        if path == "/api/logout":
            # Who logs out does not want to be let in again by itself
            self.app.strong.forget_key(session.key)
            self.app.sessions.drop(session)
            self.audit(session, "logout")
            self.say({}, more=[self.app.set_cookie("", "Max-Age=0; ")])
            return None

        change = getattr(self, "post_" + path[len("/api/"):], None) if re.fullmatch(r"/api/[a-z_]+", path) else None

        if not change:
            raise Refused(404, "nothing here")

        # Before the lock: it takes its time, and other tabs go on meanwhile
        if path[len("/api/"):] in CONFIRM and body.get("what") != "open":
            self.step_up(session, body, path)

        with session.desk.lock:
            session.desk.sync()
            values = change(session, body)
            session.desk.bump()

        return values or {}

    def key_of(self, body):
        """Return the key of a browser that logs in, "" without the package."""
        if not strong.usable():
            return ""

        key = body.get("key")

        try:
            strong.browser_key(key)
        except ValueError as error:
            raise Refused(400, "this browser gave no key to sign with, and netconfig needs one") from error

        self.proof(key)
        return key

    def who(self, body, shown):
        """Check a login; return (user, how), user None for a wrong one.

        With HOW empty the password was right, and something more is needed.
        """
        if body.get("passkey"):
            return self.check_passkey(body["passkey"], "login"), "passkey"

        if shown == "?" or not self.app.users.verify(shown, body.get("password", "")):
            return None, "password"

        if not self.app.strong.needs_second(shown):
            return shown, "password"

        if not body.get("code"):
            return shown, ""

        how = self.app.strong.take_code(shown, body["code"])
        return (shown, how) if how else (None, "code")

    def login(self, body):
        """Start a session for a password, with a code when there is one, or a passkey."""
        address = self.client_address[0]
        user, password, code = (body.get(key, "") for key in ("user", "password", "code"))

        if not all(isinstance(text, str) and len(text) <= 1024 for text in (user, password, code)):
            raise Refused(400, "a user and a password")

        key = self.key_of(body)
        shown = user if USER_RE.match(user) and not body.get("passkey") else "?"
        net = net_of(address)
        keys = ["from:" + net]

        # Others who try a name must not lock out its owner
        if (shown, net) not in self.app.known and not body.get("passkey"):
            keys.append("user:" + shown)

        with self.app.login_lock:
            wait = max(self.app.limiter.blocked(key) for key in keys)
            found, how = (None, "") if wait else self.who(body, shown)

            # The password alone is no reason to forget the wrong codes
            if not wait and how:
                for one in keys:
                    (self.app.limiter.good if found else self.app.limiter.fail)(one)

                if found:
                    self.app.known.add((found, net))

        if wait:
            # Once in each pause, or the log could be filled from outside
            if any([self.app.limiter.first(key) for key in keys if self.app.limiter.blocked(key)]):
                self.app.audit(shown, address, "login refused, too many failed")

            raise Refused(429, f"too many failed logins: try again in {wait // 60 + 1} minutes")

        if not found:
            self.app.audit(shown, address, f"login failed, wrong {how}")
            time.sleep(0.5)
            raise Refused(401, {"code": "wrong code, or one that was used", "passkey": "this passkey is not known here"}.get(how, "wrong user or password"), again=how == "code")

        if not how:
            host = self.passkey_host
            has = self.app.strong.of(found)
            mine = host and any(entry["host"] == host for entry in has["passkeys"])
            raise Refused(401, "", second={"code": bool(has["totp"]), "passkey": self.passkey_ask("login") if mine else None})

        if key:
            # A browser is remembered for one account, the last one
            self.app.strong.forget_key(key)

            if body.get("remember") is True:
                self.app.strong.remember(found, key, strong.browser_name(self.headers.get("User-Agent", "")), address)

        return self.welcome(found, key, f"login with {how}")

    def resume(self, body):
        """Start a session for a browser that is remembered."""
        key = self.key_of(body)
        user = self.app.strong.find_browser(key) if key else None

        if not user or user not in self.app.users.load():
            raise Refused(401, "log in first", **self.ways_in())

        self.app.strong.use_browser(user, key, self.client_address[0])
        self.app.known.add((user, net_of(self.client_address[0])))
        return self.welcome(user, key, "login of a remembered browser")

    def welcome(self, user, key, what):
        """Start the session."""
        address = self.client_address[0]
        session = Session(user, Desk(lambda text: self.app.audit(user, address, text)), key)
        self.app.sessions.add(session)
        self.app.audit(user, address, what)
        self.say({"user": user, "token": session.page_token}, more=[self.app.set_cookie(session.token)])
        return None

    # What makes the own login stronger

    def get_strong(self, session, _):
        """What the account has."""
        one = self.app.strong.of(session.user)
        passkeys = [{"id": entry["id"], **{key: entry[key] for key in ("name", "host", "made", "used")}} for entry in one["passkeys"]]
        browsers = [{"id": strong.browser_id(entry["key"]), "here": entry["key"] == session.key, **{key: entry[key] for key in ("name", "address", "made", "used")}} for entry in one["browsers"]]
        return {"keys": strong.usable(), "host": self.passkey_host, "totp": bool(one["totp"]), "codes": len(one["codes"]), "passkeys": passkeys, "browsers": browsers}

    def post_new_totp(self, session, _):
        """Make a key for an app. It counts after a code of it was typed."""
        session.new_totp = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
        link = strong.totp_link(session.new_totp, session.user, socket.gethostname())
        return {"key": session.new_totp, "link": link, "rows": qr.rows_of(link)}

    def post_set_totp(self, session, body):
        """Ask for codes of that key from now on."""
        code = strong.plain_code(text_of(body, "code"))
        step = strong.step_of(session.new_totp, code) if session.new_totp and re.fullmatch(r"[0-9]{6}", code) else None

        if not step:
            raise Refused(409, "this is not the code of now: is the time of the phone and of this computer right?")

        codes = self.app.strong.set_totp(session.user, session.new_totp, step)
        session.new_totp = ""
        self.audit(session, "codes of an app are asked for now")
        return {"codes": codes}

    def post_drop_totp(self, session, _):
        """Ask for no codes any more."""
        self.app.strong.change(session.user, lambda one: one.update(totp=None))
        self.audit(session, "codes of an app are not asked for any more")

    def post_recovery(self, session, _):
        """Make new recovery codes, the old ones are not good any more."""
        if not self.app.strong.needs_second(session.user):
            raise Refused(409, "there is nothing to recover from yet")

        self.audit(session, "new recovery codes")
        return {"codes": self.app.strong.recovery(session.user)}

    def post_new_passkey(self, session, _):
        """Begin to make a passkey."""
        if not self.passkey_host:
            raise Refused(409, "a passkey needs a name in the address, not a number" if strong.usable() else "passkeys need a package on the computer netconfig runs on: apk add py3-cryptography")

        known = [entry["id"] for entry in self.app.strong.of(session.user)["passkeys"] if entry["host"] == self.passkey_host]
        return {**self.passkey_ask("new:" + session.token), "user": session.user, "account": strong.pack(hashlib.sha256(session.user.encode("utf-8")).digest()), "known": known}

    def post_add_passkey(self, session, body):
        """Take the passkey that was made."""
        name = text_of(body, "name", 60) or strong.browser_name(self.headers.get("User-Agent", ""))

        try:
            entry = strong.new_passkey(body, "new:" + session.token, self.app.challenges, self.origins(), self.passkey_host)
        except ValueError as error:
            raise Refused(409, f"the passkey was not taken: {error}") from error

        if self.app.strong.find_passkey(entry["id"])[1]:
            raise Refused(409, "this passkey is known already")

        codes = self.app.strong.add_passkey(session.user, {**entry, "name": name})
        self.audit(session, f"a new passkey: {name}")
        return {"codes": codes}

    def post_drop_passkey(self, session, body):
        """Take a passkey no more."""
        wanted = text_of(body, "id", 2000)
        self.app.strong.change(session.user, lambda one: one.update(passkeys=[entry for entry in one["passkeys"] if entry["id"] != wanted]))
        self.audit(session, "a passkey was removed")

    def post_drop_browser(self, session, body):
        """Forget a browser and end its logins, or all but this one."""
        wanted = text_of(body, "id")
        keys = {entry["key"] for entry in self.app.strong.of(session.user)["browsers"] if entry["key"] != session.key}

        if wanted != "others":
            keys = {entry["key"] for entry in self.app.strong.of(session.user)["browsers"] if strong.browser_id(entry["key"]) == wanted}

        self.app.strong.change(session.user, lambda one: one.update(browsers=[entry for entry in one["browsers"] if entry["key"] not in keys]))
        self.audit(session, "all other browsers have to log in again" if wanted == "others" else "a remembered browser was removed")

        # Those that are logged in without being remembered go too
        self.app.sessions.drop_where(lambda one: one.user == session.user and (one is not session if wanted == "others" else one.key and one.key in keys))

    def names(self, session, body):
        """Return the switches that a request is about."""
        names = [self.switch(session, name) for name in list_of(body, "names")]

        if not names:
            raise Refused(400, "no device chosen")

        # In the order of the files, as the full screen does it
        return [name for name in session.desk.work.config.switches if name in names]

    @staticmethod
    def stack(session, name):
        """Return the name of a stack there is."""
        if not isinstance(name, str) or name not in session.desk.work.config.stacks():
            raise Refused(404, "there is no such stack any more")

        return name

    def port(self, session, value):
        """Return a port there is, as (switch, port)."""
        if not isinstance(value, list) or len(value) != 2:
            raise Refused(400, "no port")

        name, port = self.switch(session, value[0]), value[1]
        state = session.desk.work.states.get(name)

        if not state or port not in state.ports or isinstance(port, bool):
            raise Refused(404, f"{name} has no such port, or was never asked")

        return name, port

    @staticmethod
    def started(job):
        """Tell the page which job to follow."""
        return {"job": job.number}

    # What takes a job

    def post_refresh(self, session, body):
        """Ask switches."""
        return self.started(session.desk.refresh(self.names(session, body)))

    def post_look(self, session, body):
        """Look what kind of device a new one is."""
        address = word_of(body, "address")
        return self.started(session.desk.start("look", f"Look what {address} is", [], look_at, address, word_of(body, "via", False), word_of(body, "user", False)))

    def post_changes(self, session, body):
        """Show what would change."""
        return self.started(session.desk.changes(self.names(session, body)))

    def post_files(self, session, body):
        """Show the files that devices would have."""
        return self.started(session.desk.files(self.names(session, body)))

    def post_deploy(self, session, body):
        """Make the changes that were shown."""
        job = session.desk.deploy(self.number(body.get("job")), body.get("save") is True)
        self.audit(session, job.title)
        return self.started(job)

    def post_save(self, session, body):
        """Save on switches what they run."""
        job = session.desk.save(self.names(session, body))
        self.audit(session, job.title)
        return self.started(job)

    def post_stop(self, session, body):
        """Stop a job that only looks, or that waits."""
        session.desk.stop(self.number(body.get("job")))

    def post_answer(self, session, body):
        """The answer to what a job asks."""
        text = body.get("text")

        if text is not None and (not isinstance(text, str) or len(text) > 1024):
            raise Refused(400, "no text")

        session.desk.answer(self.number(body.get("job")), text)

    def post_import(self, session, body):
        """Take what a switch has into the files."""
        name = self.switch(session, body.get("name"))
        group = word_of(body, "group", needed=session.desk.work.config.switches[name].kind not in ROUTERS)

        if group and wrong_group_name(group):
            raise Refused(400, wrong_group_name(group))

        return self.started(session.desk.import_one(name, group))

    def post_logins(self, session, body):
        """The logins, and the master password."""
        what = body.get("what")

        if what in ("set", "forget"):
            name = self.switch(session, body.get("name"))
            job = session.desk.log_in(name, word_of(body, "user")) if what == "set" else session.desk.start("login", f"Clear the password for {name}", [name], forget, name)
        elif what in ("open", "change", "clear"):
            title, work = {"open": ("Open the saved logins", open_logins), "change": ("Change the master password", change_master), "clear": ("Clear the master password", clear_master)}[what]
            job = session.desk.start("logins", title, [] if what == "open" else None, work)
        else:
            raise Refused(400, "no such thing")

        self.audit(session, job.title)
        return self.started(job)

    def post_take(self, session, body):
        """Take one thing of a device into the files."""
        name = self.device(session, body.get("name"))
        key = word_of(body, "key")

        if name not in session.desk.work.states:
            raise Refused(409, f"{name} was never asked")

        return self.started(session.desk.start("take", f"Take {key} into the files", [name], take, name, key))

    def get_ignorable(self, session, words):
        """What of the devices of a task can be left alone."""
        job = session.desk.job(self.number(words.get("id")))
        return {"rows": data.ignorable(session.desk.work, [name for name in job.ignorable if name in session.desk.work.config.switches])}

    def post_ignore(self, session, body):
        """Leave interfaces and tunnels alone, or no more."""
        work = session.desk.work

        if session.desk.running:
            raise ConfigError(f"wait for this to end first: {session.desk.running.title}")

        for one in list_of(body, "rows"):
            if not isinstance(one, dict):
                raise Refused(400, "no such row")

            name = self.device(session, one.get("name"))
            line = next((line for line, *_ in view.ignorable(work, name) if line.kind == one.get("kind") and line.key == one.get("key")), None)

            if not line:
                raise Refused(404, "no such line")

            work.ignore(name, line, one.get("ignored") is True)

    def post_password(self, session, body):
        """Set the password of a WiFi network."""
        line = self.line(session, "ssid", body.get("key"))
        text = body.get("text")

        if not isinstance(text, str):
            raise Refused(400, "no text")

        if not line["security"].startswith("wpa"):
            raise ConfigError(f"{line.key} has no password, its security is {line['security']}")

        check_password(text)
        return self.started(session.desk.start("password", f"Password of {line.key}", [], wifi_password, line.key, text))

    def post_phone(self, session, body):
        """Add a phone to a tunnel."""
        name = self.device(session, body.get("name"))
        options = {"via": name, "address": word_of(body, "address"), "full": "yes" if body.get("full") is True else ""}
        tunnel, member = self.word(body, "tunnel"), self.word(body, "member")
        check_line(Line("tunnel", f"{tunnel}/{member}", {key: value for key, value in options.items() if value}), f"{tunnel}/{member}")
        return self.started(session.desk.start("phone", f"Add {member} to {tunnel}", [], add_client, tunnel, member, options))

    def post_client(self, session, body):
        """Show the file for a phone, with its key."""
        line = self.line(session, "tunnel", body.get("key"))
        job = session.desk.start("client", f"WireGuard for {line.name}", [], show_client, line.key)
        self.audit(session, job.title)
        return self.started(job)

    # Backups

    def post_backup(self, session, body):
        """Make a backup of switches now."""
        return self.started(session.desk.back_up(self.names(session, body)))

    def post_compare(self, session, body):
        """Show what is different since a backup, or between two."""
        old = self.backup(session, body.get("id"))

        if not body.get("other"):
            return self.started(session.desk.compare(old))

        # What came later is always the new one
        old, new = sorted((old, self.backup(session, body["other"])), key=lambda one: one.when)
        return self.started(session.desk.compare(old, new))

    def post_restore(self, session, body):
        """Give a device a backup back."""
        backup = self.backup(session, body.get("id"))
        job = session.desk.restore(backup)
        self.audit(session, job.title)
        return self.started(job)

    def post_export(self, session, body):
        """Open a backup for a download."""
        backup = self.backup(session, body.get("id"))
        job = session.desk.start("export", f"Download {backup.id}", [], export, backup)

        # An older one is not kept open for longer than it is needed
        for other in session.desk.jobs[:-1]:
            other.file = None

        self.audit(session, job.title)
        return self.started(job)

    def post_encrypt(self, session, _):
        """Encrypt the backups that are not."""
        return self.started(session.desk.start("encrypt", "Encrypt the backups", None, encrypt))

    def post_deletebackup(self, session, body):
        """Delete a backup."""
        backup = self.backup(session, body.get("id"))
        session.desk.work.backups.remove(backup)
        self.audit(session, f"deleted the backup {backup.id}")

    # What only changes the files

    def post_add(self, session, body):
        """Add a switch."""
        config = session.desk.work.config
        name, address = word_of(body, "name"), word_of(body, "address")
        kind = body.get("kind")

        if not NAME_RE.match(name):
            raise Refused(400, "a name has letters, digits and _ . - only")

        if name in config.switches or name in config.stacks():
            raise Refused(409, f"{name} is there already")

        if kind not in labels():
            raise Refused(400, "no such kind")

        user, stack = word_of(body, "user", False), word_of(body, "stack", False)
        web = {key: "yes" for key in ("https", "insecure") if body.get(key) is True and kind not in ROUTERS}
        options = {"type": "" if kind == "omada-es" else kind, **web, "stack": stack, "via": word_of(body, "via", False), "user": user, "location": text_of(body, "location"), "folder": clean_folder(text_of(body, "folder"))}
        config.put_switch(name, address, options)
        self.audit(session, f"added {name} {address}")

    def post_location(self, session, body):
        """Set where switches are."""
        location = text_of(body, "location")

        for name in self.names(session, body):
            session.desk.work.config.put_location(name, location)

    def post_position(self, session, body):
        """Set where switches or a folder are on the map, an empty one is none."""
        config = session.desk.work.config

        if "folder" in body:
            config.put_folder_position(text_of(body, "folder"), text_of(body, "position"))
        else:
            config.put_position(self.names(session, body), text_of(body, "position"))

    def post_folder(self, session, body):
        """Put switches into a folder, an empty one takes them out."""
        session.desk.work.config.put_folder(self.names(session, body), text_of(body, "folder"))

    def post_groupfolder(self, session, body):
        """Put a VLAN group into a folder, an empty one takes it out."""
        config = session.desk.work.config
        group = body.get("group")

        if not isinstance(group, str) or group not in config.groups:
            raise Refused(404, "there is no such group any more")

        config.arrange(groups={group: text_of(body, "folder")})

    def post_foldername(self, session, body):
        """Give a folder another path: another name, or a place elsewhere."""
        old, new = clean_folder(text_of(body, "folder")), clean_folder(text_of(body, "new"))
        config = session.desk.work.config
        merged = new in config.folders() and new != old
        config.move_folder(old, new, merge=body.get("merge") is True)
        self.audit(session, f"the folder {old} is a part of {new} now" if merged else f"the folder {old} is {new} now")

    def post_newfolder(self, session, body):
        """Make a folder with nothing in it."""
        folder = clean_folder(text_of(body, "folder"))
        session.desk.work.config.add_folder(folder)
        self.audit(session, f"made the folder {folder}")

    def post_dropfolder(self, session, body):
        """Remove a folder, what is in it goes to the one above."""
        folder = clean_folder(text_of(body, "folder"))
        session.desk.work.config.remove_folder(folder)
        self.audit(session, f"removed the folder {folder}")

    def post_shiftfolder(self, session, body):
        """Put a folder further up or down among those next to it."""
        by = body.get("by")

        if by not in (-1, 1) or isinstance(by, bool):
            raise Refused(400, "up is -1, down is 1")

        session.desk.work.config.shift_folder(clean_folder(text_of(body, "folder")), by)

    def post_undofolders(self, session, _):
        """Take the last change of folders back."""
        session.desk.work.config.undo_folders()
        self.audit(session, "took the last change of the folders back")

    def post_ways(self, session, body):
        """Set the ways to a switch."""
        name = self.switch(session, body.get("name"))
        routes = []

        for way in list_of(body, "ways", 9):
            if not isinstance(way, dict) or isinstance(way.get("wait"), bool) or not isinstance(way.get("wait", WAIT_S), int) or not 1 <= way.get("wait", WAIT_S) <= 600:
                raise Refused(400, "the seconds are a number from 1 to 600")

            routes.append(Route("", word_of(way, "address"), word_of(way, "via", False), way.get("wait", WAIT_S)))

        if not routes:
            raise Refused(400, "it needs an address")

        config = session.desk.work.config
        config.put_switch(name, routes[0].address, {**config.switches[name].options, **write_routes(routes)})
        self.audit(session, f"ways to {name}: {', '.join(route.text for route in routes)}")

    def post_place(self, session, body):
        """Show what another address and management VLAN would do."""
        name = self.switch(session, body.get("name"))
        target = read_target(word_of(body, "address"), word_of(body, "gateway", False), word_of(body, "vlan"))
        return self.started(session.desk.move(name, target))

    def post_groups(self, session, body):
        """Set the groups of a stack, new ones are made."""
        config = session.desk.work.config
        stack = self.stack(session, body.get("stack"))
        groups = [group_name(word_of({"group": group}, "group")) for group in list_of(body, "groups")]

        for wrong in filter(None, map(wrong_group_name, groups)):
            raise Refused(400, wrong)

        for group in groups:
            if group not in config.groups:
                config.put_vlans(group, [])

        # A member that still had an old group would give it to the whole
        # stack, so all of them get the same line
        for name in [switch.name for switch in config.stacks()[stack]]:
            switch = config.switches[name]
            config.put_switch(name, switch.address, dict(switch.options, groups=",".join(groups)))

    def post_copy(self, session, body):
        """Give a switch the VLANs and ports of another one, in the files."""
        source, name = self.switch(session, body.get("source")), self.switch(session, body.get("name"))
        session.desk.work.copy_ports(source, name, body.get("several") is True)
        self.audit(session, f"copied the ports of {source} to {name}")

    def post_clone(self, session, body):
        """Make a new device that is a copy of one, in the files."""
        source, name, address = self.switch(session, body.get("name")), word_of(body, "new"), word_of(body, "address")
        clone(session.desk.work.config, source, name, address, word_of(body, "user", False))
        self.audit(session, f"copied {source} to the new device {name} {address}")

    def post_stackname(self, session, body):
        """Give a stack another name."""
        stack, name = self.stack(session, body.get("stack")), word_of(body, "name")
        session.desk.work.config.rename_stack(stack, name)
        self.audit(session, f"renamed the stack {stack} to {name}")

    def post_name(self, session, body):
        """Give a switch another name, with all that is kept of it."""
        old, new = self.switch(session, body.get("name")), word_of(body, "new")
        wrong = session.desk.work.config.wrong_switch_name(old, new)

        if wrong:
            raise ConfigError(wrong)

        job = session.desk.start("rename", f"Rename {old} to {new}", None, rename_switch, old, new)
        self.audit(session, job.title)
        return self.started(job)

    def post_group(self, session, body):
        """Make a VLAN group."""
        config = session.desk.work.config
        group = group_name(word_of(body, "group"))

        if group in config.groups:
            raise Refused(409, f"{group} is there already")

        config.put_vlans(group, [], text_of(body, "folder"))

    def post_vlan(self, session, body):
        """Add a VLAN to a group, or change it."""
        config = session.desk.work.config
        group = body.get("group")

        if not isinstance(group, str) or group not in config.groups:
            raise Refused(404, "there is no such group any more")

        vid = parse_vid(word_of(body, "vid"), "VLAN")

        if body.get("new") is True and vid in config.groups[group]:
            raise Refused(409, f"VLAN {vid} is in the group already")

        config.put_vlans(group, [GroupVlan(vid, word_of(body, "name", False), text_of(body, "text"))])

    def post_port(self, session, body):
        """Choose the VLANs of ports, or what they are for."""
        config = session.desk.work.config
        ports = [self.port(session, value) for value in list_of(body, "ports")]
        use = self.use_of(session, ports, body) if "mode" in body else None
        text = text_of(body, "text") if "text" in body else None

        for name, port in ports:
            line = config.ports.get((name, port))
            config.put_port(name, port, use or (line.text if line else "-"), (line.description if line else "") if text is None else text)

    def post_grid(self, session, body):
        """Write what was marked in the grid, all of it or nothing."""
        work = session.desk.work
        grid = Grid(work, self.stack(session, body.get("stack")))
        columns = {column.key: column for column in grid.columns}

        for change in list_of(body, "changes"):
            if not isinstance(change, dict):
                raise Refused(400, "no change of a port")

            column = columns.get(self.port(session, change.get("port")))

            if not column:
                raise Refused(404, "there is no such port in the stack any more")

            if change.get("base") != column.base:
                raise Refused(409, f"port {column.label} was changed by somebody else meanwhile: look, and mark it once more")

            marks = change.get("marks")

            if not isinstance(marks, dict) or not all(vid.isascii() and vid.isdigit() and mark in (TAGGED, UNTAGGED) for vid, mark in marks.items()):
                raise Refused(400, "the marks are T or U by the id of a VLAN")

            column.marks = {int(vid): mark for vid, mark in marks.items()}

            if len(column.untagged) > 1 and change.get("first") not in column.untagged:
                raise Refused(400, "with several untagged VLANs, tell which one has the PVID")

            column.chosen = change.get("first", column.chosen)

        return {"count": len(grid.changed), "notes": grid.write(work)}

    @staticmethod
    def use_of(session, ports, body):
        """Return the USE of ports.conf for what was chosen."""
        mode = body["mode"]

        if mode == "leave":
            return "-"

        config = session.desk.work.config

        if not all(config.vlans_of(config.switches[name]) for name, _ in ports):
            raise ConfigError("the device has no VLANs from a group yet: import them from a device, or choose its groups")

        if mode == "all":
            return "tagged"

        untagged = body.get("untagged") or 0
        tagged = list_of(body, "tagged", 4094) if mode == "some" else []

        also = list_of(body, "also", 4094) if mode in ("all_one", "some") and "also" in body else []

        if not all(isinstance(vid, int) and not isinstance(vid, bool) and 0 <= vid <= 4094 for vid in [untagged, *tagged, *also]) or 0 in tagged + also:
            raise Refused(400, "a VLAN id is 1 to 4094")

        if also and (not untagged or untagged in also or set(also) & set(tagged)):
            raise Refused(400, "with several untagged VLANs one of them has the PVID, and none is tagged too")

        also = tuple(sorted(set(also)))

        if mode == "some" and tagged:
            return Port("trunk", untagged, "", tuple(sorted(set(tagged))), also).text

        if mode not in ("all_one", "some", "one") or not untagged:
            raise Refused(400, "choose at least one VLAN")

        return Port("trunk" if mode == "all_one" else "access", untagged, "", None, also).text

    # The lines about routers

    @staticmethod
    def word(body, key):
        """Return a part of the name of a line."""
        text = word_of(body, key)

        if not WORD_RE.match(text):
            raise Refused(400, "a name has letters, digits and _ . - only")

        return text

    @staticmethod
    def line(session, kind, key):
        """Return a line of the files."""
        line = next((line for line in session.desk.work.config.of_kind(kind) if line.key == key), None)

        if not line:
            raise Refused(404, "that is not there any more")

        return line

    def post_line(self, session, body):
        """Add a line, or change one."""
        work = session.desk.work
        kind = self.kind(body.get("kind"))
        name = self.device(session, body.get("name"))
        old = self.line(session, kind, body["key"]) if body.get("key") else None
        short = self.word(body, "short")
        options = body.get("options")

        if old and old.write() != body.get("was"):
            raise Refused(409, f"{old.key} was changed by somebody else meanwhile: open it again")

        if not isinstance(options, dict):
            raise Refused(400, "no options")

        group = word_of(body, "group", False) if kind in FIREWALL and not old else ""

        if group and group not in work.config.switches[name].fw:
            raise Refused(400, f"{name} is not in the group {group}")

        # A tunnel keeps its name, and a line of a device its device
        if kind == "ssid" or kind in NAMES:
            key = short
        elif old:
            key = old.key.rpartition("/")[0] + "/" + short
        elif kind == "tunnel":
            key = f"{self.word(body, 'tunnel')}/{short}"
        else:
            key = front_of(name, Line(kind, "", {}), group) + short

        values = {field.key: text_of(options, field.key) for field in KINDS[kind].fields}
        line = Line(kind, key, {field: value for field, value in values.items() if value}, text_of(body, "text"))
        check_line(line, key)

        if not old and key in work.config.lines_of[KINDS[kind].file]:
            raise ConfigError(f"{key} is there already")

        if old and old.key != key and kind in ("ssid", "tunnel") and session.desk.running:
            raise ConfigError(f"wait for this to end first: {session.desk.running.title}")

        beside = self.line(session, kind, body["beside"]) if body.get("beside") and not old else None

        if beside:
            line.key = beside.front + short

            if line.key in work.config.lines_of[KINDS[kind].file]:
                raise ConfigError(f"{line.key} is there already")

            work.config.put_beside(line, beside, body.get("below") is not False)
        else:
            work.config.put(line, old.key if old else None)

        key = line.key
        answer = {"key": key, "password": kind == "ssid" and not password_there(work, line)}

        if old and old.key != key and kind in ("ssid", "tunnel"):
            answer["job"] = session.desk.start("rename", f"Rename {old.key}", None, rename_secret, kind, old.key, key).number

        return answer

    def post_describe(self, session, body):
        """Set the description of a line."""
        line = self.line(session, self.kind(body.get("kind")), body.get("key"))
        session.desk.work.config.put(Line(line.kind, line.key, line.options, text_of(body, "text")))

    def post_remove(self, session, body):
        """Remove a line, from the devices too when that is wanted."""
        work = session.desk.work
        line = self.line(session, self.kind(body.get("kind")), body.get("key"))

        # What netconfig made goes with its line, what was there before
        # needs a word about it
        if body.get("there") is True and "there" in work.on_devices(line).values():
            work.config.put(Line(line.kind, line.key, dict(line.options, remove="yes"), line.text))
        else:
            work.config.drop(line)

    def post_move(self, session, body):
        """Let a rule of the firewall change places with its neighbour, or go
        next to another one."""
        config = session.desk.work.config
        kind = body.get("kind", "rule")

        if kind not in ORDERED:
            raise Refused(400, "these have no order")

        line = self.line(session, kind, body.get("key"))

        if body.get("beside"):
            other = self.line(session, kind, body["beside"])

            if other.key != line.key:
                config.put_beside(line, other, body.get("below") is True)

            return

        lines = [one for one in config.of_kind(kind) if one.front == line.front]
        place = [one.key for one in lines].index(line.key) + (1 if body.get("down") is True else -1)

        if 0 <= place < len(lines):
            config.swap(line, lines[place])

    def rule(self, session, body):
        """Return a rule that is about to change, as it was shown."""
        kind = body.get("kind")

        if kind not in ORDERED:
            raise Refused(400, "that is no rule")

        line = self.line(session, kind, body.get("key"))

        if line.write() != body.get("was"):
            raise Refused(409, f"{line.key} was changed by somebody else meanwhile: look, and do it once more")

        return line

    def post_cell(self, session, body):
        """Put other objects into a cell of the table of rules."""
        line = self.rule(session, body)
        values = list_of(body, "values")

        if not all(isinstance(value, str) and value and not re.search(r"[\s,\"]", value) for value in values):
            raise Refused(400, "a cell has names or values, without spaces")

        session.desk.work.config.put(policy.with_cell(line, word_of(body, "column"), values))

    def post_off(self, session, body):
        """Switch a rule off or on."""
        line = self.rule(session, body)
        session.desk.work.config.put(policy.switched(line, body.get("off") is True))

    def post_newrule(self, session, body):
        """Make a new rule that is switched off, or a copy of another one."""
        config = session.desk.work.config
        near = self.line(session, body.get("kind", "rule"), body["beside"]) if body.get("beside") else None

        if near and near.kind not in ORDERED:
            raise Refused(400, "that is no rule")

        if body.get("copy") is True and near:
            line = policy.copy_of(config, near)
        else:
            name = self.device(session, body.get("name"))
            group = word_of(body, "group", False)

            if group and group not in config.switches[name].fw:
                raise Refused(400, f"{name} is not in the group {group}")

            near = near if near and near.kind == "rule" else None
            line = policy.blank_rule(config, name, near)

            if group and not near:
                front = f"[{group}]/rule/"
                line.key = front + policy.free_name(config, front, "rule")

        if near:
            config.put_beside(line, near, body.get("below") is not False)
        else:
            config.put(line)

        return {"key": line.key}

    def post_fwgroups(self, session, body):
        """Set the groups of firewall rules of a device, new ones are made."""
        name = self.device(session, body.get("name"))
        session.desk.work.config.put_fw(name, [word_of({"group": group}, "group") for group in list_of(body, "groups")])

    def post_file(self, session, body):
        """Write one of the files, all of it."""
        config = session.desk.work.config
        name, text = body.get("name"), body.get("text")

        if not isinstance(name, str) or name not in config.heads() or not isinstance(text, str):
            raise Refused(400, "no such file")

        if self.sum(config.lines(name)) != body.get("was"):
            raise Refused(409, "the file was changed by somebody else meanwhile: open it again")

        config.store(name, text.rstrip().splitlines())
        self.audit(session, f"wrote {name}")


class Redirect(http.server.BaseHTTPRequestHandler):
    """Sends a browser that came with http:// to https://."""

    timeout = HELLO_S
    app = None

    version_string = Handler.version_string
    log_message = Handler.log_message

    def do_GET(self):
        """Name the right address."""
        host = self.headers.get("Host", "")
        good = self.app.serves(host)
        self.send_response(307 if good else 421)

        if good:
            self.send_header("Location", f"https://{host}/")

        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET


class Server(http.server.ThreadingHTTPServer):
    """A thread for each request. None of them keeps the program going."""

    daemon_threads = True

    def __init__(self, address, handler, app=None):
        self.app = app
        self.counts = Counter()
        self.counts_lock = threading.Lock()

        if ":" in address[0]:
            self.address_family = socket.AF_INET6

        super().__init__(address, handler)

    def process_request(self, request, client_address):
        """Take a connection, unless there are too many."""
        net = net_of(client_address[0])

        with self.counts_lock:
            full = self.counts[net] >= FROM_ONE or self.counts.total() >= FROM_ALL

            if not full:
                self.counts[net] += 1

        if full:
            self.shutdown_request(request)
            return

        try:
            super().process_request(request, client_address)
        except RuntimeError:
            # No thread could be started
            self.gone(net)
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        """Count a connection until it ends."""
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.gone(net_of(client_address[0]))

    def gone(self, net):
        """Count one connection less."""
        with self.counts_lock:
            self.counts[net] -= 1

            if not self.counts[net]:
                del self.counts[net]

    def finish_request(self, request, client_address):
        """Answer a connection. Here is its own thread, so TLS starts here."""
        if not self.app or not self.app.tls:
            super().finish_request(request, client_address)
            return

        request.settimeout(HELLO_S)

        # The first byte of TLS is always this one
        if request.recv(1, socket.MSG_PEEK) != b"\x16":
            type("Bound", (Redirect,), {"app": self.app})(request, client_address, self)
            return

        with self.app.tls.context.wrap_socket(request, server_side=True, do_handshake_on_connect=False) as secure:
            secure.do_handshake()
            super().finish_request(secure, client_address)

            try:
                # Say that this was all, or a browser may think it was cut
                secure.settimeout(1)
                secure.unwrap()
            except (OSError, ValueError):
                pass

    def handle_error(self, request, client_address):
        """A browser that went away, or TLS that failed, is no error of ours."""
        error = sys.exc_info()[1]

        if not isinstance(error, OSError):
            super().handle_error(request, client_address)
        elif self.app and self.app.verbose:
            print(f"{client_address[0]} {error}", file=sys.stderr)


def users_file():
    """Return the path of the accounts."""
    return os.path.join(config_dir(), "web-users")


def strong_file():
    """Return the path of what makes the logins stronger."""
    return os.path.join(config_dir(), "web-strong.json")


def ask_password(name):
    """Ask for a new password twice."""
    first = getpass.getpass(f"Password for {name}: ")

    if len(first) < MIN_PASSWORD:
        raise ConfigError(f"at least {MIN_PASSWORD} characters")

    if getpass.getpass("Once more: ") != first:
        raise ConfigError("not the same twice")

    return first


def command_line():
    """Read the options."""
    parser = argparse.ArgumentParser(prog="netconfig-web", description="netconfig as a web page: on this computer only, or with a certificate on the network too.")
    parser.add_argument("--add-user", metavar="NAME", help="an account for the page, or a new password for one")
    parser.add_argument("--remove-user", metavar="NAME", help="remove an account")
    parser.add_argument("--reset-login", metavar="NAME", help="after a lost phone: the password alone is enough again, and no browser is remembered")
    parser.add_argument("--users", action="store_true", help="the accounts there are")
    parser.add_argument("--make-cert", metavar="NAME", nargs="+", help="make a certificate for the names and addresses this computer is reached by")
    parser.add_argument("--install-cert", metavar="FILE", nargs="+", help="use this certificate: the files with its chain and its key, - reads them from standard input")
    parser.add_argument("--cert", action="store_true", help="the certificate there is, and until when it is good")
    parser.add_argument("--ca", action="store_true", help="print the CA of a certificate made here, for the devices that shall trust it")
    parser.add_argument("--remove-cert", action="store_true", help="remove the certificate: http and this computer only again")
    parser.add_argument("--listen", metavar="ADDRESS", default="127.0.0.1", help="the address to listen on (127.0.0.1); 0.0.0.0 or :: is the network, and needs a certificate")
    parser.add_argument("--port", type=int, default=PORT, help=f"the port ({PORT})")
    parser.add_argument("--verbose", action="store_true", help="a line for each request")
    return parser.parse_args()


def serve(options, users):
    """Serve the page until the program is ended."""
    ip = tls.address(options.listen)

    if not ip:
        raise ConfigError("--listen takes an IP address: 0.0.0.0 is all of this computer")

    certificate = tls.Tls() if tls.Tls.there() else None

    if not ip.is_loopback and not certificate:
        raise ConfigError("the network needs a certificate, or passwords could be read there: netconfig-web --make-cert NAME, or --install-cert FILE")

    app = App(users, certificate, options.verbose)
    handler = type("Bound", (Handler,), {"app": app})

    try:
        server = Server((options.listen, options.port), handler, app)
    except OSError as error:
        raise ConfigError(f"{options.listen} port {options.port} cannot be used: {error.strerror}") from error

    threading.Thread(target=app.tend, daemon=True).start()
    shown = certificate.names[0] if certificate else options.listen
    print(f"netconfig-web: {app.scheme}://{f'[{shown}]' if ':' in shown else shown}:{options.port}/ (Ctrl-C ends it)", flush=True)

    def ended(*_):
        """End like with Ctrl-C."""
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, ended)
    signal.signal(signal.SIGHUP, ended)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        # A change at a switch is not left half done if it can be helped
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        app.finish(60)


def read_pem(paths):
    """Return what is in files, - for the standard input."""
    found = []

    for path in paths:
        try:
            if path == "-":
                found.append(sys.stdin.buffer.read(BODY_MAX))
            else:
                with open(path, "rb") as handle:
                    found.append(handle.read(BODY_MAX))
        except OSError as error:
            raise ConfigError(f"{path}: {error.strerror}") from error

    return b"\n".join(found)


def tell_certificate(cert):
    """Print what a certificate is."""
    print(f"names:  {' '.join(tls.names_of(cert))}")
    print(f"issuer: {cert.issuer.rfc4514_string()}")
    print(f"until:  {cert.not_valid_after_utc:%Y-%m-%d}, {max(0, int(tls.days_left(cert)))} days left")
    print(f"file:   {tls.cert_file()}")


def certificates(options):
    """Do what the options say about the certificate; tell whether they do."""
    # What runs with HTTPS sees a new file by itself
    taken = "netconfig-web takes it within half a minute when it runs with HTTPS already, else start it again"

    if options.make_cert:
        cert, ca, new = tls.make(options.make_cert)
        tell_certificate(cert)
        print("it is made anew by itself before it ends")

        if new:
            print(f"\nIts CA is new. Each phone and computer has to trust it once: open /ca.crt of the page there,\nor take it from netconfig-web --ca. SHA-256 of it, to compare:\n{tls.fingerprint(ca)}\n")

        print(taken)
    elif options.install_cert:
        cert, chain = tls.install(read_pem(options.install_cert))
        tell_certificate(cert)

        if not chain and cert.issuer != cert.subject:
            print("[warn] only the certificate itself was given: with Let's Encrypt take fullchain.pem, or phones refuse it")

        print(taken)
    elif options.remove_cert:
        if not tls.remove():
            raise ConfigError("there is no certificate")

        print("the certificate is removed, start netconfig-web again")
    elif options.cert or options.ca:
        found = tls.read(tls.cert_file())

        if not found:
            raise ConfigError("there is no certificate: --make-cert NAME makes one, --install-cert FILE takes one")

        ca = tls.own_ca(found[0])

        if options.cert:
            tell_certificate(found[0])

            if ca:
                print(f"SHA-256 of its CA: {tls.fingerprint(ca)}")
        elif ca:
            print(tls.as_pem(ca).decode("ascii"), end="")
        else:
            raise ConfigError("the certificate was not made here, so there is no CA to give")
    else:
        return False

    return True


def main():
    """Do what the options say."""
    options = command_line()
    users = Users(users_file())

    try:
        for path in move_old_files():
            print(f"netconfig-web: the files of switchctl are in {path} now", file=sys.stderr)

        for name in (options.add_user, options.remove_user, options.reset_login):
            if name is not None and not USER_RE.match(name):
                raise ConfigError("a name has lower case letters, digits and . _ - and starts with a letter")

        if certificates(options):
            return 0

        if options.users:
            print("\n".join(sorted(users.load())) or "no accounts yet: netconfig-web --add-user NAME")
        elif options.add_user:
            password = ask_password(options.add_user)

            with locked("web-users"):
                users.add(options.add_user, password)

            # Whoever knew the old one may be remembered somewhere
            strong.Strong(strong_file()).forget_browsers(options.add_user)
            print(f"{options.add_user} can log in now")
        elif options.remove_user:
            with locked("web-users"):
                found = users.remove(options.remove_user)

            if not found:
                raise ConfigError(f"there is no account {options.remove_user}")

            strong.Strong(strong_file()).remove(options.remove_user)
            print(f"{options.remove_user} is removed")
        elif options.reset_login:
            if options.reset_login not in users.load():
                raise ConfigError(f"there is no account {options.reset_login}")

            strong.Strong(strong_file()).remove(options.reset_login)
            print(f"{options.reset_login} logs in with the password alone now, and can set up codes and passkeys again")
        elif not users.load():
            raise ConfigError("no account yet: netconfig-web --add-user NAME makes one")
        else:
            serve(options, users)

        return 0
    except ConfigError as error:
        print(f"netconfig-web: {error}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print()
        return 130
