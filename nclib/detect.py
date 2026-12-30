"""What kind of device is at an address, found out before anything is typed.

Nobody is logged in for it with a password, so none can reach the wrong
device. What is looked at:

    the first web page, by HTTP and by HTTPS
    how its ssh introduces itself
    what system it is, when a key of ssh fits

Every driver says with recognise(seen) if that is one of its devices.
"""

import concurrent.futures
import dataclasses
import http.client
import re
import shlex
import socket
import ssl
import urllib.parse

from .config import Switch
from .drivers import find_drivers, label_of
from .model import NeedPassword, SwitchError
from .routes import ANSWER_S, WAIT_S, Route, Tunnel, join_address, split_address
from .ssh import HostKeyError, SshDevice

# How sure a driver is: MAYBE is only offered first, the user has to choose
MAYBE = 1
SURE = 2

SSH, HTTP, HTTPS = 22, 80, 443

# So much of a page is read, it can be anything
PAGE_MAX = 256 * 1024

# What to tell before a certificate that nobody vouches for is taken
ODD_CERTIFICATE = (
    "It is only reached by HTTPS, and its certificate is from nobody that this",
    "computer trusts. That is usual for a switch with a certificate of its own.",
    "",
    "With a yes any certificate is taken from it (insecure=yes), so somebody in",
    "the network between could pretend to be the switch and get its password.",
)

# So often a page may send on to another one of the same device
REDIRECTS = 3

# An ssh server speaks first, a web server waits to be asked
BANNER_S = 3


def clean(text, longest=60):
    """Return a text of a device so that it can be shown on one line."""
    return " ".join("".join(char if char.isprintable() else " " for char in text).split())[:longest]


class Door:
    """One port of the device, maybe through jump hosts."""

    def __init__(self, address, port, via):
        self.host, self.port = split_address(address, port)
        self.tunnel = Tunnel(Route("primary", address, via), port) if via else None

    def connect(self, wait=WAIT_S):
        """Return a new connection to it."""
        place = ("127.0.0.1", self.tunnel.port) if self.tunnel else (self.host, self.port)
        connection = socket.create_connection(place, wait)
        connection.settimeout(ANSWER_S)
        return connection

    def banner(self):
        """Return how an ssh server introduces itself, or an empty text."""
        try:
            with self.connect() as connection:
                connection.settimeout(BANNER_S)
                raw = b""

                while b"\n" not in raw and len(raw) < 255:
                    more = connection.recv(255)

                    if not more:
                        break

                    raw += more
        except (OSError, UnicodeError):
            return ""

        text = clean(raw.decode("latin-1"))
        return text if text.startswith("SSH-") else ""


class Front:
    """The web page behind a door."""

    def __init__(self, door, tls):
        self.door = door
        self.tls = tls

        # The certificate holds, or it is another one that was taken for the
        # look: nothing secret is sent
        self.trusted = True
        self.answered = False
        self.pages = {}

    def connect(self):
        """Return a new connection, encrypted for HTTPS."""
        connection = self.door.connect()

        if not self.tls:
            return connection

        context = ssl.create_default_context()

        if not self.trusted:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        try:
            return context.wrap_socket(connection, server_hostname=self.door.host)
        except ssl.SSLCertVerificationError:
            connection.close()
            self.trusted = False
            return self.connect()
        except BaseException:
            connection.close()
            raise

    def ask(self, path):
        """Return the status, the address it sends on to, and the page."""
        connection = http.client.HTTPConnection(self.door.host, self.door.port)
        connection.sock = self.connect()

        try:
            usual = HTTPS if self.tls else HTTP
            name = f"[{self.door.host}]" if ":" in self.door.host else self.door.host
            connection.request("GET", path, headers={"Host": name if self.door.port == usual else join_address(self.door.host, self.door.port), "Accept": "text/html,*/*;q=0.8"})
            reply = connection.getresponse()
            return reply.status, reply.getheader("Location") or "", reply.read(PAGE_MAX)
        finally:
            connection.close()

    def page(self, path="/"):
        """Return a page as bytes, empty when there is none."""
        if path not in self.pages:
            self.pages[path] = self.follow(path)

        return self.pages[path]

    def follow(self, path):
        """Get a page, also from where the device sends on to."""
        base = f"{'https' if self.tls else 'http'}://{join_address(self.door.host, self.door.port)}"

        for _ in range(REDIRECTS + 1):
            try:
                status, onward, raw = self.ask(path)
            except (OSError, UnicodeError, ValueError, http.client.HTTPException):
                return b""

            self.answered = True

            if status == 200:
                return raw

            if status not in (301, 302, 303, 307, 308) or not onward:
                return b""

            try:
                target = urllib.parse.urlsplit(urllib.parse.urljoin(base + path, onward))
                port = target.port or (HTTPS if target.scheme == "https" else HTTP)
            except ValueError:
                return b""

            # Another device says nothing about this one, and HTTPS is looked
            # at by itself
            if (target.scheme == "https", target.hostname, port) != (self.tls, self.door.host.lower(), self.door.port):
                return b""

            path = (target.path or "/") + (f"?{target.query}" if target.query else "")

        return b""

    @property
    def title(self):
        """The title of the first page."""
        found = re.search(rb"<title[^>]*>(.*?)</title", self.page(), re.IGNORECASE | re.DOTALL)
        return clean(found[1].decode("utf-8", "replace")) if found else ""


class Seen:
    """What a device shows without a login, for recognise() of the drivers."""

    def __init__(self):
        # Like SSH-2.0-dropbear
        self.banner = ""

        # When a key of ssh fits: what uname -s says, and /etc/os-release
        self.system = ""
        self.release = {}

        # The web page that is looked at right now
        self.front = None

    def page(self, path="/"):
        """Return a web page as bytes, empty when there is none."""
        return self.front.page(path) if self.front else b""


def is_openwrt(seen):
    """Tell if the system that was seen is OpenWrt, or made from it."""
    return "openwrt" in [seen.release.get("ID", ""), *seen.release.get("ID_LIKE", "").split()]


@dataclasses.dataclass
class Found:
    """What came out of a look at an address."""

    # The driver that fits best, empty for none, and if that is for sure
    kind: str = ""
    sure: bool = False

    # What it needs in switches.conf because of what was seen
    options: dict = dataclasses.field(default_factory=dict)

    # Its certificate is from nobody this computer trusts
    odd_certificate: bool = False

    # What was seen, a line each
    notes: list = dataclasses.field(default_factory=list)


def look_inside(seen, door, name, address, user):
    """Ask what system it is, if a key of ssh fits; return what to note."""
    # The key of the host is remembered as when it is asked later on
    switch = Switch(name, address, {"user": user} if user else {}, door.tunnel, name if door.tunnel else "")

    try:
        said = SshDevice(switch).run("uname -s 2>/dev/null; cat /etc/os-release 2>/dev/null; true\n", timeout=WAIT_S + ANSWER_S, wait=WAIT_S)
    except NeedPassword:
        return "ssh: no key fits, so it was not asked what system it is"
    except HostKeyError as error:
        return str(error)
    except SwitchError:
        return ""

    lines = said.decode("utf-8", "replace").splitlines()
    seen.system = clean(lines[0]) if lines else ""

    for line in lines[1:]:
        key, equals, value = line.partition("=")

        if equals:
            try:
                seen.release[key] = " ".join(shlex.split(value))
            except ValueError:
                continue

    system = clean(seen.release.get("PRETTY_NAME", "")) or seen.system
    return f"ssh: a key fits, it is {system}" if system else ""


def best(seen, drivers):
    """Return how sure the best driver is, and its type."""
    found = (0, "")

    for kind, driver in drivers.items():
        try:
            sure = driver.recognise(seen) if hasattr(driver, "recognise") else 0
        except Exception:
            # A page can have anything in it, also what no driver expects
            continue

        if sure and sure > found[0]:
            found = (sure, kind)

    return found


def detect(name, address, via="", user=""):
    """Look what kind of device is at an address."""
    given = split_address(address)[1]
    doors = [Door(address, port, via) for port in ([given] if given else [SSH, HTTP, HTTPS])]

    try:
        for door in doors:
            if door.tunnel:
                door.tunnel.open()

        return look(doors, given, name, address, user)
    except SwitchError as error:
        return Found(notes=[str(error)])
    finally:
        for door in doors:
            if door.tunnel:
                door.tunnel.close()


def look(doors, given, name, address, user):
    """Look at the ports, and return what was found."""
    seen = Seen()
    drivers = find_drivers()

    if given:
        fronts = [Front(doors[0], given == HTTPS), Front(doors[0], given != HTTPS)]

        # An ssh server refuses a browser at once, but a web server says
        # nothing for as long as its banner is waited for
        if not any(front.page() or front.answered for front in fronts):
            seen.banner = doors[0].banner()
    else:
        fronts = [Front(doors[1], False), Front(doors[2], True)]

        # All at once: a port that is filtered takes its time
        with concurrent.futures.ThreadPoolExecutor() as pool:
            banner = pool.submit(doors[0].banner)
            list(pool.map(Front.page, fronts))
            seen.banner = banner.result()

    found = Found()
    sure = 0

    for front in fronts:
        # Not asked yet, or without an answer
        if not front.answered:
            continue

        text = f"web page ({'https' if front.tls else 'http'}): {front.title or 'no title'}"

        if text not in found.notes:
            found.notes.append(text)

        # Over ssh a device is not reached at the port of its web page
        fitting = {kind: driver for kind, driver in drivers.items() if not (given and getattr(driver, "KEYS", False))}
        seen.front = front
        this, kind = best(seen, fitting)

        if this > sure:
            sure, found.kind = this, kind
            web = front.tls and not getattr(drivers[kind], "KEYS", False)
            found.options = {"https": "yes"} if web else {}
            found.odd_certificate = web and not front.trusted

        if sure == SURE:
            break

    if seen.banner:
        found.notes.append(f"ssh: {seen.banner}")

    # Also without a banner: ~/.ssh/config can know another way there
    if sure < SURE and (seen.banner or not given or not any(front.answered for front in fronts)):
        seen.front = None
        note = look_inside(seen, doors[0], name, address, user)
        found.notes += [note] if note else []
        this, kind = best(seen, drivers)

        if this > sure:
            sure, found.kind, found.options, found.odd_certificate = this, kind, {}, False

    found.sure = sure == SURE

    if not found.notes:
        found.notes.append(f"nothing answers at {address}" + ("" if given else f" (ports {SSH}, {HTTP} and {HTTPS})"))
        why = doors[0].tunnel.why() if doors[0].tunnel else ""
        found.notes += [why] if why else []
    elif not found.sure:
        found.notes.append(f"that could be: {label_of(found.kind)}" if found.kind else "netconfig knows no such device")

    return found
