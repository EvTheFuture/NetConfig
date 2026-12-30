"""The ways to a device: directly or through jump hosts, and other ways that
are tried when the usual one does not answer.

It is written in switches.conf like in the hosts file of AutoUpdate: via=,
wait=, and alt= with alt-via= and alt-wait= for every further route.
"""

import atexit
import dataclasses
import os
import re
import shutil
import socket
import subprocess
import tempfile

from .model import ConfigError, SwitchError

# Seconds a route may take to connect, when no wait= says it
WAIT_S = 5

# So much longer it may take to answer, once it is connected
ANSWER_S = 7

# So much longer the login to a jump host may take
LOGIN_S = 15

# What a switch of switches.conf can have about the way to it
WORDS = ("via", "wait", "alt", "alt-via", "alt-wait")

# The option of a Switch with the alt words, as they are in the line: their
# order counts, and they can be there more than once
ROUTES = "routes"

HOP_RE = re.compile(r"(?:[A-Za-z0-9_][^@:,\s]*@)?(?:\[[0-9A-Fa-f:.%a-z]+\]|[A-Za-z0-9_][A-Za-z0-9_.-]*)(?::[0-9]{1,5})?")


@dataclasses.dataclass
class Route:
    """One way to a device."""

    # primary, alt, alt2, alt3...
    name: str
    address: str
    via: str = ""
    wait: int = WAIT_S

    @property
    def text(self):
        """The route as messages show it."""
        return self.address + (f" via {self.via}" if self.via else "")


def split_address(address, port=None):
    """Return the host and the port of an address, PORT when it has none."""
    match = re.fullmatch(r"\[(.*)\](?::([0-9]+))?", address)

    if match:
        return match[1], int(match[2]) if match[2] else port

    # An IPv6 address without brackets has more than one colon
    if address.count(":") == 1:
        host, _, number = address.partition(":")
        return host, int(number) if number.isdigit() else port

    return address, port


def join_address(host, port):
    """Return a host and a port as one text."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def read_wait(word, where):
    """Return the seconds of wait= or alt-wait=."""
    text = word.partition("=")[2]

    if not text.isascii() or not text.isdigit() or int(text) == 0:
        raise ConfigError(f"{where}: {word!r} takes seconds (a number above 0)")

    return int(text)


def read_via(word, where):
    """Return the jump hosts of via= or alt-via=."""
    text = word.partition("=")[2]

    if not all(HOP_RE.fullmatch(hop) for hop in text.split(",")):
        raise ConfigError(f"{where}: {word!r} takes [USER@]JUMP[:PORT], several separated by single commas")

    return text


def read_routes(address, words, where):
    """Return the routes of a device from what its line says about them.

    WORDS are in the order of the line. An alt= after one that has its address
    already starts the next route. Without an alt= a route goes to the usual
    address, through its alt-via=.
    """
    first = Route("primary", address)
    others = []
    part = {}

    for word in words:
        key, _, value = word.partition("=")

        if key == "via":
            first.via = read_via(word, where)
        elif key == "wait":
            first.wait = read_wait(word, where)
        else:
            if key == "alt":
                if not value or not value.rpartition("@")[2] or value.find("@") > 0:
                    raise ConfigError(f"{where}: {word!r} takes ADDRESS[:PORT] (the user is in user=)")

                if "alt" in part:
                    others.append(part)
                    part = {}
            elif key in part:
                raise ConfigError(f"{where}: {key}= twice for one route: each further route starts with its alt=")

            part[key] = read_via(word, where) if key == "alt-via" else read_wait(word, where) if key == "alt-wait" else value

    if part:
        others.append(part)

    routes = [first]
    port = split_address(address)[1]

    for number, part in enumerate(others, 1):
        other = part.get("alt", address)
        host, own = split_address(other)

        # The port is that of the usual address, unless it names its own
        if port and not own:
            other = join_address(host, port)

        routes.append(Route("alt" if number == 1 else f"alt{number}", other, part.get("alt-via", ""), part.get("alt-wait", WAIT_S)))

    return routes


def write_routes(routes):
    """Return the options of switches.conf that say these routes."""
    first, others = routes[0], routes[1:]
    words = []

    for route in others:
        words.append(f"alt={route.address}")
        words += [f"alt-via={route.via}"] if route.via else []
        words += [f"alt-wait={route.wait}"] if route.wait != WAIT_S else []

    return {"via": first.via, "wait": str(first.wait) if first.wait != WAIT_S else "", ROUTES: " ".join(words)}


def free_port():
    """Return a port of this computer that nothing listens on."""
    with socket.socket() as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


class Tunnel:
    """Ports of this computer that lead through jump hosts to a device.

    For every jump host there is one ssh in the background: the first one
    forwards to the ssh of the second, and so on, the last one to the device.
    """

    def __init__(self, route, port):
        """PORT is that of the device, when its address has none."""
        self.route = route
        self.target = split_address(route.address, port)
        self.port = None
        self.directory = None

        # The control sockets of what was opened, with the jump host of each
        self.open_hops = []

    @staticmethod
    def ssh():
        """Return the ssh to use."""
        return os.environ.get("NETCONFIG_SSH") or "ssh"

    def log(self, number):
        """Return what the ssh of a jump host said."""
        try:
            with open(os.path.join(self.directory, f"{number}.log"), encoding="utf-8", errors="replace") as handle:
                lines = [line.strip() for line in handle]
        except (OSError, TypeError):
            return []

        return [line for line in lines if line and not line.startswith("Warning: Permanently added")]

    def open(self):
        """Open the way through all jump hosts."""
        self.directory = tempfile.mkdtemp(prefix="nc-")
        atexit.register(self.close)
        hops = self.route.via.split(",")
        through = None

        for number, hop in enumerate(hops):
            last = number == len(hops) - 1
            target = self.target if last else split_address(hops[number + 1].rpartition("@")[2], 22)
            through = self.open_hop(number, hop, through, target)

        self.port = through

    def open_hop(self, number, hop, through, target):
        """Log in to a jump host and return the port that leads to TARGET.

        THROUGH is the port that leads to the jump host, None for the first.
        """
        user, _, address = hop.rpartition("@")
        host, port = split_address(address)
        name = f"[{host}]:{port}" if port and port != 22 else host
        control = os.path.join(self.directory, str(number))
        log = control + ".log"
        options = [
            # Nobody can type a password here, so a key has to fit
            "BatchMode=yes",
            "StrictHostKeyChecking=accept-new",
            f"ConnectTimeout={self.route.wait}",
            "ExitOnForwardFailure=yes",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=4",
            "ControlPersist=no",
            "LogLevel=INFO",
        ]

        if through:
            # The key of the jump host is known under its own address
            options += ["HostName=127.0.0.1", f"HostKeyAlias={name}", "ProxyJump=none"]
            port = through

        words = [self.ssh(), "-f", "-N", "-M", "-S", control, "-E", log]

        for option in options:
            words += ["-o", option]

        words += (["-p", str(port)] if port else []) + (["-l", user] if user else [])

        # Another program can take the port in between, so more than one try
        for _ in range(5):
            local = free_port()
            forward = f"127.0.0.1:{local}:{join_address(*target)}"

            try:
                # It goes on in the background: a pipe would stay open
                done = subprocess.run([*words, "-L", forward, "--", host], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=self.route.wait + LOGIN_S, check=False, start_new_session=True)
            except FileNotFoundError as error:
                raise SwitchError("ssh is not installed (apk add openssh-client)") from error
            except subprocess.TimeoutExpired as error:
                raise SwitchError(f"jump host {hop}: no answer in time") from error

            if done.returncode == 0:
                self.open_hops.append((control, host))
                return local

            said = "\n".join(self.log(number))

            if not re.search("address already in use|cannot listen", said, re.IGNORECASE):
                break

            os.unlink(log)

        raise SwitchError(f"jump host {hop}: {self.forward_error(number - 1) or self.refused(said, name) or 'ssh ended without a word'}")

    @staticmethod
    def refused(said, name):
        """Return in words why there was no login to a jump host."""
        if "Permission denied" in said:
            return "no ssh key fits, and a password does not work for a jump host"

        if "HOST IDENTIFICATION HAS CHANGED" in said or "Host key verification failed" in said:
            return f"its ssh host key is another one than before. After a new installation that is right, then: ssh-keygen -R '{name}'"

        return said.rpartition("\n")[2]

    def forward_error(self, number):
        """Return why a jump host did not lead on, or an empty text."""
        said = next((line for line in reversed(self.log(number)) if "open failed" in line), "")

        if not said:
            return ""

        hops = self.route.via.split(",")
        target = join_address(*self.target) if number == len(hops) - 1 else hops[number + 1]

        if "administratively prohibited" in said:
            return f"{hops[number]} does not allow forwarding (AllowTcpForwarding in its sshd_config)"

        return f"{hops[number]} cannot reach {target}: {said.partition('open failed: ')[2]}"

    def why(self):
        """Return why the last jump host did not lead to the device."""
        return self.forward_error(len(self.route.via.split(",")) - 1)

    def control(self, what, control, host):
        """Tell the ssh in the background something; return if it was there."""
        try:
            words = [self.ssh(), "-S", control, "-O", what, "--", host]
            return subprocess.run(words, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def ensure(self):
        """Open it again when it broke, as after a change on the way."""
        if self.port and all(self.control("check", *hop) for hop in self.open_hops):
            return

        self.close()
        self.open()

    def close(self):
        """End every ssh in the background."""
        for hop in reversed(self.open_hops):
            self.control("exit", *hop)

        self.open_hops = []
        self.port = None

        if self.directory:
            shutil.rmtree(self.directory, ignore_errors=True)
            self.directory = None

        atexit.unregister(self.close)
