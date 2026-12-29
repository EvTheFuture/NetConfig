"""The text files with the switches, the VLAN groups and the ports.

They are made to be edited by hand. A change made by the program touches only
the line it is about, so comments and the order of the lines stay.
"""

import dataclasses
import os
import re

from .model import ConfigError

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

SWITCHES_HEAD = """\
# The switches, one a line.
#
# OPTIONS: groups=A,B    the VLAN groups this switch gets
#          stack=S/N     member N of the virtual stack S: the members are shown
#                        as one switch and share their groups
#          user=NAME     the user to log in as (admin)
#          type=TYPE     the kind of switch (omada-es)
#          https=yes     use HTTPS; with insecure=yes any certificate goes
#
# NAME       ADDRESS            OPTIONS
"""

VLANS_HEAD = """\
# The VLAN groups. Every switch of a group gets all VLANs of the group.
# NAME is what the switch shows (- for none), DESCRIPTION is kept here only.
#
# [GROUP]
# VID   NAME        DESCRIPTION
"""

PORTS_HEAD = """\
# The ports. A port without a line here is never changed.
#
# USE: tagged      every VLAN of the switch's groups tagged, none untagged
#      tagged=20,30-33               only these VLANs tagged
#      tagged=20,30-33/untagged=40   the same, and VLAN 40 untagged
#      trunk       every VLAN tagged, and VLAN 1 untagged
#      trunk=VID   every VLAN tagged, but VID untagged
#      access=VID  only this VLAN, untagged
#      -           leave the port alone, the line is for its description
#
# PORT        USE          DESCRIPTION
"""


@dataclasses.dataclass
class Switch:
    """One line of switches.conf."""

    name: str
    address: str
    options: dict

    @property
    def groups(self):
        """The names of the VLAN groups of the switch."""
        return [group for group in self.options.get("groups", "").split(",") if group]

    @property
    def stack(self):
        """The name of its virtual stack, or its own name."""
        return self.options.get("stack", "").partition("/")[0] or self.name

    @property
    def member(self):
        """Its number in the stack, 1 for a switch alone."""
        return int(self.options.get("stack", "").partition("/")[2] or 1)


@dataclasses.dataclass
class GroupVlan:
    """One VLAN of a group."""

    vid: int
    name: str
    description: str


@dataclasses.dataclass
class Port:
    """What a port is for: trunk, access, or "-" to leave it alone."""

    # VID is the untagged VLAN, 0 for none
    use: str
    vid: int
    description: str

    # The tagged VLANs of a trunk, None for all of the groups
    tagged: tuple = None

    @property
    def text(self):
        """The USE as it is written in ports.conf."""
        if self.use == "-" or (self.use == "trunk" and self.vid == 1 and self.tagged is None):
            return self.use

        if self.tagged is not None:
            return f"tagged={number_list(self.tagged)}" + (f"/untagged={self.vid}" if self.vid else "")

        return f"{self.use}={self.vid}" if self.vid else "tagged"

    @property
    def words(self):
        """The USE as the list of ports shows it."""
        if self.use == "-":
            return "-"

        if self.use == "access":
            return f"VLAN {self.vid} only"

        count = "all" if self.tagged is None else len(self.tagged)
        return f"{count} tagged" + (f", U {self.vid}" if self.vid else "")


def config_dir():
    """Return the directory of the text files."""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.environ.get("NETCONFIG_DIR") or os.path.join(base, "netconfig")


def state_dir():
    """Return the directory of what the program keeps for itself."""
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return os.environ.get("NETCONFIG_STATE") or os.path.join(base, "netconfig")


def move_old_files():
    """Take over the files of when the program was called switchctl.

    Returns the new places of what was moved.
    """
    moved = []

    for new in (config_dir(), state_dir()):
        old = os.path.join(os.path.dirname(new), "switchctl")

        if os.path.basename(new) == "netconfig" and os.path.isdir(old) and not os.path.exists(new):
            os.rename(old, new)
            moved.append(new)

    return moved


def write_private(path, data):
    """Write a file only its owner may read, all of it or nothing."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)

    if isinstance(data, str):
        data = data.encode("utf-8")

    new = path + ".new"

    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
        handle.write(data)

    os.replace(new, path)


def parse_vid(text, where):
    """Return a VLAN id, or raise an error that names the line."""
    if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= 4094:
        raise ConfigError(f"{where}: {text!r} is no VLAN id (1 to 4094)")

    return int(text)


def parse_vids(text, where):
    """Return the VLAN ids of a list like 20,30-33."""
    vids = set()

    for part in text.split(","):
        first, dash, last = part.partition("-")
        start = parse_vid(first, where)
        end = parse_vid(last, where) if dash else start

        if end < start:
            raise ConfigError(f"{where}: {part!r} goes backwards")

        vids.update(range(start, end + 1))

    return tuple(sorted(vids))


def number_list(numbers):
    """Return numbers as short text: 1-3,9."""
    parts = []

    for number in sorted(numbers):
        if parts and parts[-1][1] == number - 1:
            parts[-1][1] = number
        else:
            parts.append([number, number])

    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in parts)


def parse_use(text, where):
    """Return the use, the untagged and the tagged VLANs of a USE."""
    use, _, vid = text.partition("=")

    # The older way to write tagged is trunk=none
    if text in ("tagged", "trunk=none"):
        return "trunk", 0, None

    if use == "tagged":
        vids, slash, rest = vid.partition("/")
        tagged = parse_vids(vids, where)
        untagged = 0

        if slash:
            if not rest.startswith("untagged="):
                raise ConfigError(f"{where}: expected tagged=VIDS/untagged=VID")

            untagged = parse_vid(rest.partition("=")[2], where)

        if untagged in tagged:
            raise ConfigError(f"{where}: VLAN {untagged} cannot be tagged and untagged")

        return "trunk", untagged, tagged

    if use not in ("trunk", "access", "-") or (use == "access" and not vid) or (use == "-" and vid):
        raise ConfigError(f"{where}: {text!r} is not tagged, tagged=VIDS, trunk, trunk=VID, access=VID or -")

    return use, parse_vid(vid, where) if vid else 1, None


class Config:
    """All three files."""

    def __init__(self, directory=None):
        self.directory = directory or config_dir()
        self.switches = {}
        self.groups = {}
        self.ports = {}
        self.load()

    def path(self, name):
        """Return the path of one of the files."""
        return os.path.join(self.directory, name)

    def lines(self, name):
        """Return the lines of a file, none when it is not there."""
        try:
            with open(self.path(name), encoding="utf-8") as handle:
                return handle.read().splitlines()
        except FileNotFoundError:
            return []

    def load(self):
        """Read the files again."""
        self.switches = {}
        self.groups = {}
        self.ports = {}
        self.load_vlans()
        self.load_switches()
        self.load_ports()

    def load_switches(self):
        """Read switches.conf."""
        for number, line in enumerate(self.lines("switches.conf"), 1):
            words = line.split()
            where = f"switches.conf line {number}"

            if not words or words[0].startswith("#"):
                continue

            if len(words) < 2 or not NAME_RE.match(words[0]):
                raise ConfigError(f"{where}: expected NAME ADDRESS [OPTION=VALUE ...]")

            if words[0] in self.switches:
                raise ConfigError(f"{where}: {words[0]} is there twice")

            options = {}

            for word in words[2:]:
                key, equals, value = word.partition("=")

                if not equals or key not in ("groups", "stack", "user", "type", "https", "insecure"):
                    raise ConfigError(f"{where}: unknown option {word!r}")

                options[key] = value

            if "stack" in options and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[1-9]", options["stack"]):
                raise ConfigError(f"{where}: expected stack=NAME/NUMBER, the number from 1 to 9")

            switch = Switch(words[0], words[1], options)

            for group in switch.groups:
                if group not in self.groups:
                    raise ConfigError(f"{where}: there is no VLAN group {group!r}")

            self.switches[switch.name] = switch

        for stack, members in self.stacks().items():
            numbers = [switch.member for switch in members]

            if len(set(numbers)) != len(numbers):
                raise ConfigError(f"switches.conf: two switches have the same number in the stack {stack}")

    def load_vlans(self):
        """Read vlans.conf."""
        group = None

        for number, line in enumerate(self.lines("vlans.conf"), 1):
            text = line.strip()
            where = f"vlans.conf line {number}"

            if not text or text.startswith("#"):
                continue

            if text.startswith("["):
                name = text[1:-1]

                if not text.endswith("]") or not NAME_RE.match(name):
                    raise ConfigError(f"{where}: expected [GROUP]")

                if name in self.groups:
                    raise ConfigError(f"{where}: the group {name} is there twice")

                group = self.groups[name] = {}
                continue

            if group is None:
                raise ConfigError(f"{where}: a VLAN before the first [GROUP]")

            words = text.split(None, 2)
            vid = parse_vid(words[0], where)

            if vid in group:
                raise ConfigError(f"{where}: VLAN {vid} is in the group twice")

            name = words[1] if len(words) > 1 and words[1] != "-" else ""
            group[vid] = GroupVlan(vid, name, words[2] if len(words) > 2 else "")

    def load_ports(self):
        """Read ports.conf."""
        for number, line in enumerate(self.lines("ports.conf"), 1):
            words = line.split(None, 2)
            where = f"ports.conf line {number}"

            if not words or words[0].startswith("#"):
                continue

            name, _, port = words[0].rpartition("/")

            if name not in self.switches or not port.isdigit() or len(words) < 2:
                raise ConfigError(f"{where}: expected SWITCH/PORT USE [DESCRIPTION], with a switch of switches.conf")

            key = (name, int(port))

            if key in self.ports:
                raise ConfigError(f"{where}: {words[0]} is there twice")

            use, vid, tagged = parse_use(words[1], where)
            self.ports[key] = Port(use, vid, words[2] if len(words) > 2 else "", tagged)

    def stacks(self):
        """Return the switches of each stack by its name, a switch alone too."""
        stacks = {}

        for switch in self.switches.values():
            stacks.setdefault(switch.stack, []).append(switch)

        for members in stacks.values():
            members.sort(key=lambda switch: switch.member)

        return stacks

    def groups_of(self, switch):
        """Return the groups of a switch: those of its whole stack."""
        groups = []

        for member in self.stacks()[switch.stack]:
            groups += [group for group in member.groups if group not in groups]

        return groups

    def vlans_of(self, switch):
        """Return the VLANs of all groups of a switch, by id."""
        vlans = {}

        for group in self.groups_of(switch):
            for vid, vlan in self.groups[group].items():
                if vid in vlans and vlans[vid].name != vlan.name:
                    raise ConfigError(f"VLAN {vid} has two names in the groups of {switch.name}: {vlans[vid].name or '-'} and {vlan.name or '-'}")

                vlans.setdefault(vid, vlan)

        return vlans

    def store(self, name, lines):
        """Write a file, and put the old one back when the new one is wrong."""
        old = self.lines(name)
        existed = os.path.exists(self.path(name))
        write_private(self.path(name), "\n".join(lines) + "\n")

        try:
            self.load()
        except ConfigError:
            if existed:
                write_private(self.path(name), "\n".join(old) + "\n")
            else:
                os.unlink(self.path(name))

            self.load()
            raise

    def put_line(self, name, head, key, text):
        """Replace the line that starts with the word KEY, or add one."""
        lines = self.lines(name) or head.splitlines()

        for index, line in enumerate(lines):
            if line.split()[:1] == [key]:
                lines[index] = text
                break
        else:
            lines.append(text)

        self.store(name, lines)

    def put_switch(self, name, address, options):
        """Add a switch, or change its line."""
        words = " ".join(f"{key}={value}" for key, value in options.items() if value)
        self.put_line("switches.conf", SWITCHES_HEAD, name, f"{name:<12} {address:<18} {words}".rstrip())

    def put_port(self, name, port, use, description):
        """Add a port, or change its line."""
        key = f"{name}/{port}"
        self.put_line("ports.conf", PORTS_HEAD, key, f"{key:<13} {use:<12} {description}".rstrip())

    def put_vlans(self, group, vlans):
        """Add VLANs to a group or change them; the group is made if needed."""
        lines = self.lines("vlans.conf") or VLANS_HEAD.splitlines()

        if not NAME_RE.match(group):
            raise ConfigError(f"{group!r} is no name for a group")

        if group not in self.groups:
            lines += ["", f"[{group}]"]

        start = next(index for index, line in enumerate(lines) if line.strip() == f"[{group}]") + 1
        end = next((index for index in range(start, len(lines)) if lines[index].strip().startswith("[")), len(lines))

        # New VLANs go after the last line of the group, not after the blank
        # lines before the next one
        while end > start and not lines[end - 1].strip():
            end -= 1

        body = lines[start:end]

        for vlan in vlans:
            text = f"{vlan.vid:<7} {vlan.name or '-':<11} {vlan.description}".rstrip()

            for index, line in enumerate(body):
                if line.split()[:1] == [str(vlan.vid)]:
                    body[index] = text
                    break
            else:
                body.append(text)

        self.store("vlans.conf", lines[:start] + body + lines[end:])
