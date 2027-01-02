"""The text files with the switches, the VLAN groups and the ports.

They are made to be edited by hand. A change made by the program touches only
the line it is about, so comments and the order of the lines stay.
"""

import contextlib
import dataclasses
import fcntl
import ipaddress
import os
import re
import unicodedata

from .lines import FILES, FIREWALL, KINDS, NAMES, OWN_INTRO, ROUTERS, Line, check_line, head_of, heading, key_of, owner_of, place_of, quote, read_line, split_list
from .model import ConfigError, port_key
from .places import read_position
from .routes import ROUTES, WORDS, read_routes, split_address
from .split import added, has_devices, split_lines
from .times import WEEK, week_of

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

SWITCHES_HEAD = """\
# The devices, one a line.
#
# OPTIONS: groups=A,B    the VLAN groups this device gets
#          stack=S/N     member N of the virtual stack S: the members are shown
#                        as one switch and share their groups
#          type=TYPE     the kind: omada-es (when there is none),
#                        netgear-gs, openwrt, or linux for the interfaces and
#                        the firewall of a Linux host
#          user=NAME     the user to log in as (admin; root on openwrt and linux)
#          fw=A,B        openwrt, linux: the groups of rules of firewall.conf it
#                        gets, after its own
#          https=yes     omada-es: use HTTPS; with insecure=yes any
#                        certificate goes
#          bridge=NAME   openwrt: the bridge with the VLANs (br-lan)
#          location="TEXT"   where it is, kept here only
#          position=LAT,LON  where that is on the map, in degrees, kept here
#                        only. Without it that of its folder, in folders.conf
#          folder="A/B/C"    the folder it is shown in, with as many levels as
#                        you like. The members of a stack share it
#
# The way there, when it is not reached directly or not always:
#          via=[USER@]JUMP[:PORT]   through this ssh jump host, or several with
#                        commas, in the order they are passed
#          wait=S        seconds to connect before the next way is tried (5)
#          alt=ADDRESS   another way, for when the usual one does not answer,
#                        with alt-via= and alt-wait= of its own. Each further
#                        alt= starts one more
#
# NAME       ADDRESS            OPTIONS
"""

VLANS_HEAD = """\
# The VLAN groups. Every device of a group gets all VLANs of the group.
# NAME is what the device shows (- for none), DESCRIPTION is kept here only.
# The folder that a group is shown in is optional, like that of a device.
#
# [GROUP] folder="A/B/C"
# VID   NAME        DESCRIPTION
"""

FOLDERS_HEAD = """\
# The folders. One that has devices or VLAN groups in it needs no line here,
# one that is empty is only there because of its line.
#
# position=LAT,LON   where it is on the map, in degrees, south and west with a -
#                    in front. All devices in the folder, and in those below,
#                    are there, unless the device or a folder below has a
#                    position of its own
# order=N            its place among the folders next to it, the others come
#                    after them by name
#
# FOLDER        OPTIONS
# "A/B with spaces"   OPTIONS
"""

PORTS_HEAD = """\
# The ports. A port without a line here is never changed.
#
# USE: tagged      every VLAN of the device's groups tagged, none untagged
#      tagged=20,30-33               only these VLANs tagged
#      tagged=20,30-33/untagged=40   the same, and VLAN 40 untagged
#      trunk       every VLAN tagged, and VLAN 1 untagged
#      trunk=VID   every VLAN tagged, but VID untagged
#      access=VID  only this VLAN, untagged
#      access=20+30,40               untagged in VLAN 30 and 40 too, the first
#                  one has the PVID; also with trunk= and /untagged=
#      -           leave the port alone, the line is for its description
#
# The ports of an OpenWrt device have names: ap1/lan1
#
# PORT        USE          DESCRIPTION
"""

# What a line of switches.conf can have
OPTIONS = ("groups", "fw", "stack", "user", "type", "https", "insecure", "bridge", "location", "position", "folder") + WORDS

# A line of folders.conf: the path, in quotes when it has spaces
FOLDER_RE = re.compile(r'("(?:[^"\\]|\\.)*"|[^\s"]+)(?:\s+position=(\S+))?(?:\s+order=([1-9][0-9]{0,5}))?')

# The words of a line. A value in quotes may have spaces in it
WORDS_RE = re.compile(r'[a-z]+="(?:[^"\\]|\\.)*"(?=\s|$)|\S+')


@dataclasses.dataclass
class Switch:
    """One line of switches.conf."""

    name: str
    address: str
    options: dict

    # Only while it is asked: the routes.Tunnel that leads to it, and the
    # name that ssh keeps its host key under when its address can vary
    through: object = None
    alias: str = ""

    @property
    def routes(self):
        """The ways to it, the usual one first."""
        words = [f"{key}={self.options[key]}" for key in ("via", "wait") if self.options.get(key)]
        return read_routes(self.address, words + self.options.get(ROUTES, "").split(), self.name)

    @property
    def groups(self):
        """The names of the VLAN groups of the switch."""
        return [group_name(group) for group in self.options.get("groups", "").split(",") if group]

    @property
    def fw(self):
        """The names of the groups of firewall rules it gets."""
        return split_list(self.options.get("fw", ""))

    @property
    def stack(self):
        """The name of its virtual stack, or its own name."""
        return self.options.get("stack", "").partition("/")[0] or self.name

    @property
    def kind(self):
        """The kind of switch, the name of its driver."""
        return self.options.get("type") or "omada-es"

    @property
    def location(self):
        """Where it is, in words of the user."""
        return " ".join(self.options.get("location", "").split())

    @property
    def position(self):
        """Where that is on the map, as LATITUDE,LONGITUDE."""
        return read_position(self.options.get("position", ""))

    @property
    def folder(self):
        """The folder on its own line, see Config.folder_of."""
        return clean_folder(self.options.get("folder", ""))

    @property
    def member(self):
        """Its number in the stack, 1 for a switch alone."""
        return int(self.options.get("stack", "").partition("/")[2] or 1)


@dataclasses.dataclass(frozen=True)
class FolderLine:
    """What a line of folders.conf says about a folder."""

    position: str = ""

    # Its place among those next to it, 0 for by its name
    order: int = 0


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

    # VLANs that are untagged too. VID is the one with the PVID
    also: tuple = ()

    @property
    def text(self):
        """The USE as it is written in ports.conf."""
        if self.use == "-" or (self.use == "trunk" and self.vid == 1 and self.tagged is None and not self.also):
            return self.use

        vid = f"{self.vid}+{number_list(self.also)}" if self.also else self.vid

        if self.tagged is not None:
            return f"tagged={number_list(self.tagged)}" + (f"/untagged={vid}" if self.vid else "")

        return f"{self.use}={vid}" if self.vid else "tagged"

    @property
    def words(self):
        """The USE as the list of ports shows it."""
        if self.use == "-":
            return "-"

        if self.use == "access":
            return f"U {self.vid}, and {number_list(self.also)}" if self.also else f"VLAN {self.vid} only"

        count = "all" if self.tagged is None else len(self.tagged)
        return f"{count} tagged" + (f", U {self.vid}" if self.vid else "") + (f", and {number_list(self.also)}" if self.also else "")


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


def stage_private(path, data):
    """Write what a file will have next to it; return where that is."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)

    if isinstance(data, str):
        data = data.encode("utf-8")

    new = path + ".new"

    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
        handle.write(data)

    return new


def write_private(path, data):
    """Write a file only its owner may read, all of it or nothing."""
    os.replace(stage_private(path, data), path)


def stamp_of(path):
    """Return what is different when a file was written again."""
    try:
        info = os.stat(path)
    except OSError:
        return None

    return info.st_mtime_ns, info.st_size, info.st_ino


@contextlib.contextmanager
def locked(name):
    """Keep other netconfigs from writing files at the same time."""
    path = os.path.join(state_dir(), "locks", name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)

    with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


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


def natural(name):
    """Return what names are sorted by, so that lan10 comes after lan9."""
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.findall(r"[0-9]+|[^0-9]+", str(name))]


def clean_folder(text):
    """Return the path of a folder, without empty levels and extra spaces."""
    return "/".join(level for level in (" ".join(part.split()) for part in text.split("/")) if level)


def group_name(text):
    """Return the name of a VLAN group, written the one way it is compared.

    A letter like Å can be one sign, or an A and a ring, and looks the same.
    """
    return unicodedata.normalize("NFC", text.strip())


def wrong_group_name(text):
    """Return why a VLAN group cannot have a name, or an empty text.

    It never gets to a device, so letters of all languages are fine. Some of
    them have signs over or under them that are no letters themselves.
    """
    for level in group_name(text).split("/"):
        if not level[:1].isalnum() or not all(char.isalnum() or char in "_.-" or unicodedata.category(char)[0] == "M" for char in level):
            return f"{text!r} does not fit: letters, digits and _ . - / only, a letter or digit first"

    return ""


def is_inside(path, folder):
    """Tell whether a path is a folder, or is somewhere in it."""
    return f"{path}/".startswith(f"{folder}/")


def above(folder):
    """Return the folder that a folder is in, empty at the top."""
    return folder.rpartition("/")[0]


def read_group(text, where=""):
    """Return the name of a line like [GROUP] folder="A/B", and its folder."""
    name, _, rest = text.strip()[1:].partition("]")
    words = WORDS_RE.findall(rest)

    if "]" not in text or wrong_group_name(name) or len(words) > 1 or not all(word.startswith("folder=") for word in words):
        raise ConfigError(f"{where}: expected [GROUP], or [GROUP] folder=\"A/B\"")

    return group_name(name), clean_folder(unquote(words[0].removeprefix("folder="))) if words else ""


def group_line(name, folder):
    """Return the line that begins a VLAN group."""
    folder = clean_folder(folder)
    return f"[{name}]" + (f" folder={quote(folder)}" if folder else "")


def unquote(value):
    """Return a value as it was before quote()."""
    return re.sub(r"\\(.)", r"\1", value[1:-1]) if len(value) > 1 and value[0] == value[-1] == '"' else value


def split_unique(values):
    """Return values without those that come again, in their order."""
    return list(dict.fromkeys(values))


def number_list(numbers):
    """Return numbers as short text: 1-3,9. Names have commas only."""
    if any(isinstance(number, str) for number in numbers):
        return ",".join(sorted(map(str, numbers), key=natural))

    parts = []

    for number in sorted(numbers):
        if parts and parts[-1][1] == number - 1:
            parts[-1][1] = number
        else:
            parts.append([number, number])

    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in parts)


def parse_use(text, where, description=""):
    """Return a USE of ports.conf as a Port."""
    use, _, rest = text.partition("=")

    # The older way to write tagged is trunk=none
    if text in ("tagged", "trunk=none"):
        return Port("trunk", 0, description)

    tagged = None

    if use == "tagged":
        vids, slash, rest = rest.partition("/")
        tagged = parse_vids(vids, where)

        if slash and not rest.startswith("untagged="):
            raise ConfigError(f"{where}: expected tagged=VIDS/untagged=VID")

        rest = rest.partition("=")[2]

        if slash and not rest:
            raise ConfigError(f"{where}: expected tagged=VIDS/untagged=VID")
    elif use not in ("trunk", "access", "-") or (use == "access" and not rest) or (use == "-" and rest):
        raise ConfigError(f"{where}: {text!r} is not tagged, tagged=VIDS, trunk, trunk=VID, access=VID or -")

    first, plus, others = rest.partition("+")
    vid = parse_vid(first, where) if rest else 0 if use == "tagged" else 1
    also = parse_vids(others, where) if plus else ()
    twice = ({vid} | set(also)) & set(tagged or ())

    if twice:
        raise ConfigError(f"{where}: VLAN {min(twice)} cannot be tagged and untagged")

    if vid in also:
        raise ConfigError(f"{where}: VLAN {vid} is there twice")

    return Port("trunk" if use == "tagged" else use, vid, description, tagged, also)


# All the files, for noticing that another one changed them
ALL_FILES = ("switches.conf", "folders.conf", "vlans.conf", "ports.conf") + FILES


class Config:
    """All the files.

    The text screen, the web page and an editor can be used at the same time.
    So sync() takes in what another one wrote, and a change made from files
    that are not the newest is refused.
    """

    def __init__(self, directory=None, strict=True):
        """Without STRICT files with a mistake are no error, see broken."""
        self.directory = directory or config_dir()
        self.switches = {}
        self.groups = {}
        self.ports = {}
        self.lines_of = {}

        # The folders of the VLAN groups that are in one
        self.group_folders = {}

        # Where folders are on the map, those that have a position
        self.folder_positions = {}

        # The lines of folders.conf, by the path
        self.folder_lines = {}

        # How to take the last change of folders back, see arrange()
        self.undo = None

        # The groups of firewall rules, also those without a rule
        self.fw_groups = []
        self.stamps = None

        # Why the files, as another one wrote them, could not be read
        self.broken = ""

        # What was done to the files of an earlier version, in words
        self.told = []

        try:
            self.load()
        except ConfigError as error:
            if strict:
                raise

            self.switches, self.groups, self.ports, self.group_folders, self.folder_positions, self.folder_lines = {}, {}, {}, {}, {}, {}
            self.lines_of = {file: {} for file in FILES}
            self.fw_groups = []
            self.broken = str(error)

    def stamps_now(self):
        """Return the stamps of all files as they are now."""
        own = [place for file in OWN_INTRO for place in self.own_places(file)]
        return {name: stamp_of(self.path(name)) for name in (*ALL_FILES, *own)}

    def own_places(self, file):
        """Return the files that single devices have instead of this one."""
        directory = file.removesuffix(".conf")

        try:
            names = os.listdir(self.path(directory))
        except (FileNotFoundError, NotADirectoryError):
            return []

        # Editors have files of their own there, they begin with a dot
        names = [name.removesuffix(".conf") for name in names if name.endswith(".conf") and not name.startswith(".")]
        order = list(self.switches)
        return [place_of(file, name) for name in sorted(names, key=lambda name: (order.index(name) if name in order else len(order), name))]

    def places(self, file):
        """Return the files that lines of a kind of file are in."""
        return [*(self.own_places(file) if file in OWN_INTRO else ()), file]

    def heads(self):
        """Return all files there can be, with what a new one starts with."""
        found = {"switches.conf": SWITCHES_HEAD, "folders.conf": FOLDERS_HEAD, "vlans.conf": VLANS_HEAD, "ports.conf": PORTS_HEAD}

        for file in FILES:
            # All interfaces are those of one host
            if file != "interfaces.conf":
                found[file] = head_of(file)

            if file in OWN_INTRO:
                kinds = ("linux",) if file == "interfaces.conf" else ROUTERS
                names = [place_of(file, switch.name) for switch in self.switches.values() if switch.kind in kinds]
                found.update({place: head_of(place) for place in split_unique(names + self.own_places(file))})

        return found

    def sync(self):
        """Read the files when another one changed them; tell if so.

        With a mistake in them what was known before stays in use.
        """
        if self.stamps_now() == self.stamps:
            return False

        old = self.switches, self.groups, self.ports, self.lines_of, self.fw_groups, self.group_folders, self.folder_positions, self.folder_lines

        try:
            self.load()
        except ConfigError as error:
            self.switches, self.groups, self.ports, self.lines_of, self.fw_groups, self.group_folders, self.folder_positions, self.folder_lines = old
            self.broken = str(error)

        return True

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
        """Read the files again, those of an earlier version are split first."""
        self.stamps = self.stamps_now()
        self.split_shared()
        self.read_files()

    def split_shared(self):
        """Give every device its lines out of the files that all shared.

        A copy of such a file is kept. It is the last one to be written: when
        this is interrupted it is still whole, and the next time does the
        rest.
        """
        if not any(has_devices(self.lines(file)) for file in OWN_INTRO):
            return

        try:
            with locked("files"):
                for file in OWN_INTRO:
                    lines = self.lines(file)

                    # Another netconfig may have been first
                    if has_devices(lines):
                        self.split_file(file, lines)
        except OSError as error:
            raise ConfigError(f"the files could not be split, one for each device. Nothing is lost, it is tried again the next time: {error}") from error

    def split_file(self, file, lines):
        """Do that with one file."""
        shared, found = split_lines(file, lines)
        files = {place_of(file, name): added(file, name, self.lines(place_of(file, name)), new) for name, new in found.items()}
        copy = self.keep_copy(file)

        # A full disk is noticed before the first of them is another one
        staged = {place: stage_private(self.path(place), "\n".join(new) + "\n") for place, new in files.items()}

        for place, new in staged.items():
            os.replace(new, self.path(place))

        if shared or file == "firewall.conf":
            write_private(self.path(file), "\n".join(shared or head_of(file).splitlines()) + "\n")
        else:
            os.unlink(self.path(file))

        self.told.append(f"every device has a file of its own now, {', '.join(files)}. {file} as it was is in {copy}")

    def keep_copy(self, file):
        """Keep a file as it is under another name; return that name."""
        with open(self.path(file), "rb") as handle:
            content = handle.read()

        number = 1

        while True:
            name = f"{file}.before-split" + (f"-{number}" if number > 1 else "")

            if not os.path.exists(self.path(name)):
                write_private(self.path(name), content)
                return name

            with open(self.path(name), "rb") as handle:
                if handle.read() == content:
                    return name

            number += 1

    def read_files(self):
        """Read all files as they are."""
        self.stamps = self.stamps_now()
        self.broken = ""
        self.switches = {}
        self.groups = {}
        self.group_folders = {}
        self.folder_positions = {}
        self.folder_lines = {}
        self.ports = {}
        self.fw_groups = []
        self.load_folders()
        self.load_vlans()
        self.load_switches()
        self.load_ports()
        self.lines_of = {file: self.load_lines(file) for file in FILES}
        self.check_names()

    def check_names(self):
        """Look if all groups of rules and names of addresses are there."""
        for switch in self.switches.values():
            for group in switch.fw:
                if switch.kind not in ROUTERS:
                    raise ConfigError(f"switches.conf: {switch.name} has fw=, only a device with type=openwrt or type=linux has a firewall")

                if group not in self.fw_groups:
                    raise ConfigError(f"switches.conf: {switch.name} has fw={group}, there is no [{group}] in firewall.conf")

        # Names may stand for other names, so those that nothing uses too
        for kind in NAMES:
            for line in self.of_kind(kind):
                self.named(kind, line.name, f"{KINDS[kind].file}: {line.name}")

        for line in self.lines_of["firewall.conf"].values():
            for kind, fields in NAMES.items():
                for part in [part.removeprefix("!") for field in fields for part in line.list(field)]:
                    if part.startswith("@"):
                        self.named(kind, part[1:], line.key)

            if line["time"] and not self.times(line):
                raise ConfigError(f"{line.key}: time={line['time']}: nothing is left of the week")

    def named(self, kind, name, where, inside=()):
        """Return what a @name stands for, with that of the names in it."""
        line = self.lines_of[KINDS[kind].file].get(name)

        if name in inside:
            raise ConfigError(f"{where}: @{name} has itself in it, by {' and '.join(f'@{one}' for one in inside[inside.index(name):])}")

        if line:
            found = [one for part in line.list("is") for one in (self.named(kind, part[1:], where, (*inside, name)) if part.startswith("@") else [part])]
            return list(dict.fromkeys(found))

        if kind != "address" or name not in self.switches:
            raise ConfigError(f"{where}: there is no @{name}, in {KINDS[kind].file}" + (" or as a device" if kind == "address" else ""))

        address = split_address(self.switches[name].address)[0]

        try:
            return [str(ipaddress.ip_address(address))]
        except ValueError as error:
            raise ConfigError(f"{where}: @{name} is reached by a name, {address}: give it an address in addresses.conf") from error

    def addresses(self, name, where):
        """Return the addresses of a @name, from addresses.conf or a device."""
        return self.named("address", name, where)

    def values(self, line, field):
        """Return what a field of a line has, with that of its names."""
        kind = next(kind for kind, fields in NAMES.items() if field in fields)
        found = []

        for part in line.list(field):
            no = "!" if part.startswith("!") else ""
            name = part.removeprefix("!")
            found += [no + one for one in self.named(kind, name[1:], line.key)] if name.startswith("@") else [part]

        return list(dict.fromkeys(found))

    def times(self, line):
        """Return when a line holds, as spans of the week; for always all of it."""
        return week_of(self.values(line, "time")) if line["time"] else [(0, WEEK)]

    def names_in(self, lines):
        """Return the names that lines use, by kind, with those inside of them.

        Each has what its line says; the name of a device has its address.
        """
        found = {}

        for kind, fields in NAMES.items():
            left = [(part.removeprefix("!")[1:], line.key) for line in lines for field in fields for part in line.list(field) if part.removeprefix("!").startswith("@")]

            while left:
                name, where = left.pop(0)

                if (kind, name) in found:
                    continue

                line = self.lines_of[KINDS[kind].file].get(name)
                found[kind, name] = line.list("is") if line else self.named(kind, name, where)
                left += [(part[1:], where) for part in found[kind, name] if part.startswith("@")]

        return found

    def load_lines(self, file):
        """Read one of the files about routers and access points.

        When every device has one of its own, all of them are read.
        """
        found = {}

        for place in self.places(file):
            self.load_place(place, found)

        return found

    def load_place(self, place, found):
        """Read one file, and add its lines to those that were FOUND."""
        file, owner = owner_of(place)
        group = ""

        for number, text in enumerate(self.lines(place), 1):
            where = f"{place} line {number}"

            if not text.strip() or text.strip().startswith("#"):
                continue

            if file == "firewall.conf" and heading(text):
                group = heading(text)

                if owner:
                    raise ConfigError(f"{where}: this file is for {owner} only, groups like [{group}] are in {file}")

                if group in self.fw_groups:
                    raise ConfigError(f"{where}: the group {group} is there twice")

                self.fw_groups.append(group)
                continue

            line = read_line(place, text, where, group)

            if line.key in found:
                raise ConfigError(f"{where}: {line.key} is there twice")

            if line.place != place:
                raise ConfigError(f"{where}: {line.key} is for {line.device}, so it belongs in {line.place}")

            # A member of a tunnel with a public key is no device here
            devices = [line.device] if line.device and not line["key"] else []
            devices += [name for name in line.list("on") if name != "all"] + line.list("via")

            kinds = ROUTERS if line.kind in (*FIREWALL, "tunnel") else ("linux",) if line.kind == "interface" else ("openwrt",)

            for name in devices:
                if name not in self.switches or self.switches[name].kind not in kinds:
                    raise ConfigError(f"{where}: {name} is no device with type={' or type='.join(kinds)} in switches.conf")

            found[line.key] = line

    def of_kind(self, kind, device=None):
        """Return the lines of a kind, or those that are for one device."""
        found = [line for lines in self.lines_of.values() for line in lines.values() if line.kind == kind]

        if device is None:
            return found

        if kind == "ssid":
            return [line for line in found if device in line.list("on") or "all" in line.list("on")]

        if kind == "tunnel":
            mine = {line.parts[0] for line in found if line.device == device and not line["key"]}
            return [line for line in found if line.parts[0] in mine]

        if kind in NAMES:
            return found

        own = [line for line in found if line.device == device]

        if kind in FIREWALL and device in self.switches:
            names = {line.name for line in own}

            # What the device has itself comes first, and in place of the same
            for group in self.switches[device].fw:
                new = [line for line in found if line.group == group and line.name not in names]
                names |= {line.name for line in new}
                own += new

        return own

    def load_folders(self):
        """Read folders.conf."""
        for number, line in enumerate(self.lines("folders.conf"), 1):
            where = f"folders.conf line {number}"

            if not line.strip() or line.strip().startswith("#"):
                continue

            found = FOLDER_RE.fullmatch(line.strip())
            folder = clean_folder(unquote(found[1])) if found else ""

            if not folder:
                raise ConfigError(f"{where}: expected FOLDER, then position=LATITUDE,LONGITUDE or order=NUMBER or both, a FOLDER with spaces in quotes")

            if folder in self.folder_lines:
                raise ConfigError(f"{where}: {folder} is there twice")

            self.folder_lines[folder] = FolderLine(read_position(unquote(found[2]), where) if found[2] else "", int(found[3] or 0))

            if found[2]:
                self.folder_positions[folder] = self.folder_lines[folder].position

    def load_switches(self):
        """Read switches.conf."""
        for number, line in enumerate(self.lines("switches.conf"), 1):
            words = WORDS_RE.findall(line)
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

                if not equals or key not in OPTIONS:
                    spaced = next((name for name in reversed(options) if name in ("location", "position", "folder")), "")
                    raise ConfigError(f"{where}: unknown option {word!r}" + (f" (a {spaced} with spaces needs quotes: {spaced}=\"...\")" if spaced else ""))

                value = unquote(value)

                if key.startswith("alt"):
                    options[ROUTES] = f"{options.get(ROUTES, '')} {word}".strip()
                else:
                    options[key] = value

            read_position(options.get("position", ""), where)
            read_routes(words[1], [word for word in words[2:] if word.partition("=")[0] in WORDS], where)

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
                raise ConfigError(f"switches.conf: two devices have the same number in the stack {stack}")

            folders = split_unique(switch.folder for switch in members if switch.folder)

            if len(folders) > 1:
                raise ConfigError(f"switches.conf: the stack {stack} is in two folders, {folders[0]} and {folders[1]}: its members share one")

    def load_vlans(self):
        """Read vlans.conf."""
        group = None

        for number, line in enumerate(self.lines("vlans.conf"), 1):
            text = line.strip()
            where = f"vlans.conf line {number}"

            if not text or text.startswith("#"):
                continue

            if text.startswith("["):
                name, folder = read_group(text, where)

                if name in self.groups:
                    raise ConfigError(f"{where}: the group {name} is there twice")

                group = self.groups[name] = {}

                if folder:
                    self.group_folders[name] = folder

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

            if name not in self.switches or not NAME_RE.match(port) or len(words) < 2:
                raise ConfigError(f"{where}: expected DEVICE/PORT USE [DESCRIPTION], with a device of switches.conf")

            key = (name, port_key(port))

            if key in self.ports:
                raise ConfigError(f"{where}: {words[0]} is there twice")

            self.ports[key] = parse_use(words[1], where, words[2] if len(words) > 2 else "")

    def stacks(self):
        """Return the switches of each stack by its name, a switch alone too."""
        stacks = {}

        for switch in self.switches.values():
            stacks.setdefault(switch.stack, []).append(switch)

        for members in stacks.values():
            members.sort(key=lambda switch: switch.member)

        return stacks

    def folder_of(self, stack):
        """Return the folder of a stack: one of its members has it at least."""
        return next((switch.folder for switch in self.stacks()[stack] if switch.folder), "")

    def placed_folder(self, folder):
        """Return the nearest folder with a position, from this one upwards."""
        while folder and not self.folder_positions.get(folder):
            folder = folder.rpartition("/")[0]

        return folder

    def position_of(self, switch):
        """Return where a switch is on the map: its own, or that of a folder."""
        return switch.position or self.folder_positions.get(self.placed_folder(self.folder_of(switch.stack)), "")

    def tree(self):
        """Return the folders, stacks and VLAN groups in the order of a tree.

        Each is ("folder", its path, level, the switches in it), ("stack", its
        name, level, its members) or ("group", its name, level, nothing). What
        is in a folder itself comes before the folders in it, so that it
        cannot be taken for a part of those. The groups in no folder are last.
        """
        inside = {}
        below = {"": set()}

        for stack, members in self.stacks().items():
            folder = next((switch.folder for switch in members if switch.folder), "")
            inside.setdefault(folder, []).append(("stack", stack, members))

        for group, folder in self.group_folders.items():
            inside.setdefault(folder, []).append(("group", group, []))

        for folder in [*inside, *self.folder_lines]:
            while folder:
                upper = folder.rpartition("/")[0]
                below.setdefault(upper, set()).add(folder)
                folder = upper

        def walk(folder, level):
            rows = [(kind, name, level, members) for kind, name, members in inside.get(folder, [])]

            for path in sorted(below.get(folder, ()), key=self.folder_order):
                found = walk(path, level + 1)
                switches = [switch for kind, _, _, members in found if kind == "stack" for switch in members]
                rows += [("folder", path, level, switches), *found]

            return rows

        return walk("", 0) + [("group", group, 0, []) for group in self.groups if group not in self.group_folders]

    def folder_order(self, path):
        """Return what folders in the same one are sorted by."""
        order = self.folder_lines.get(path, FolderLine()).order
        return not order, order, natural(path.casefold()), path

    def folders(self):
        """Return the paths of all folders, also of empty ones."""
        return [name for kind, name, _, _ in self.tree() if kind == "folder"]

    def in_folder(self, folder):
        """Return the names of the switches in a folder and in those below."""
        inside = {switch.name for kind, name, _, members in self.tree() if (kind, name) == ("folder", folder) for switch in members}
        return [name for name in self.switches if name in inside]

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
        self.store_all({name: lines})

    def store_all(self, files):
        """Do that with several files, by their name: all of them or none."""
        with locked("files"):
            if self.stamps_now() == self.stamps:
                self.write_files(files)
                return

        # Not while the files are locked: this may have to write some itself
        self.sync()
        raise ConfigError("the files were changed meanwhile, by another netconfig or an editor. They are read again now, NOTHING was written: look, and do it once more")

    def write_files(self, files):
        """Write files that nobody else is writing, None removes one."""
        old = {name: self.lines(name) if os.path.exists(self.path(name)) else None for name in files}

        # A full disk is noticed before the first of them is another one
        staged = {name: stage_private(self.path(name), "\n".join(lines) + "\n") for name, lines in files.items() if lines is not None}

        try:
            for name, new in staged.items():
                os.replace(new, self.path(name))

            for name in files:
                if name not in staged and old[name] is not None:
                    os.unlink(self.path(name))

            self.read_files()
        except (ConfigError, OSError):
            for name, lines in old.items():
                if lines is not None:
                    write_private(self.path(name), "\n".join(lines) + "\n")
                elif os.path.exists(self.path(name)):
                    os.unlink(self.path(name))

            for new in staged.values():
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(new)

            self.read_files()
            raise

    def put_line(self, name, head, key, text):
        """Replace the line that starts with the word KEY, or add one."""
        self.put_lines(name, head, {key: text})

    def put_lines(self, name, head, texts):
        """Do that with several lines at once, by their KEY."""
        self.store(name, self.with_lines(name, head, texts))

    def with_lines(self, name, head, texts):
        """Return the lines of a file with several others, by their KEY."""
        lines = self.lines(name) or head.splitlines()
        left = dict(texts)

        for index, line in enumerate(lines):
            key = next(iter(line.split()), "")

            if key in left:
                lines[index] = left.pop(key)

        return lines + list(left.values())

    @staticmethod
    def keys(place, lines):
        """Return the full name of every line, empty for one that has none."""
        found = []
        group = ""

        for text in lines:
            if place == "firewall.conf" and heading(text):
                group = heading(text)
                found.append("")
            else:
                found.append("" if text.strip().startswith("#") else key_of(text, group, place))

        return found

    def put(self, line, old=None):
        """Add a line about a router or change it; OLD is its former name."""
        if old and old != line.key and line.kind in NAMES:
            self.rename_object(line, old)
            return

        place = line.place
        check_line(line, line.key)
        lines = self.lines(place) or head_of(place).splitlines()
        keys = self.keys(place, lines)

        if old and old != line.key and line.key in self.lines_of[KINDS[line.kind].file]:
            raise ConfigError(f"{line.key} is there already")

        if (old or line.key) in keys:
            lines[keys.index(old or line.key)] = line.write()
        else:
            lines.insert(self.end_of(lines, line.group), line.write())

        self.store(place, lines)

    @staticmethod
    def end_of(lines, group):
        """Return where a new line goes: to the end of its group."""
        places = [index for index, text in enumerate(lines) if heading(text)]
        start = next((index for index in places if heading(lines[index]) == group), None) if group else -1

        if start is None:
            lines += ["", f"[{group}]"]
            return len(lines)

        end = next((index for index in places if index > start), len(lines))

        # Not after the blank lines before the next group, and not after the
        # comments that belong to it
        while end < len(lines) and end > start + 1 and (not lines[end - 1].strip() or lines[end - 1].strip().startswith("#")):
            end -= 1

        return end

    def drop(self, line):
        """Remove a line about a router."""
        place = line.place
        lines = self.lines(place)
        self.store(place, [text for text, key in zip(lines, self.keys(place, lines)) if key != line.key])

    def swap(self, one, other):
        """Let two lines of a file change places."""
        if one.group != other.group:
            raise ConfigError("the rules of a device come before those of its groups")

        place = one.place
        lines = self.lines(place)
        keys = self.keys(place, lines)
        places = [keys.index(line.key) for line in (one, other)]
        lines[places[0]], lines[places[1]] = lines[places[1]], lines[places[0]]
        self.store(place, lines)

    def put_beside(self, line, other, below=True):
        """Put a line next to another one; one that is there already moves.

        What it is next to decides who gets it: a device, or a group.
        """
        if line.front != other.front:
            raise ConfigError("the rules of a device come before those of its groups")

        check_line(line, line.key)
        place = line.place
        lines = self.lines(place)
        keys = self.keys(place, lines)

        if line.key == other.key or other.key not in keys:
            raise ConfigError(f"{other.key} is no place for it")

        if line.key in keys:
            index = keys.index(line.key)
            del lines[index], keys[index]

        lines.insert(keys.index(other.key) + bool(below), line.write())
        self.store(place, lines)

    def rename_object(self, line, old):
        """Write a name for addresses, services or times that was OLD before.

        All lines that use it get the new name, in the same step.
        """
        check_line(line, line.key)

        if line.name != old and line.name in self.lines_of[KINDS[line.kind].file]:
            raise ConfigError(f"{line.name} is there already")

        files = {}

        for place in (KINDS[line.kind].file, *self.places("firewall.conf")):
            file = owner_of(place)[0]
            lines = self.lines(place)

            for index, key in enumerate(self.keys(place, lines)):
                one = line if file != "firewall.conf" and key == old else self.lines_of[file].get(key)

                if not one:
                    continue

                options = dict(one.options)

                for field in ("is",) if file != "firewall.conf" else NAMES[line.kind]:
                    if one[field]:
                        options[field] = ",".join(part[:-len(old)] + line.name if part.removeprefix("!") == f"@{old}" else part for part in one.list(field))

                if one is line or options != one.options:
                    lines[index] = Line(one.kind, one.key, options, one.text).write()

            files[place] = lines

        self.store_all({place: lines for place, lines in files.items() if lines != self.lines(place)})

    def put_fw(self, name, groups):
        """Set the groups of firewall rules of a device; new ones are made."""
        lines = self.lines("firewall.conf") or head_of("firewall.conf").splitlines()
        new = [group for group in groups if group not in self.fw_groups]

        for group in new:
            if not NAME_RE.match(group):
                raise ConfigError(f"{group!r} is no name for a group")

            lines += ["", f"[{group}]"]

        if new:
            self.store("firewall.conf", lines)

        switch = self.switches[name]
        self.put_switch(name, switch.address, dict(switch.options, fw=",".join(groups)))

    def put_switch(self, name, address, options):
        """Add a switch, or change its line."""
        self.put_line("switches.conf", SWITCHES_HEAD, name, self.switch_line(name, address, options))

    @staticmethod
    def switch_line(name, address, options):
        """Return the line of a switch."""
        words = " ".join(value if key == ROUTES else f"{key}={quote(value)}" for key, value in options.items() if value)
        return f"{name:<12} {address:<18} {words}".rstrip()

    def wrong_stack_name(self, stack, name):
        """Return why a stack cannot get a name, or an empty text."""
        if not NAME_RE.fullmatch(name):
            return "The name of a stack has letters, digits and _ . - only"

        if name == stack:
            return ""

        # Two stacks with one name would be one stack, and a command for a
        # name that a switch has too would be for that switch only
        if name in self.switches:
            return f"{name} is the name of a device"

        return f"There is a stack {name} already" if name in self.stacks() else ""

    def rename_stack(self, stack, name):
        """Give a stack another name, on the lines of all its members at once."""
        members = self.stacks().get(stack)

        if not members:
            raise ConfigError(f"there is no stack {stack} any more")

        if not any(switch.options.get("stack") for switch in members):
            raise ConfigError(f"{stack} is a device on its own, not a stack")

        wrong = self.wrong_stack_name(stack, name)

        if wrong:
            raise ConfigError(wrong)

        if name != stack:
            lines = {switch.name: self.switch_line(switch.name, switch.address, dict(switch.options, stack=f"{name}/{switch.member}")) for switch in members}
            self.put_lines("switches.conf", SWITCHES_HEAD, lines)

    def wrong_switch_name(self, switch, name):
        """Return why a switch cannot get a name, or an empty text."""
        if not NAME_RE.fullmatch(name):
            return "The name of a device has letters, digits and _ . - only"

        if name == switch:
            return ""

        if name in self.switches:
            return f"There is a device {name} already"

        if name in self.stacks():
            return f"{name} is the name of a stack"

        # on=all in wifi.conf is for every device
        if name == "all":
            return "all stands for every device, no device can be called that"

        # @NAME is that of addresses.conf before it is a device
        if name in self.lines_of["addresses.conf"] and self.places_of(switch):
            return f"There is a @{name} in addresses.conf, and @{switch} is used for this device"

        return ""

    def places_of(self, name):
        """Return the lines that have a device as @NAME."""
        # The name of an address comes before that of a device
        if name in self.lines_of["addresses.conf"]:
            return []

        return [line for file in ("addresses.conf", "firewall.conf") for line in self.lines_of[file].values() if any(part.removeprefix("!") == f"@{name}" for field in ("is", *NAMES["address"]) for part in line.list(field))]

    def with_device(self, line, old, new):
        """Return a line with another name for a device in it."""
        parts = line.key.split("/")
        options = dict(line.options)

        # In a tunnel it is the last part, but not that of a phone
        if line.device == old and not line["key"]:
            parts[-1 if line.kind == "tunnel" else 0] = new

        fields = {"ssid": ("on",), "tunnel": ("via",)}.get(line.kind, ())

        for field in fields:
            if old in line.list(field):
                options[field] = ",".join(new if part == old else part for part in line.list(field))

        if line in self.places_of(old):
            for field in ("is", *NAMES["address"]):
                if line[field]:
                    options[field] = ",".join(part[:-len(old)] + new if part.removeprefix("!") == f"@{old}" else part for part in line.list(field))

        return Line(line.kind, "/".join(parts), options, line.text)

    def rename_switch(self, old, new):
        """Give a switch another name in all the files at once.

        A via= in switches.conf stays: what is there is a name or an address
        for ssh, not that of a switch.
        """
        if old not in self.switches:
            raise ConfigError(f"there is no device {old} any more")

        wrong = self.wrong_switch_name(old, new)

        if wrong:
            raise ConfigError(wrong)

        if new == old:
            return

        files = {}
        switch = self.switches[old]
        files["switches.conf"] = [self.switch_line(new, switch.address, switch.options) if line.split()[:1] == [old] else line for line in self.lines("switches.conf")]
        ports = self.lines("ports.conf")

        for index, line in enumerate(ports):
            words = line.split(None, 2)

            if words and words[0].rpartition("/")[0] == old:
                port = words[0].rpartition("/")[2]
                ports[index] = self.port_line(new, port, *words[1:])

        files["ports.conf"] = ports

        for place in [place for file in FILES for place in self.places(file)]:
            file, owner = owner_of(place)
            lines = self.lines(place)

            for index, key in enumerate(self.keys(place, lines)):
                line = self.lines_of[file].get(key)
                changed = self.with_device(line, old, new) if line else None

                # In the file of a device its name is mostly not on the line
                if changed != line and (changed.write() != line.write() or lines[index].split()[0] == key):
                    lines[index] = changed.write()

            if owner == old:
                files[place] = None
                place = place_of(file, new)

            files[place] = lines

        # Those that do not have it stay as they are
        self.store_all({name: lines for name, lines in files.items() if lines is None or lines != self.lines(name)})

    def put_location(self, name, location):
        """Set where a switch is; an empty text removes it."""
        switch = self.switches[name]
        self.put_switch(name, switch.address, dict(switch.options, location=" ".join(location.split())))

    def put_position(self, names, position):
        """Set where switches are on the map, all at once.

        With an empty one they are where their folder is.
        """
        position = read_position(position)
        switches = [self.switches[name] for name in names]
        self.put_lines("switches.conf", SWITCHES_HEAD, {switch.name: self.switch_line(switch.name, switch.address, dict(switch.options, position=position)) for switch in switches})

    def put_folder_position(self, folder, position):
        """Set where a folder is on the map, an empty one takes it off."""
        folder = clean_folder(folder)

        if folder not in self.folders():
            raise ConfigError(f"there is no folder {folder} any more")

        self.arrange(lines={folder: {"position": read_position(position)}})

    def put_folder(self, names, folder):
        """Put switches into a folder, a stack as a whole. Empty for none."""
        self.arrange(stacks={self.switches[name].stack: folder for name in names})

    def groups_in(self, folder):
        """Return the VLAN groups in a folder and in those below."""
        return [group for group, path in self.group_folders.items() if is_inside(path, folder)]

    def arrange(self, moved=None, stacks=None, groups=None, new=(), gone=(), lines=None):
        """Change which folders there are and what is in them, all at once.

        MOVED has the new path of folders, all that is in them goes along. Of
        two that get the same path one is made. STACKS and GROUPS have the
        folder of stacks and of VLAN groups, NEW are folders to make. GONE are
        those that are removed: MOVED says where what is in them goes. LINES
        has what else is different on the lines of folders, by their path as
        it is then.
        """
        moved = {old: clean_folder(path) for old, path in (moved or {}).items()}
        stacks = {stack: clean_folder(folder) for stack, folder in (stacks or {}).items()}
        groups = {group: clean_folder(folder) for group, folder in (groups or {}).items()}
        new = [clean_folder(folder) for folder in new]

        def after(path):
            """Return the path of a folder after the change."""
            old = max((one for one in moved if is_inside(path, one)), key=len, default=None)
            return path if old is None else clean_folder(moved[old] + path[len(old):])

        was = {stack: self.folder_of(stack) for stack in self.stacks()}
        placed = {stack: stacks.get(stack, after(folder)) for stack, folder in was.items()}
        grouped = {group: groups.get(group, after(self.group_folders.get(group, ""))) for group in self.groups}
        found = self.lines_after(after, gone)

        for path in new:
            found.setdefault(path, FolderLine())

        # A folder stays when the last thing was taken out of it, until it is
        # removed
        left = [was[stack] for stack in stacks] + [self.group_folders.get(group, "") for group in groups] + [above(old) for old in moved]
        used = [*placed.values(), *grouped.values(), *found]

        for path in map(after, left):
            if path and not any(is_inside(one, path) for one in used):
                found[path] = FolderLine()
                used.append(path)

        for path, change in (lines or {}).items():
            found[path] = dataclasses.replace(found.get(path, FolderLine()), **change)

            # One with something in it is there without a line
            if found[path] == FolderLine() and any(is_inside(one, path) for one in [*placed.values(), *grouped.values()]):
                del found[path]

        switches = {
            switch.name: self.switch_line(switch.name, switch.address, dict(switch.options, folder=placed[stack]))
            for stack, members in self.stacks().items() if placed[stack] != was[stack] for switch in members
        }
        files = {
            "switches.conf": self.with_lines("switches.conf", SWITCHES_HEAD, switches),
            "vlans.conf": [group_line(name, grouped[name]) if name and grouped[name] != self.group_folders.get(name, "") else line for line, name in self.group_names()],
            "folders.conf": self.folder_file(after, gone, found) if found != self.folder_lines else self.lines("folders.conf"),
        }
        files = {name: changed for name, changed in files.items() if changed != (self.lines(name) or (SWITCHES_HEAD.splitlines() if name == "switches.conf" else []))}

        if files:
            before = {name: self.lines(name) if os.path.exists(self.path(name)) else None for name in files}
            self.store_all(files)
            self.undo = self.stamps, before

    def lines_after(self, after, gone):
        """Return the lines of folders.conf after a change, by their path."""
        found = {}
        there = set(self.folders())

        # Those that stay where they are come first: one that is merged into
        # them does not change them
        for path in sorted(self.folder_lines, key=lambda path: after(path) != path):
            line = self.folder_lines[path]
            now = after(path)

            if path in gone or not now:
                continue

            if now in found or (now != path and now in there and after(now) == now):
                line = found.get(now, FolderLine()) if self.placed_folder(now) else dataclasses.replace(found.get(now, line), position=line.position)

                # A line that says nothing is not needed for one that is there
                if line == FolderLine() and now not in found:
                    continue
            elif above(now) != above(path):
                # Its place was among others
                line = dataclasses.replace(line, order=0)

            found[now] = line

        return found

    def folder_file(self, after, gone, found):
        """Return folders.conf with the lines FOUND, in the order it has."""
        left = dict(found)
        lines = []

        for text in self.lines("folders.conf") or FOLDERS_HEAD.splitlines():
            match = None if text.strip().startswith("#") else FOLDER_RE.fullmatch(text.strip())

            if not match:
                lines.append(text)
                continue

            path = clean_folder(unquote(match[1]))
            now = after(path)

            if path not in gone and now in left:
                line = left.pop(now)
                lines.append(text if path == now and line == self.folder_lines[path] else self.folder_line(now, line))

        return lines + [self.folder_line(path, line) for path, line in left.items()]

    @staticmethod
    def folder_line(folder, line):
        """Return the line of a folder."""
        words = (f"position={line.position}" if line.position else "") + (f" order={line.order}" if line.order else "")
        return f"{quote(folder):<24} {words.strip()}".rstrip()

    def undo_folders(self):
        """Take the last change of folders back, when nothing came after it."""
        if not self.undo:
            raise ConfigError("there is no change of folders to take back")

        stamps, before = self.undo

        if self.stamps_now() != stamps:
            self.undo = None
            raise ConfigError("something else in the files was changed after that, so it cannot be taken back any more")

        self.store_all(before)
        self.undo = None

    def group_names(self):
        """Return the lines of vlans.conf, each with the group it begins."""
        return [(line, read_group(line)[0] if line.strip().startswith("[") else "") for line in self.lines("vlans.conf")]

    def wrong_folder(self, old, new):
        """Return why a folder cannot become another one, or an empty text.

        Without OLD it is about a new one.
        """
        new = clean_folder(new)

        if not new:
            return "A folder needs a name"

        if old and new != old and is_inside(new, old):
            return f"{old} cannot be moved into itself"

        return f"There is a folder {new} already" if new != old and new in self.folders() else ""

    def clashes(self, moved):
        """Return the paths where two folders would become one.

        MOVED is that of arrange().
        """
        there = set(self.folders()) - set(moved)
        found = []

        for old, new in moved.items():
            # One that is moved along with another one is not there any more
            if new != old and (new in there and not any(is_inside(new, one) for one in moved) or list(moved.values()).count(new) > 1):
                found.append(new)

        return split_unique(found)

    def move_folders(self, moved, merge=False, stacks=None, groups=None):
        """Give folders other paths, and stacks and VLAN groups other folders.

        Two folders become one only with MERGE.
        """
        moved = {old: clean_folder(new) for old, new in moved.items()}
        there = self.folders()

        for old, new in moved.items():
            if old not in there:
                raise ConfigError(f"there is no folder {old} any more")

            wrong = self.wrong_folder(old, new)

            if wrong and not wrong.endswith("already"):
                raise ConfigError(wrong)

        clashes = self.clashes(moved)

        if clashes and not merge:
            raise ConfigError(f"There is a folder {clashes[0]} already")

        self.arrange({old: new for old, new in moved.items() if old != new or len(moved) > 1}, stacks, groups)

    def move_folder(self, old, new, merge=False):
        """Give a folder another path, with all that is in it."""
        self.move_folders({old: new}, merge)

    def add_folder(self, folder):
        """Make a folder with nothing in it."""
        folder = clean_folder(folder)
        wrong = self.wrong_folder("", folder)

        if wrong:
            raise ConfigError(wrong)

        self.arrange(new=[folder])

    def remove_folder(self, folder):
        """Remove a folder. What is in it goes to the folder above it."""
        if folder not in self.folders():
            raise ConfigError(f"there is no folder {folder} any more")

        self.arrange({folder: above(folder)}, gone=[folder])

    def shift_folder(self, folder, by):
        """Put a folder further up or down among those next to it."""
        beside = [path for path in self.folders() if above(path) == above(folder)]

        if folder not in beside:
            raise ConfigError(f"there is no folder {folder} any more")

        place = beside.index(folder)
        other = max(0, min(len(beside) - 1, place + by))

        if other != place:
            beside.insert(other, beside.pop(place))
            by_name = sorted(beside, key=lambda path: (natural(path.casefold()), path)) == beside
            self.arrange(lines={path: {"order": 0 if by_name else number} for number, path in enumerate(beside, 1)})

    def put_port(self, name, port, use, description):
        """Add a port, or change its line."""
        self.put_ports([(name, port, use, description)])

    @staticmethod
    def port_line(name, port, use, description=""):
        """Return the line of a port."""
        return f"{f'{name}/{port}':<13} {use:<12} {description}".rstrip()

    def put_ports(self, ports):
        """Do that with several ports, (name, port, use, description), at once."""
        texts = {f"{name}/{port}": self.port_line(name, port, use, description) for name, port, use, description in ports}
        self.put_lines("ports.conf", PORTS_HEAD, texts)

    def free_group(self, switch):
        """Return a name for a VLAN group that only this switch has."""
        users = {group for other in self.switches.values() if other.name != switch.name for group in self.groups_of(other)}
        number = 1

        while True:
            name = switch.name if number == 1 else f"{switch.name}-{number}"

            if name not in users and (name not in self.groups or name in self.groups_of(switch)):
                return name

            number += 1

    def put_vlans(self, group, vlans, folder=""):
        """Add VLANs to a group or change them; the group is made if needed.

        FOLDER is the one that a new group is shown in.
        """
        lines = self.lines("vlans.conf") or VLANS_HEAD.splitlines()
        group = group_name(group)
        wrong = wrong_group_name(group)

        if wrong:
            raise ConfigError(wrong)

        if group not in self.groups:
            lines += ["", group_line(group, folder)]

        start = next(index for index, line in enumerate(lines) if group_name(line).startswith(f"[{group}]")) + 1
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
