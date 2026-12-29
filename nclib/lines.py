"""The files about routers and access points: networks, WiFi, WireGuard, firewall.

Every line is NAME KEY=VALUE ... DESCRIPTION. What a KEY may hold is in the
tables here; the reading, the forms on the screen and the heads of the files
are all made from them.
"""

import base64
import binascii
import dataclasses
import ipaddress
import re

from .model import ConfigError

WORD = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
WORD_RE = re.compile(rf"^{WORD}$")

# A name that OpenWrt takes for a section and for a network interface
SECTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,14}$")

# KEY=VALUE at the start of the rest of a line. With quotes the value may have
# spaces in it
OPTION_RE = re.compile(r'\s*([a-z0-9]+)=("(?:[^"\\]|\\.)*"|[^\s"]*)(?=\s|$)')

SECURITY = ("wpa2", "wpa2+wpa3", "wpa3", "owe", "open")
BANDS = ("2g", "5g", "6g")
POLICIES = ("accept", "reject", "drop")
YES = ("yes",)


def split_list(text):
    """Return the parts of a list with commas."""
    return [part for part in text.split(",") if part]


def is_vid(text):
    """Return what is wrong with a VLAN id, or an empty text."""
    good = text.isascii() and text.isdigit() and 1 <= int(text) <= 4094
    return "" if good else "a VLAN id is 1 to 4094"


def is_word(text):
    """The same for a name."""
    return "" if WORD_RE.match(text) else "a name has letters, digits and _ . - only"


def is_words(text):
    """The same for names with commas between them."""
    return "" if split_list(text) and all(WORD_RE.match(part) for part in split_list(text)) else "names, with commas between them"


def is_section(text):
    """The same for the name of an interface on the router."""
    return "" if SECTION_RE.match(text) else "at most 15 letters, digits and _, a letter first"


def is_host(text):
    """The same for the address of one host, or its name."""
    return "" if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", text) else "an address or a host name"


def is_ip(text):
    """The same for addresses of hosts."""
    try:
        for part in split_list(text) or [""]:
            ipaddress.ip_address(part)
    except ValueError:
        return "an address like 10.0.30.1, or some with commas between them"

    return ""


def is_nets(text):
    """The same for networks."""
    try:
        for part in split_list(text) or [""]:
            ipaddress.ip_interface(part.removeprefix("!"))
    except ValueError:
        return "networks like 10.0.30.0/24, with commas between them"

    return ""


def is_cidrs(text):
    """The same for addresses with the size of their network."""
    if is_nets(text) or not all("/" in part for part in split_list(text)) or "!" in text:
        return "an address with the size of its network, like 10.0.30.1/24"

    return ""


def is_address(text):
    """The same for how a network gets its address."""
    if text in ("dhcp", "none"):
        return ""

    return "dhcp, none, or " + is_cidrs(text) if is_cidrs(text) else ""


def is_number(low, high):
    """Return a check for a number between two others."""

    def check(text):
        """Return what is wrong with the number, or an empty text."""
        good = text.isascii() and text.isdigit() and low <= int(text) <= high
        return "" if good else f"a number from {low} to {high}"

    return check


def is_pool(text):
    """The same for the addresses that DHCP gives away."""
    first, _, last = text.partition("-")

    if text == "off" or (first.isdigit() and last.isdigit() and 1 <= int(first) <= int(last) <= 65534):
        return ""

    return "the first and the last like 100-249, or off"


def is_lease(text):
    """The same for how long an address is given away."""
    return "" if re.fullmatch(r"[1-9][0-9]*[smhd]?|infinite", text) else "a time like 30m, 12h or 7d"


def is_ports(text):
    """The same for TCP and UDP ports."""
    for part in split_list(text) or [""]:
        first, dash, last = part.removeprefix("!").partition("-")

        if is_number(1, 65535)(first) or (dash and (is_number(1, 65535)(last) or int(last) < int(first))):
            return "ports like 443 or 80,443,8000-8010"

    return ""


def is_protocols(text):
    """The same for protocols."""
    return "" if split_list(text) and all(re.fullmatch(r"[a-z0-9-]+", part) for part in split_list(text)) else "protocols like tcp,udp or icmp, or any"


def is_icmp(text):
    """The same for types of ICMP."""
    return "" if split_list(text) and all(re.fullmatch(r"[a-z0-9/-]+", part) for part in split_list(text)) else "types like echo-request"


def is_key(text):
    """The same for a public key of WireGuard."""
    try:
        good = len(text) == 44 and len(base64.b64decode(text, validate=True)) == 32
    except (binascii.Error, ValueError):
        good = False

    return "" if good else "a public key of WireGuard has 44 characters and ends with ="


def is_ssid(text):
    """The same for the name of a wireless network."""
    if not 1 <= len(text.encode("utf-8")) <= 32 or not text.isprintable():
        return "1 to 32 characters"

    return ""


def is_label(text):
    """The same for a text that the router keeps."""
    return "" if text.isprintable() and text else "letters that can be printed"


def is_channel(text):
    """The same for the channel of a radio."""
    return "" if text == "auto" or not is_number(1, 233)(text) else "auto, or the number of a channel"


def is_country(text):
    """The same for a country."""
    return "" if re.fullmatch(r"[A-Z]{2}", text) else "two capital letters, like SE"


def is_limit(text):
    """The same for how often a rule holds."""
    return "" if re.fullmatch(r"[0-9]+/(second|sec|s|minute|min|m|hour|h|day|d)", text) else "a rate like 1000/sec"


@dataclasses.dataclass
class Field:
    """One KEY: a check, or the values it can have."""

    key: str
    label: str
    help: str
    check: object = None
    choices: tuple = ()
    needed: bool = False

    def wrong(self, value):
        """Return what is wrong with a value, or an empty text."""
        if self.choices:
            return "" if value in self.choices else "one of " + ", ".join(self.choices)

        return self.check(value)


@dataclasses.dataclass
class Kind:
    """What one kind of line is about."""

    title: str
    one: str
    file: str
    name: str
    fields: list

    def field(self, key):
        """Return the field of a KEY, None when there is none."""
        return next((field for field in self.fields if field.key == key), None)


REMOVE = Field("remove", "Remove it", "it goes from the device", choices=YES)

KINDS = {
    "network": Kind("Networks", "network", "networks.conf", "DEVICE/NAME", [
        Field("vlan", "VLAN", "the VLAN of the bridge it is in", is_vid),
        Field("device", "Interface", "instead of a VLAN: the interface it is on, like eth1", is_word),
        Field("address", "Address", "of the router there, like 10.0.30.1/24; dhcp gets one, none has none", is_address, needed=True),
        Field("gateway", "Gateway", "the way out, when it is on this network", is_ip),
        Field("dns", "DNS servers", "that the device itself asks", is_ip),
        Field("dhcp", "Gives addresses", "the last numbers it gives to clients, like 100-249; off for none", is_pool),
        Field("lease", "Lease time", "how long a client keeps its address, like 12h", is_lease),
        Field("ip6", "IPv6 prefix", "the size of the part of the IPv6 prefix it gets, mostly 64", is_number(48, 64)),
    ]),
    "ssid": Kind("WiFi", "WiFi network", "wifi.conf", "NAME", [
        Field("ssid", "SSID", "the name that phones show", is_ssid, needed=True),
        Field("vlan", "VLAN", "the VLAN its clients are in", is_vid),
        Field("network", "Network", "instead of a VLAN: the network on the device, like lan", is_section),
        Field("security", "Security", "wpa2+wpa3 fits new and old clients", choices=SECURITY, needed=True),
        Field("on", "Access points", "the devices that have it, with commas; all for every OpenWrt", is_words, needed=True),
        Field("bands", "Bands", "2g, 5g, 6g with commas; empty for every radio", is_words),
        Field("roaming", "Fast roaming", "802.11r: clients change the access point without a break", choices=YES),
        Field("isolate", "Isolate", "clients of one access point do not see each other", choices=YES),
        Field("hidden", "Hidden", "the SSID is not announced", choices=YES),
        Field("off", "Switched off", "it stays set up, but is not on the air", choices=YES),
    ]),
    "radio": Kind("Radios", "radio", "wifi.conf", "DEVICE/BAND", [
        Field("channel", "Channel", "auto, or its number", is_channel),
        Field("width", "Width", "in MHz", choices=("20", "40", "80", "160", "320")),
        Field("country", "Country", "its rules are kept, like SE", is_country),
        Field("power", "Power", "at most, in dBm; empty for what is allowed", is_number(0, 36)),
        Field("off", "Switched off", "the whole radio", choices=YES),
    ]),
    "tunnel": Kind("WireGuard", "member of a tunnel", "wireguard.conf", "TUNNEL/MEMBER", [
        Field("address", "Address", "inside the tunnel, like 10.0.99.1/24", is_cidrs),
        Field("endpoint", "Reached at", "its address or name for the others, empty when it has none", is_host),
        Field("port", "Port", "the UDP port it listens on, mostly 51820", is_number(1, 65535)),
        Field("routes", "Networks behind", "that the others reach through it, like 10.0.30.0/24", is_nets),
        Field("keepalive", "Keepalive", "seconds; 25 for one behind NAT", is_number(1, 65535)),
        Field("mtu", "MTU", "empty for the usual one", is_number(1280, 9000)),
        Field("interface", "Interface", "its name on the device, when it is not that of the tunnel", is_section),
        Field("key", "Public key", "only of a member that netconfig does not set up, like a phone", is_key),
        Field("via", "Connects to", "only for one with a public key: the devices it has as peers; empty for all", is_words),
        Field("full", "Everything", "a phone sends all of its traffic through the tunnel", choices=YES),
        Field("noroute", "No routes", "no routes are made to it", choices=YES),
    ]),
    "zone": Kind("Zones", "zone", "firewall.conf", "DEVICE/zone/NAME", [
        Field("networks", "Networks", "that are in it, with commas", is_words),
        Field("input", "To the router", "what is not in a rule", choices=POLICIES, needed=True),
        Field("output", "From the router", "what is not in a rule", choices=POLICIES, needed=True),
        Field("forward", "Between its networks", "what is not in a rule", choices=POLICIES, needed=True),
        Field("masq", "NAT", "for the way to the internet", choices=YES),
        Field("mss", "Fit the MSS", "for the internet and tunnels", choices=YES),
    ]),
    "forward": Kind("Forwards", "forward between zones", "firewall.conf", "DEVICE/forward/NAME", [
        Field("from", "From zone", "it may open connections", is_word, needed=True),
        Field("to", "To zone", "", is_word, needed=True),
    ]),
    "rule": Kind("Rules", "rule", "firewall.conf", "DEVICE/rule/NAME", [
        Field("do", "Do", "", choices=POLICIES, needed=True),
        Field("from", "From zone", "any for every zone, router for the router itself", is_word, needed=True),
        Field("to", "To zone", "router for the router itself, any for every zone", is_word, needed=True),
        Field("proto", "Protocol", "empty for tcp,udp; any for all of them", is_protocols),
        Field("port", "Port", "like 443 or 80,443,8000-8010", is_ports),
        Field("src", "From address", "a host or a network; ! before it for all others", is_nets),
        Field("dst", "To address", "a host or a network; ! before it for all others", is_nets),
        Field("sport", "From port", "mostly empty", is_ports),
        Field("icmp", "ICMP types", "like echo-request", is_icmp),
        Field("family", "IP version", "empty for both", choices=("ipv4", "ipv6")),
        Field("limit", "Limit", "like 1000/sec", is_limit),
        Field("name", "Name there", "when it is not NAME", is_label),
        Field("off", "Switched off", "it stays there, but does nothing", choices=YES),
    ]),
    "redirect": Kind("Port forwards", "port forward", "firewall.conf", "DEVICE/redirect/NAME", [
        Field("from", "From zone", "mostly wan", is_word, needed=True),
        Field("proto", "Protocol", "empty for tcp,udp", is_protocols),
        Field("port", "Port", "outside, like 443 or 8000-8010", is_ports),
        Field("to", "To zone", "where the host is", is_word),
        Field("host", "Host", "its address inside", is_ip, needed=True),
        Field("toport", "Port there", "empty for the same", is_ports),
        Field("src", "From address", "only this host or network outside", is_nets),
        Field("dst", "To address", "only for this address of the router", is_nets),
        Field("name", "Name there", "when it is not NAME", is_label),
        Field("off", "Switched off", "it stays there, but does nothing", choices=YES),
    ]),
}

INTRO = {
    "networks.conf": "The networks of routers: the address in a VLAN, and what DHCP gives there.",
    "wifi.conf": "The WiFi networks, and the radios of the access points. Passwords are not here,\n# they are kept encrypted.",
    "wireguard.conf": "The members of WireGuard tunnels: devices of switches.conf, and others by their\n# public key. The devices of a tunnel are peers of each other.",
    "firewall.conf": "The firewalls. Rules hold from the top to the bottom.",
}


def head_of(file):
    """Return the comment that a new file starts with."""
    text = f"# {INTRO[file]}\n# What is on a device and not here is left alone.\n#\n"

    for kind in KINDS.values():
        if kind.file == file:
            text += f"# {kind.name} KEY=VALUE ... DESCRIPTION\n"

            for field in kind.fields:
                values = " (" + ", ".join(field.choices) + ")" if field.choices else ""
                text += f"#     {field.key + '=':<11} {field.label}{': ' if field.help else ''}{field.help}{values}\n"

            text += "#     remove=yes  it goes from the device, also when netconfig did not make it\n#\n"

    return text


FILES = tuple(INTRO)


@dataclasses.dataclass
class Line:
    """One line of these files."""

    kind: str
    key: str
    options: dict
    text: str = ""

    def __getitem__(self, name):
        return self.options.get(name, "")

    def list(self, name):
        """Return a value as a list."""
        return split_list(self[name])

    @property
    def parts(self):
        """The parts of the name, between the slashes."""
        return self.key.split("/")

    @property
    def device(self):
        """The device it is for, empty for a WiFi network."""
        return {"ssid": "", "tunnel": self.parts[-1]}.get(self.kind, self.parts[0])

    @property
    def name(self):
        """The last part of its name."""
        return self.parts[-1]

    @property
    def label(self):
        """The name of a rule on the device."""
        return self["name"] or self.name

    @property
    def removed(self):
        """Tell whether it should go from the device."""
        return self["remove"] == "yes"

    def write(self):
        """Return the line as it is written."""
        words = [f"{self.key:<20}"]

        for name, value in self.options.items():
            if value:
                words.append(f"{name}={quote(value)}")

        return " ".join(words + [self.text]).rstrip()


def quote(value):
    """Return a value, in quotes when it needs them."""
    if re.fullmatch(r'[^\s"\\]+', value):
        return value

    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def kind_of(file, key):
    """Return the kind of a line by its name, None when it fits none."""
    parts = key.split("/")

    if not all(WORD_RE.match(part) for part in parts):
        return None

    if file == "networks.conf" and len(parts) == 2:
        return "network"

    if file == "wifi.conf" and len(parts) <= 2:
        return "ssid" if len(parts) == 1 else "radio"

    if file == "wireguard.conf" and len(parts) == 2:
        return "tunnel"

    if file == "firewall.conf" and len(parts) == 3 and parts[1] in ("zone", "forward", "rule", "redirect"):
        return parts[1]

    return None


def read_line(file, text, where):
    """Return a line of a file."""
    key, _, rest = text.strip().partition(" ")
    kind = kind_of(file, key)

    if not kind:
        names = " or ".join(one.name for one in KINDS.values() if one.file == file)
        raise ConfigError(f"{where}: {key!r} is not {names}")

    options = {}

    while True:
        match = OPTION_RE.match(rest)

        if not match:
            break

        name, value = match.groups()

        if value.startswith('"'):
            value = re.sub(r"\\(.)", r"\1", value[1:-1])

        if name in options:
            raise ConfigError(f"{where}: {name}= is there twice")

        options[name] = value
        rest = rest[match.end():]

    line = Line(kind, key, options, rest.strip())
    check_line(line, where)
    return line


def check_line(line, where):
    """Raise an error that names what is wrong with a line."""
    kind = KINDS[line.kind]

    if kind_of(kind.file, line.key) != line.kind:
        raise ConfigError(f"{where}: the name {line.name!r}: {is_word('')}")

    for name, value in line.options.items():
        field = REMOVE if name == "remove" else kind.field(name)

        if not field:
            raise ConfigError(f"{where}: unknown {name}=, a {kind.one} has {', '.join(one.key for one in kind.fields)}")

        wrong = field.wrong(value)

        if wrong:
            raise ConfigError(f"{where}: {name}={value}: {wrong}")

    if line.kind == "ssid" and line["vlan"] and line["network"]:
        raise ConfigError(f"{where}: vlan= or network=, not both")

    if line.kind == "network" and (is_section(line.name) or (line["vlan"] and line["device"])):
        raise ConfigError(f"{where}: " + (f"the name {line.name!r}: {is_section(line.name)}" if is_section(line.name) else "vlan= or device=, not both"))

    if line.kind == "tunnel" and is_section(line["interface"] or line.parts[0]):
        raise ConfigError(f"{where}: the tunnel {line.parts[0]!r}: {is_section(line.parts[0])}, or use interface=")

    if line.removed:
        return

    for field in kind.fields:
        if field.needed and not line[field.key]:
            raise ConfigError(f"{where}: {field.key}= is missing ({field.label}{': ' if field.help else ''}{field.help})")

    if line.kind == "ssid":
        if not line["vlan"] and not line["network"]:
            raise ConfigError(f"{where}: vlan= is missing, or network=")

        if set(line.list("bands")) - set(BANDS):
            raise ConfigError(f"{where}: bands= has {', '.join(BANDS)}")

    if line.kind == "network" and not line["vlan"] and not line["device"]:
        raise ConfigError(f"{where}: vlan= is missing, or device=")

    if line.kind == "network" and line["lease"] and line["dhcp"] in ("", "off"):
        raise ConfigError(f"{where}: lease= goes with dhcp=100-249")

    if line.kind == "tunnel" and not line["key"] and not line["address"]:
        raise ConfigError(f"{where}: address= is missing")

    if line.kind == "tunnel" and line["key"] and not line["address"] and not line["routes"]:
        raise ConfigError(f"{where}: address= is missing, or routes=")

    if line.kind == "rule" and line["from"] == line["to"] == "router":
        raise ConfigError(f"{where}: from the router to the router needs no rule")

    if line.kind in ("rule", "redirect") and (line["port"] or line["sport"] or line["toport"]):
        if set(line.list("proto")) - {"tcp", "udp"}:
            raise ConfigError(f"{where}: only tcp and udp have ports")
