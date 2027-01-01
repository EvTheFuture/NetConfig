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
from .times import read_item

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
NATS = ("masquerade", "snat", "keep")
YES = ("yes",)
ICMPS = ("icmp", "icmpv6", "ipv6-icmp")

# The kinds of devices that the lines are for
ROUTERS = ("openwrt", "linux")

# The kinds of lines that make a firewall, and those that have an order
FIREWALL = ("zone", "forward", "rule", "redirect", "nat", "mark")
ORDERED = ("rule", "redirect", "nat", "mark")

# The kinds of names, and the fields of the firewall that have them as @NAME
NAMES = {"address": ("src", "dst", "host"), "service": ("service",), "time": ("time",)}

# What a device does with a rule that is for all of its zones, or for itself
ANY = "any"
ROUTER = "router"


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


def is_interface_name(text):
    """The same for an interface of Linux, which may be named more freely."""
    return "" if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", text) else "at most 15 letters, digits and _.-, a letter first"


def is_host(text):
    """The same for the address of one host, or its name."""
    return "" if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", text) else "an address or a host name"


def is_ip(text):
    """The same for addresses of hosts."""
    try:
        for part in split_list(text) or [""]:
            ipaddress.ip_address(part)
    except ValueError:
        return "an IP address, or some with commas between them"

    return ""


def is_nets(text):
    """The same for networks."""
    try:
        for part in split_list(text) or [""]:
            ipaddress.ip_interface(part.removeprefix("!"))
    except ValueError:
        return "networks as ADDRESS/LENGTH, with commas between them"

    return ""


def is_places(text):
    """The same for networks, or names of addresses.conf and devices."""
    parts = split_list(text)
    named = [part for part in parts if part.removeprefix("!").startswith("@")]

    if any(not WORD_RE.match(part.removeprefix("!")[1:]) for part in named) or (len(named) < len(parts) or not parts) and is_nets(",".join(part for part in parts if part not in named)):
        return "networks as ADDRESS/LENGTH, or names like @admins, with commas between them"

    return ""


def is_members(check):
    """Return a check for what a name stands for: other names, or what CHECK is for."""

    def members(text):
        """Return what is wrong with it, or an empty text."""
        parts = split_list(text)
        plain = [part for part in parts if not part.startswith("@")]

        if any(not WORD_RE.match(part[1:]) for part in parts if part.startswith("@")):
            return "a name is like @admins"

        return check(",".join(plain)) if plain or not parts else ""

    return members


def is_services(text):
    """The same for services: a protocol, and a port or a type of ICMP."""
    for part in split_list(text) or [""]:
        proto, slash, what = part.partition("/")
        good = re.fullmatch(r"[a-z0-9-]+", proto) and proto not in ("any", "all", "tcpudp") and not proto.isdigit()

        if good and slash:
            good = not is_ports(what) and "!" not in what if proto in ("tcp", "udp") else proto in ICMPS and not is_icmp(what)

        if not good:
            return "services like tcp/443, udp/8000-8010, icmp/echo-request or esp, with commas between them"

    return ""


def is_times(text):
    """The same for times of the week."""
    try:
        for part in split_list(text) or [""]:
            read_item(part.removeprefix("!"))
    except ValueError:
        return "times like mon-fri/08:00-17:00, sat or 22:00-06:00, with commas between them"

    return ""


def is_time_use(text):
    """The same where a ! before a time or a name takes it away."""
    return is_members(is_times)(",".join(part.removeprefix("!") for part in split_list(text)))


def is_place(text):
    """The same for one host."""
    good = "," not in text and "!" not in text and not (is_places(text) if text.startswith("@") else is_ip(text))
    return "" if good else "an IP address, or a name like @web1"


def is_interfaces(text):
    """The same for network interfaces of Linux."""
    good = split_list(text) and all(re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}|[A-Za-z0-9_.@-]{0,14}\*", part) for part in split_list(text))
    return "" if good else "interfaces like eth0,wg*, a * is at the end only"


def is_mark(text):
    """The same for a mark of packets, with a mask or without."""
    try:
        mark, mask = mark_of(text)
    except ValueError:
        return "a number like 11 or 0x10, or with the bits that count: 0x10/0xff"

    return "" if 0 <= mark <= 0xFFFFFFFF and 0 < mask <= 0xFFFFFFFF else "a number of 32 bits"


def mark_of(text):
    """Return a mark and its mask as numbers."""
    mark, slash, mask = text.removeprefix("!").strip().partition("/")

    if not all(re.fullmatch(r"0x[0-9a-fA-F]{1,8}|[0-9]{1,10}", part) for part in [mark] + ([mask] if slash else [])):
        raise ValueError(text)

    return int(mark, 0) if mark.startswith("0x") else int(mark), (int(mask, 0) if mask.startswith("0x") else int(mask)) if slash else 0xFFFFFFFF


def is_mark_match(text):
    """The same for a mark that packets have, or do not have."""
    return is_mark(text.removeprefix("!"))


def is_user(text):
    """The same for a user of a Linux host."""
    return "" if re.fullmatch(r"[a-z_][a-z0-9_-]*|[0-9]+", text) else "the name of a user, or its number"


def is_cgroup(text):
    """The same for a cgroup."""
    return "" if re.fullmatch(r"[0-9]+|/?[A-Za-z0-9_.@:-]+(/[A-Za-z0-9_.@:-]+)*", text) else "its path under /sys/fs/cgroup, or the number of a net_cls cgroup"


def is_cidrs(text):
    """The same for addresses with the size of their network."""
    if is_nets(text) or not all("/" in part for part in split_list(text)) or "!" in text:
        return "an address with the size of its network, as ADDRESS/LENGTH"

    return ""


def is_address(text):
    """The same for how a network gets its address."""
    if text in ("dhcp", "none"):
        return ""

    return "dhcp, none, or " + is_cidrs(text) if is_cidrs(text) else ""


def is_own_address(text):
    """The same for an interface, whose address another program may set."""
    return "" if text == "other" or not is_address(text) else "other, " + is_address(text)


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


IGNORE = Field("ignore", "Ignore it", "netconfig leaves it alone: no deploy, save or import has to do with it", choices=YES)
REMOVE = Field("remove", "Remove it", "it goes from the device", choices=YES)

# What can be left alone
IGNORED = ("interface", "tunnel")

KINDS = {
    "interface": Kind("Interfaces", "interface", "interfaces.conf", "NAME", [
        Field("type", "Type", "empty for one that is there, like a card; a bridge, a VLAN or a dummy is made", choices=("bridge", "vlan", "dummy")),
        Field("ports", "Ports", "of a bridge: the interfaces in it, like eth1,eth0.30. They have no address of their own", is_words),
        Field("parent", "On interface", "of a VLAN: the interface its tagged frames are on, like eth0", is_word),
        Field("vlan", "VLAN", "its id", is_vid),
        Field("address", "Address", "as ADDRESS/LENGTH, more with commas; dhcp gets one, none has none; other: another program sets it, it is left alone", is_own_address, needed=True),
        Field("gateway", "Gateway", "the way out, when it is on this network", is_ip),
        Field("dns", "DNS servers", "that the host asks", is_ip),
        Field("mtu", "MTU", "empty for the usual one", is_number(576, 65535)),
        Field("stp", "Spanning tree", "of a bridge: STP, so that a loop does no harm", choices=YES),
        Field("start", "Starts", "no: only by hand, with ifup. yes: when the host starts. Empty: as the host has it", choices=("yes", "no")),
        Field("save", "Saved", "no: it is set up for now only, a save does not write it into the interfaces file. Empty: it does", choices=("no",)),
        IGNORE,
    ]),
    "network": Kind("Networks", "network", "networks.conf", "DEVICE/NAME", [
        Field("vlan", "VLAN", "the VLAN of the bridge it is in", is_vid),
        Field("device", "Interface", "instead of a VLAN: the interface it is on, like eth1", is_word),
        Field("address", "Address", "of the router there, as ADDRESS/LENGTH; dhcp gets one, none has none", is_address, needed=True),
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
        Field("address", "Address", "inside the tunnel, as ADDRESS/LENGTH", is_cidrs),
        Field("endpoint", "Reached at", "its address or name for the others, empty when it has none", is_host),
        Field("port", "Port", "the UDP port it listens on, mostly 51820", is_number(1, 65535)),
        Field("routes", "Networks behind", "that the others reach through it, as ADDRESS/LENGTH", is_nets),
        Field("keepalive", "Keepalive", "seconds; 25 for one behind NAT", is_number(1, 65535)),
        Field("mtu", "MTU", "empty for the usual one", is_number(1280, 9000)),
        Field("interface", "Interface", "its name on the device, when it is not that of the tunnel", is_interface_name),
        Field("key", "Public key", "only of a member that netconfig does not set up, like a phone", is_key),
        Field("via", "Connects to", "only for one with a public key: the devices it has as peers; empty for all", is_words),
        Field("full", "Everything", "a phone sends all of its traffic through the tunnel", choices=YES),
        Field("noroute", "No routes", "no routes are made to it", choices=YES),
        Field("start", "Starts", "on a Linux host. no: only by hand. yes: when the host starts. Empty: as the host has it", choices=("yes", "no")),
        IGNORE,
    ]),
    "zone": Kind("Zones", "zone", "firewall.conf", "zone/NAME", [
        Field("networks", "Networks", "of OpenWrt that are in it, with commas", is_words),
        Field("interfaces", "Interfaces", "that are in it, like eth0 or wg*; on a Linux host * is all that are in no other zone", is_interfaces),
        Field("input", "To the router", "what is not in a rule", choices=POLICIES, needed=True),
        Field("output", "From the router", "what is not in a rule", choices=POLICIES, needed=True),
        Field("forward", "Between its networks", "what is not in a rule", choices=POLICIES, needed=True),
        Field("masq", "NAT", "for the way to the internet", choices=YES),
        Field("mss", "Fit the MSS", "for the internet and tunnels", choices=YES),
    ]),
    "forward": Kind("Forwards", "forward between zones", "firewall.conf", "forward/NAME", [
        Field("from", "From zone", "it may open connections", is_word, needed=True),
        Field("to", "To zone", "", is_word, needed=True),
    ]),
    "rule": Kind("Rules", "rule", "firewall.conf", "rule/NAME", [
        Field("do", "Do", "", choices=POLICIES, needed=True),
        Field("from", "From zone", "any for every zone, router for the device itself", is_words, needed=True),
        Field("to", "To zone", "router for the device itself, any for every zone", is_words, needed=True),
        Field("proto", "Protocol", "empty for tcp,udp; any for all of them", is_protocols),
        Field("port", "Port", "like 443 or 80,443,8000-8010", is_ports),
        Field("service", "Services", "instead of protocol and port: names like @web, or tcp/443,udp/443", is_members(is_services)),
        Field("src", "From address", "a host, a network or a @name; ! before it for all others", is_places),
        Field("dst", "To address", "a host, a network or a @name; ! before it for all others", is_places),
        Field("sport", "From port", "mostly empty", is_ports),
        Field("icmp", "ICMP types", "like echo-request", is_icmp),
        Field("mark", "With the mark", "only packets that have it, like 0x10 or 0x10/0xff; ! before it for all others", is_mark_match),
        Field("family", "IP version", "empty for both", choices=("ipv4", "ipv6")),
        Field("state", "State", "only on a Linux host: invalid is for packets that belong to no connection and open none, new for all but those", choices=("new", "invalid")),
        Field("cast", "Sent to all", "only on a Linux host: what is sent to a group of hosts (multicast), or to all of a network (broadcast)", choices=("multicast", "broadcast")),
        Field("time", "Time", "only then: a name like @worktime, or mon-fri/08:00-17:00; ! before it for all other times. Empty for always", is_time_use),
        Field("cut", "Cut off", "only on a Linux host: connections that are open end too when the time is over. Else it is only for new ones", choices=YES),
        Field("limit", "Limit", "like 1000/sec", is_limit),
        Field("log", "Write to the log", "yes, or the words that stand before each packet there", is_label),
        Field("name", "Name there", "when it is not NAME", is_label),
        Field("off", "Switched off", "it stays there, but does nothing", choices=YES),
    ]),
    "redirect": Kind("Port forwards", "port forward", "firewall.conf", "redirect/NAME", [
        Field("from", "From zone", "mostly wan; on a Linux host router is for what it asks itself", is_word, needed=True),
        Field("proto", "Protocol", "empty for tcp,udp", is_protocols),
        Field("port", "Port", "outside, like 443 or 8000-8010", is_ports),
        Field("service", "Services", "instead of protocol and port: names like @web, or tcp/443,udp/443", is_members(is_services)),
        Field("to", "To zone", "where the host is", is_word),
        Field("host", "Host", "its address inside, or its @name", is_place, needed=True),
        Field("toport", "Port there", "empty for the same", is_ports),
        Field("src", "From address", "only this host or network outside, or a @name", is_places),
        Field("dst", "To address", "only for this address of the router", is_places),
        Field("mark", "With the mark", "only packets that have it, like 0x10 or 0x10/0xff", is_mark_match),
        Field("time", "Time", "only then: a name like @worktime, or mon-fri/08:00-17:00; ! before it for all other times. Empty for always", is_time_use),
        Field("name", "Name there", "when it is not NAME", is_label),
        Field("off", "Switched off", "it stays there, but does nothing", choices=YES),
    ]),
    "nat": Kind("NAT rules", "NAT rule", "firewall.conf", "nat/NAME", [
        Field("do", "Do", "masquerade: the address of the interface it leaves by; snat: that of address=; keep: no NAT", choices=NATS, needed=True),
        Field("to", "To zone", "that the packets leave to", is_word, needed=True),
        Field("address", "New address", "for snat: what the others see it come from", is_ip),
        Field("src", "From address", "a host, a network or a @name; ! before it for all others", is_places),
        Field("dst", "To address", "a host, a network or a @name; ! before it for all others", is_places),
        Field("proto", "Protocol", "empty for all of them", is_protocols),
        Field("port", "Port", "that they go to", is_ports),
        Field("service", "Services", "instead of protocol and port: names like @web, or tcp/443,udp/443", is_members(is_services)),
        Field("toport", "New port", "for snat: the port they come from then, mostly empty", is_ports),
        Field("mark", "With the mark", "only packets that have it, like 0x10 or 0x10/0xff", is_mark_match),
        Field("family", "IP version", "empty for IPv4, or that of the addresses", choices=("ipv4", "ipv6")),
        Field("name", "Name there", "when it is not NAME", is_label),
        Field("off", "Switched off", "it stays there, but does nothing", choices=YES),
    ]),
    "mark": Kind("Marks", "mark", "firewall.conf", "mark/NAME", [
        Field("set", "Set the mark", "a number like 11 or 0x10; 0x10/0xff changes only the bits of 0xff", is_mark, needed=True),
        Field("from", "From zone", "any for every zone, router for what the device sends itself", is_words, needed=True),
        Field("to", "To zone", "empty: before the way is chosen, so that a route can depend on it. With a zone it is after that", is_words),
        Field("proto", "Protocol", "empty for all of them", is_protocols),
        Field("port", "Port", "like 443 or 80,443,8000-8010", is_ports),
        Field("service", "Services", "instead of protocol and port: names like @web, or tcp/443,udp/443", is_members(is_services)),
        Field("src", "From address", "a host, a network or a @name; ! before it for all others", is_places),
        Field("dst", "To address", "a host, a network or a @name; ! before it for all others", is_places),
        Field("sport", "From port", "mostly empty", is_ports),
        Field("mark", "With the mark", "only packets that have this one already", is_mark_match),
        Field("user", "Of the user", "only on a Linux host, from router: what programs of this user send", is_user),
        Field("cgroup", "Of the cgroup", "only on a Linux host, from router: what programs in this cgroup send", is_cgroup),
        Field("family", "IP version", "empty for both", choices=("ipv4", "ipv6")),
        Field("time", "Time", "only then: a name like @worktime, or mon-fri/08:00-17:00; ! before it for all other times. Empty for always", is_time_use),
        Field("name", "Name there", "when it is not NAME", is_label),
        Field("off", "Switched off", "it stays there, but does nothing", choices=YES),
    ]),
    "address": Kind("Addresses", "name for addresses", "addresses.conf", "NAME", [
        Field("is", "Addresses", "hosts, networks and other names like @servers, with commas", is_members(is_nets), needed=True),
    ]),
    "service": Kind("Services", "name for services", "services.conf", "NAME", [
        Field("is", "Services", "like tcp/80,tcp/443,udp/443, icmp/echo-request, esp, and other names like @web", is_members(is_services), needed=True),
    ]),
    "time": Kind("Times", "name for times", "times.conf", "NAME", [
        Field("is", "Times", "like mon-fri/08:00-17:00, sat, 22:00-06:00, and other names like @holidays; the clock is that of the device", is_members(is_times), needed=True),
    ]),
}

INTRO = {
    "interfaces.conf": "The interfaces of Linux hosts: cards, VLANs on them, bridges and others.",
    "networks.conf": "The networks of routers: the address in a VLAN, and what DHCP gives there.",
    "wifi.conf": "The WiFi networks, and the radios of the access points. Passwords are not here,\n# they are kept encrypted.",
    "wireguard.conf": "The members of WireGuard tunnels: devices of switches.conf, and others by their\n# public key. The devices of a tunnel are peers of each other.",
    "addresses.conf": "Names for hosts and networks: @NAME in src=, dst= and host= of the firewall.\n# The name of a device of switches.conf is one too.",
    "services.conf": "Names for services: @NAME in service= of the firewall.",
    "times.conf": "Names for times: @NAME in time= of the firewall. A time over midnight, like\n# fri/22:00-06:00, belongs to the day it begins on.",
    "firewall.conf": "The firewall rules that several devices share. Those of one device are in\n# firewall/DEVICE.conf.\n#\n# Lines stand under a heading [GROUP]. Every device with fw=GROUP in\n# switches.conf gets them, after its own lines. Its own line with the same name\n# takes the place of that of the group.\n#\n# The first rule that fits decides, from the top to the bottom. Of the marks\n# all that fit are set, the last one stays.",
}

# The files of which every device has one of its own, FILE/DEVICE.conf, and what
# that one starts with. Only the firewall has lines for several devices too,
# those are in the file itself
OWN_INTRO = {
    "interfaces.conf": "The interfaces of the Linux host that this file is called after: cards, VLANs\n# on them, bridges and others.",
    "firewall.conf": "The firewall of the device that this file is called after. The first rule that\n# fits decides, from the top to the bottom. Of the marks all that fit are set,\n# the last one stays.\n#\n# The rules of its groups, those of fw= in switches.conf, come after these. They\n# are in firewall.conf.",
}

# How such a file began when all devices were in it
OPENING = {"interfaces.conf": "# The interfaces of Linux hosts", "firewall.conf": "# The firewalls."}

NAME_FILES = {KINDS[kind].file: kind for kind in NAMES}


def place_of(file, device=""):
    """Return the name of the file that has the lines of a device."""
    return f"{file.removesuffix('.conf')}/{device}.conf" if device and file in OWN_INTRO else file


def owner_of(place):
    """Return the file that a place stands for, and the device it is for."""
    directory, slash, name = place.partition("/")
    return (f"{directory}.conf", name.removesuffix(".conf")) if slash else (place, "")


def head_of(place):
    """Return the comment that a new file starts with."""
    file, device = owner_of(place)
    text = f"# {OWN_INTRO[file] if device else INTRO[file]}\n" + ("" if file in NAME_FILES else "#\n# What is on a device and not here is left alone.\n" if file in OWN_INTRO else "# What is on a device and not here is left alone.\n") + "#\n"

    for kind in KINDS.values():
        if kind.file == file:
            text += f"# {kind.name} KEY=VALUE ... DESCRIPTION\n"

            for field in kind.fields:
                values = " (" + ", ".join(field.choices) + ")" if field.choices else ""
                text += f"#     {field.key + '=':<11} {field.label}{': ' if field.help else ''}{field.help}{values}\n"

            text += "#\n" if file in NAME_FILES else "#     remove=yes  it goes from the device, also when netconfig did not make it\n#\n"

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
        """The device it is for, empty for a WiFi network or a group."""
        # This is asked for very often, so it does no more than it has to
        if self.kind == "ssid" or self.kind in NAMES:
            return ""

        if self.kind == "tunnel":
            return self.key.rpartition("/")[2]

        return "" if self.key.startswith("[") else self.key.partition("/")[0]

    @property
    def group(self):
        """The group of rules that it is in, mostly none."""
        return self.key.partition("/")[0][1:-1] if self.key.startswith("[") else ""

    @property
    def place(self):
        """The name of the file that it is in."""
        return place_of(KINDS[self.kind].file, self.device)

    @property
    def front(self):
        """What its name starts with, the same for lines that can be sorted."""
        return self.key[:len(self.key) - len(self.name)]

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

    @property
    def ignored(self):
        """Tell whether netconfig leaves alone what it is about."""
        return self["ignore"] == "yes"

    def write(self):
        """Return the line as it is written."""
        front = f"[{self.group}]/" if self.group else f"{self.device}/" if KINDS[self.kind].file in OWN_INTRO else ""
        words = [f"{self.key.removeprefix(front):<20}"]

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
    first = parts[0]

    # Only the firewall has groups
    if file == "firewall.conf" and first.startswith("[") and first.endswith("]"):
        first = first[1:-1]

    if not all(WORD_RE.match(part) for part in [first] + parts[1:]):
        return None

    if file in NAME_FILES and len(parts) == 1:
        return NAME_FILES[file]

    if file == "interfaces.conf" and len(parts) == 2:
        return "interface"

    if file == "networks.conf" and len(parts) == 2:
        return "network"

    if file == "wifi.conf" and len(parts) <= 2:
        return "ssid" if len(parts) == 1 else "radio"

    if file == "wireguard.conf" and len(parts) == 2:
        return "tunnel"

    if file == "firewall.conf" and len(parts) == 3 and parts[1] in FIREWALL:
        return parts[1]

    return None


def key_of(text, group="", place=""):
    """Return the full name of a line, with the group or device it is for."""
    key = next(iter(text.split()), "")
    file, device = owner_of(place)

    # With the device in front it is good too
    if device and key and not kind_of(file, key):
        return f"{device}/{key}"

    return f"[{group}]/{key}" if group and key else key


def heading(text):
    """Return the group that a line of a file begins, None for another one."""
    match = re.fullmatch(rf"\[({WORD})\]", text.strip())
    return match.group(1) if match else None


def read_line(place, text, where, group=""):
    """Return a line of a file; GROUP is the heading it stands under."""
    short, _, rest = text.strip().partition(" ")
    file, device = owner_of(place)
    key = key_of(short, group, place)
    kind = kind_of(file, key)

    if not kind:
        names = " or ".join(one.name for one in KINDS.values() if one.file == file)
        raise ConfigError(f"{where}: {short!r} is not {names}")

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

    if line.kind == "interface" and (len(line.name) > 15 or line.name == "lo"):
        raise ConfigError(f"{where}: " + ("lo stays as it is" if line.name == "lo" else "the name of an interface has at most 15 letters"))

    if line.kind == "tunnel" and is_interface_name(line["interface"] or line.parts[0]):
        raise ConfigError(f"{where}: the tunnel {line.parts[0]!r}: {is_interface_name(line.parts[0])}, or use interface=")

    if line.kind in NAMES and (line.removed or "!" in line["is"]):
        raise ConfigError(f"{where}: " + ("remove= is for what is on a device" if line.removed else "a ! stands before the @name, where it is used"))

    if line.ignored and (line.removed or line["key"]):
        raise ConfigError(f"{where}: " + ("ignore= or remove=, not both" if line.removed else "ignore= is for the tunnel of a device, with all of its peers"))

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

    if line.kind == "interface":
        check_interface(line, where)

    if line.kind == "network" and not line["vlan"] and not line["device"]:
        raise ConfigError(f"{where}: vlan= is missing, or device=")

    if line.kind == "network" and line["lease"] and line["dhcp"] in ("", "off"):
        raise ConfigError(f"{where}: lease= goes with dhcp=100-249")

    if line.kind == "tunnel" and not line["key"] and not line["address"]:
        raise ConfigError(f"{where}: address= is missing")

    if line.kind == "tunnel" and line["key"] and not line["address"] and not line["routes"]:
        raise ConfigError(f"{where}: address= is missing, or routes=")

    if line.kind == "rule" and line["from"] == line["to"] == ROUTER:
        raise ConfigError(f"{where}: from the router to the router needs no rule")

    if line.kind in FIREWALL:
        check_firewall(line, where)


def check_interface(line, where):
    """Raise an error for what does not go together at an interface."""
    for key, its in (("ports", "bridge"), ("stp", "bridge"), ("parent", "vlan"), ("vlan", "vlan")):
        if line[key] and line["type"] != its:
            raise ConfigError(f"{where}: {key}= goes with type={its}")

    if line["address"] == "other" and set(line.options) - {"address", "remove", "ignore"}:
        raise ConfigError(f"{where}: address=other leaves all of it to another program, so nothing else goes with it")

    if line["save"] and (line["start"] or line["dns"]):
        raise ConfigError(f"{where}: {'start' if line['start'] else 'dns'}= is only written into the interfaces file, so it does not go with save=no")

    if line["type"] == "vlan" and not (line["parent"] and line["vlan"]):
        raise ConfigError(f"{where}: a VLAN needs parent= and vlan=, like parent=eth0 vlan=30")

    if line.name in (line["parent"], *line.list("ports")):
        raise ConfigError(f"{where}: it cannot be made of itself")

    if not line["gateway"]:
        return

    if line["address"] in ("dhcp", "none"):
        raise ConfigError(f"{where}: gateway= goes with an address" + (", DHCP gives its own" if line["address"] == "dhcp" else ""))

    nets = [ipaddress.ip_interface(one).network for one in line.list("address")]
    gateways = [ipaddress.ip_address(one) for one in line.list("gateway")]

    if len({one.version for one in gateways}) < len(gateways):
        raise ConfigError(f"{where}: gateway= is one address, or one of IPv4 and one of IPv6")

    for one in gateways:
        if not one.is_link_local and not any(one in net for net in nets if net.version == one.version):
            raise ConfigError(f"{where}: the gateway {one} is in no network of address=")


def check_firewall(line, where):
    """Raise an error for what does not go together in the firewall."""
    for way in ("from", "to"):
        if len(line.list(way)) > 1 and {ANY, ROUTER} & set(line.list(way)):
            raise ConfigError(f"{where}: {way}= has {ANY} or {ROUTER} alone, or names of zones")

    if line.kind == "zone" and (line.name in (ANY, ROUTER) or not re.fullmatch(r"[A-Za-z0-9_-]+", line.name)):
        raise ConfigError(f"{where}: a zone has letters, digits, _ and - in its name, and is not called {ANY} or {ROUTER}")

    if line.kind == "nat" and line["to"] in (ANY, ROUTER) or line["to"] == ROUTER and line.kind == "redirect":
        raise ConfigError(f"{where}: to= is a zone")

    if line["service"] and any(line[key] for key in ("proto", "port", "icmp", "sport")):
        raise ConfigError(f"{where}: service= has the protocol and the port, so proto=, port=, sport= and icmp= go without it")

    if line["cut"] and not line["time"]:
        raise ConfigError(f"{where}: cut= goes with time=")

    if not line["service"] and (line["port"] or line["sport"] or line["toport"]):
        # Rules and port forwards without a protocol are for tcp and udp
        if set(line.list("proto")) - {"tcp", "udp"} or (line.kind in ("nat", "mark") and not line["proto"]):
            raise ConfigError(f"{where}: only tcp and udp have ports" + ("" if line["proto"] else ", so proto=tcp or proto=tcp,udp is needed"))

    if line.kind == "nat" and (line["do"] == "snat") != bool(line["address"] or line["toport"]):
        raise ConfigError(f"{where}: do=snat needs address= or toport=, and only do=snat has them")

    if len(line.list("address")) > 1 and line.kind == "nat":
        raise ConfigError(f"{where}: address= is one address")

    if line["toport"] and ("," in line["toport"] or "!" in line["toport"]):
        raise ConfigError(f"{where}: toport= is one port, or a range like 8000-8010")

    if line.kind == "mark":
        if line["to"] in (ANY, ROUTER):
            raise ConfigError(f"{where}: to= is a zone, or empty")

        if line["from"] != ROUTER and (line["user"] or line["cgroup"]):
            raise ConfigError(f"{where}: only of what the device sends itself the user and the cgroup are known: from=router")


def can_ignore(name, line):
    """Tell whether a line is about something of a device that can be left alone."""
    return line.kind in IGNORED and line.device == name and not line["key"]
