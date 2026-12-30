"""What the firewalls of all kinds of devices have in common.

The lines of the files are the same for every device. Here is what they mean:
which addresses a name stands for, and which rules are in the way of others.
"""

import dataclasses
import ipaddress
import itertools
import time

from .lines import ANY, ICMPS, ROUTER, check_firewall
from .model import ConfigError
from .ssh import running
from .times import common, zone

# What uci has for every protocol
EVERY = {"all", "any", "*", "0"}


def nets(values):
    """Return addresses and networks in one way of writing, without order."""
    found = set()

    for value in values:
        try:
            found.add(("!" if value.startswith("!") else "") + str(ipaddress.ip_interface(value.lstrip("! ")).network))
        except ValueError:
            found.add(value)

    return found


def protocols(values):
    """Return protocols in one way of writing; none are tcp and udp."""
    found = {value.lower() for value in values}

    if found & EVERY:
        return {"all"}

    if not found or "tcpudp" in found:
        return found - {"tcpudp"} | {"tcp", "udp"}

    return found


def protocols_of(line):
    """Return the protocols that a line of the files is about."""
    # A mark and NAT are for all protocols when none is said
    return {"all"} if line.kind in ("nat", "mark") and not line["proto"] else protocols(line.list("proto"))


def ports(values):
    """Return ports in one way of writing."""
    return {value.replace(":", "-") for value in values}


def port_range(text):
    """Return the first and the last port of a range."""
    first, _, last = text.lstrip("! ").replace(":", "-").partition("-")
    return int(first), int(last or first)


def version(address):
    """Return 4 or 6 for an address or a network, with a ! or without."""
    return ipaddress.ip_interface(address.lstrip("! ")).version


def places(config, line, field):
    """Return the addresses of a field, with those that its names stand for."""
    return config.values(line, field)


def parts(config, line):
    """Return a line once for all services that have the same ports.

    Each has its protocols and ports in the fields for them.
    """
    if not line["service"]:
        return [line]

    ports_of = {}

    for service in config.values(line, "service"):
        proto, _, what = service.partition("/")
        ports_of.setdefault(proto, []).append(what)

    protos_of = {}

    for proto, those in ports_of.items():
        # All of a protocol has each of its ports in it
        protos_of.setdefault(() if "" in those else tuple(those), {}).setdefault(proto in ICMPS, []).append(proto)

    found = []

    for those, protos in protos_of.items():
        for icmp, names in protos.items():
            options = {**line.options, "service": "", "proto": ",".join(names), "icmp" if icmp else "port": ",".join(those)}
            found.append(dataclasses.replace(line, options=options))
            check_firewall(found[-1], f"{line.kind} {line.label}")

    return found


@dataclasses.dataclass
class Fit:
    """The addresses of a line that go together."""

    src: list
    dst: list
    host: str = ""

    # 4, 6, or 0 when the line is for both
    family: int = 0


def fit(config, line):
    """Return the addresses of a line, only those of an IP version they share."""
    fields = {field: places(config, line, field) for field in ("src", "dst", "host") if line[field]}

    if line.kind == "nat" and line["address"]:
        fields["address"] = line.list("address")

    left = {4, 6}

    if line["family"]:
        left = {int(line["family"][-1])}

    if set(line.list("proto")) & {"icmpv6", "ipv6-icmp"} and len(line.list("proto")) == 1:
        left &= {6}

    for values in fields.values():
        left &= {version(value) for value in values}

    if not left:
        raise ConfigError(f"{line.kind} {line.label}: its addresses are not all of the same IP version, so nothing would fit")

    fields = {field: [value for value in values if version(value) in left] for field, values in fields.items()}
    hosts = fields.get("host", [""])

    if len(hosts) > 1 or (hosts[0] and ipaddress.ip_interface(hosts[0]).network.num_addresses > 1):
        raise ConfigError(f"{line.kind} {line.label}: host= is one host, {line['host']} is more than that")

    return Fit(fields.get("src", []), fields.get("dst", []), hosts[0].partition("/")[0], left.pop() if len(left) == 1 else 0)


def apart(ours, theirs):
    """Tell whether no address is in both; not when that is not sure."""
    if not ours or not theirs or any(value.startswith("!") for value in ours + theirs):
        return False

    mine = [ipaddress.ip_interface(value).network for value in ours]
    other = [ipaddress.ip_interface(value).network for value in theirs]
    return not any(one.version == two.version and one.overlaps(two) for one in mine for two in other)


def ports_apart(ours, theirs):
    """The same for ports."""
    if not ours or not theirs or any(value.startswith("!") for value in ours + theirs):
        return False

    return not any(one[0] <= two[1] and two[0] <= one[1] for one in map(port_range, ours) for two in map(port_range, theirs))


def meet(config, one, other):
    """Tell whether a packet may be there that two rules both fit."""
    if not common(config.times(one), config.times(other)):
        return False

    return any(parts_meet(config, mine, its) for mine in parts(config, one) for its in parts(config, other))


def parts_meet(config, one, other):
    """The same for lines without names of services."""
    protos = protocols_of(one), protocols_of(other)

    if "all" not in protos[0] | protos[1] and not protos[0] & protos[1]:
        return False

    if one["family"] and other["family"] and one["family"] != other["family"]:
        return False

    if any(ports_apart(one.list(field), other.list(field)) for field in ("port", "sport")):
        return False

    return not any(apart(places(config, one, field), places(config, other, field)) for field in ("src", "dst"))


def clock_facts(text, now):
    """Return what a device says about its clock: seconds and zone of date."""
    words = text.split()

    if len(words) < 2 or not words[0].isdigit() or len(words[1]) != 5:
        return {}

    minutes = int(words[1][1:3]) * 60 + int(words[1][3:])
    return {"wrong": int(words[0]) - int(now), "zone": -minutes if words[1][0] == "-" else minutes}


def clock_warnings(facts, lines):
    """Return what is odd with the clock of a device, when lines need it."""
    clock = facts.get("clock")

    if not clock or not any(line["time"] and not line["off"] for line in lines):
        return []

    found = []
    here = time.localtime().tm_gmtoff // 60

    if abs(clock["wrong"]) > 120:
        found.append(f"its clock is {running(abs(clock['wrong']))} {'ahead' if clock['wrong'] > 0 else 'behind'}, and time= goes by it")

    if clock["zone"] != here:
        found.append(f"its time zone is {zone(clock['zone'])}, here it is {zone(here)}: time= goes by that of the device")

    return found


def hook(line):
    """Return which packets a rule is about: input, output or forward."""
    return "output" if line["from"] == ROUTER else "input" if line["to"] == ROUTER else "forward"


def for_all(line):
    """Tell whether a rule is for every zone.

    The firewall of OpenWrt looks at those before it looks at the rules of the
    zone that a packet is from, wherever they stand.
    """
    return line["to" if hook(line) == "output" else "from"] == ANY


def spread(config, lines, zones):
    """Return the rules, each with the ways (from, to, words) it is written for.

    A rule for all zones that stands below one of a zone, and says something
    else about the same packets, is written for every zone. So the first rule
    that fits decides on OpenWrt too.
    """
    found = []
    before = []

    for line in lines:
        kind = hook(line)
        own, far = ("to", "from") if kind == "output" else ("from", "to")
        wide = for_all(line)

        def in_the_way(other):
            """Tell whether an earlier rule has to be looked at first."""
            same = ANY in line.list(far) + other.list(far) or set(line.list(far)) & set(other.list(far))
            return hook(other) == kind and other["do"] != line["do"] and same and meet(config, line, other)

        if wide and not line["off"] and any(in_the_way(other) for other in before):
            wide = False
            ways = {own: zones, far: line.list(far)}
        else:
            ways = {way: line.list(way) for way in ("from", "to")}

        if not wide and not line["off"]:
            before.append(line)

        found.append((line, pairs(ways["from"], ways["to"])))

    return found


def pairs(sources, targets):
    """Return every way from a zone to a zone, with words that tell which."""
    several = len(sources) > 1, len(targets) > 1
    found = []

    for source, target in itertools.product(sources, targets):
        words = [name for name, many in zip((source, target), several) if many]
        found.append((source, target, " to ".join(words)))

    return found
