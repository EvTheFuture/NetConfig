"""The firewall of a Linux host, from the files, as a table of nftables.

All of it is in a table of its own, so what others have there stays as it is.
Protocols and types of ICMP are written as numbers: not every host has the
names of all of them.
"""

import ipaddress
import re

from .firewall import fit, hook, parts, port_range, protocols_of
from .lines import ANY, ROUTER, mark_of
from .model import ConfigError
from .times import DAY, clock, pieces, rest

TABLE = "inet netconfig"

PROTOCOLS = {"icmp": 1, "igmp": 2, "ipip": 4, "tcp": 6, "udp": 17, "ipv6": 41, "gre": 47, "esp": 50, "ah": 51, "icmpv6": 58, "ipv6-icmp": 58, "ospf": 89, "vrrp": 112, "l2tp": 115, "sctp": 132, "udplite": 136}

# Types of ICMP as type or (type, code), for IPv4 and for IPv6
ICMP = {
    "echo-reply": (0, 129), "pong": (0, 129), "echo-request": (8, 128), "ping": (8, 128),
    "destination-unreachable": (3, 1), "network-unreachable": ((3, 0), None), "host-unreachable": ((3, 1), None),
    "protocol-unreachable": ((3, 2), None), "port-unreachable": ((3, 3), (1, 4)), "fragmentation-needed": ((3, 4), None),
    "communication-prohibited": ((3, 13), (1, 1)), "no-route": (None, (1, 0)), "address-unreachable": (None, (1, 3)),
    "redirect": (5, 137), "router-advertisement": (9, 134), "router-solicitation": (10, 133),
    "time-exceeded": (11, 3), "ttl-exceeded": (11, 3), "parameter-problem": (12, 4),
    "bad-header": (None, (4, 0)), "unknown-header-type": (None, (4, 1)), "unknown-option": (None, (4, 2)),
    "timestamp-request": (13, None), "timestamp-reply": (14, None), "packet-too-big": (None, 2),
    "multicast-listener-query": (None, 130), "multicast-listener-report": (None, 131), "multicast-listener-done": (None, 132),
    "neighbour-solicitation": (None, 135), "neighbor-solicitation": (None, 135),
    "neighbour-advertisement": (None, 136), "neighbor-advertisement": (None, 136),
}

# Without these IPv6 does not work: neighbours, routers, and who listens
NEEDED_ICMP6 = "130-136, 143"

WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")

UNITS = {"s": "second", "m": "minute", "h": "hour", "d": "day"}

HOOKS = {
    "input": "type filter hook input priority filter; policy accept;",
    "forward": "type filter hook forward priority filter; policy accept;",
    "output": "type filter hook output priority filter; policy accept;",
    "mark_prerouting": "type filter hook prerouting priority mangle; policy accept;",
    "mark_forward": "type filter hook forward priority mangle; policy accept;",
    "mark_output": "type route hook output priority mangle; policy accept;",
    "dstnat": "type nat hook prerouting priority dstnat; policy accept;",
    "dstnat_output": "type nat hook output priority -100; policy accept;",
    "srcnat": "type nat hook postrouting priority srcnat; policy accept;",
}


def quoted(text):
    """Return a text for nft, which has no way to write a quote in one."""
    return '"' + text.replace('"', "'").replace("\\", "/") + '"'


def one_of(values):
    """Return a value, or a set of them."""
    return str(values[0]) if len(values) == 1 else "{ " + ", ".join(map(str, values)) + " }"


def covers(pattern, name):
    """Tell whether a pattern has all the interfaces of another one."""
    return pattern.endswith("*") and name.startswith(pattern[:-1]) and pattern != name


class Zones:
    """Which interfaces are in which zone."""

    def __init__(self, lines):
        self.lines = {line.name: line for line in lines}
        self.names = list(self.lines)
        self.interfaces = {}

        for line in lines:
            for name in line.list("interfaces"):
                if name in self.interfaces:
                    raise ConfigError(f"zone {line.name}: {name} is in the zone {self.interfaces[name]} already")

                self.interfaces[name] = line.name

    def zone_of(self, interface):
        """Return the zone of an interface, the longest pattern counts."""
        fits = [name for name in self.interfaces if name == interface or covers(name, interface)]
        return self.interfaces[max(fits, key=lambda name: (not name.endswith("*"), len(name)))] if fits else ""

    def match(self, way, zones):
        """Return what fits the packets of zones, each a condition of its own.

        WAY is iifname or oifname.
        """
        plain = []
        found = []

        for name, zone in self.interfaces.items():
            if zone not in zones:
                continue

            # What is in another zone by a longer name is not in this one
            others = [other for other, its in self.interfaces.items() if its not in zones and covers(name, other)]

            if not name.endswith("*"):
                plain.append(quoted(name))
                continue

            words = [] if name == "*" else [f"{way} {quoted(name)}"]
            words += [f"{way} != {quoted(other)}" for other in others]
            found.append(" ".join(words))

        return ([f"{way} {one_of(plain)}"] if plain else []) + found


def networks(values):
    """Return networks for a set: none twice, and none inside of another."""
    nets = [ipaddress.ip_interface(value).network for value in values]
    found = []

    for version in (4, 6):
        found += ipaddress.collapse_addresses(net for net in nets if net.version == version)

    return [str(net.network_address) if net.num_addresses == 1 else str(net) for net in found]


def addresses(way, values, version):
    """Return the condition for the addresses of one IP version."""
    mine = [value for value in values if ipaddress.ip_interface(value.lstrip("! ")).version == version]
    words = []

    for no in (False, True):
        some = networks([value.lstrip("! ") for value in mine if value.startswith("!") == no])

        if some:
            words.append(f"{'ip' if version == 4 else 'ip6'} {way} {'!= ' if no else ''}{one_of(some)}")

    return " ".join(words)


def port_words(way, values):
    """Return the condition for ports."""
    words = []

    for no in (False, True):
        ranges = sorted(port_range(value) for value in values if value.startswith("!") == no)
        joined = []

        for first, last in ranges:
            if joined and first <= joined[-1][1] + 1:
                joined[-1][1] = max(last, joined[-1][1])
            else:
                joined.append([first, last])

        if joined:
            words.append(f"th {way} {'!= ' if no else ''}{one_of([str(first) if first == last else f'{first}-{last}' for first, last in joined])}")

    return " ".join(words)


def mark_match(text):
    """Return the condition for a mark."""
    if not text:
        return ""

    mark, mask = mark_of(text)
    masked = "" if mask == 0xFFFFFFFF else f" & {mask:#x}"
    return f"meta mark{masked} {'!=' if text.startswith('!') else '=='} {mark:#x}"


def mark_set(text):
    """Return the statement that sets a mark, or the bits of its mask."""
    mark, mask = mark_of(text)
    left = 0xFFFFFFFF & ~(mask | mark)
    return f"meta mark set meta mark & {left:#x} | {mark:#x}" if left else f"meta mark set {mark:#x}"


def time_words(spans, shift):
    """Return the conditions for a time, each of its pieces has its own.

    The hours are those of the time zone that nft runs in: it turns them into
    UTC when it loads them. The days are those of the kernel, which may begin
    SHIFT minutes after midnight.
    """
    found = []

    for days, start, end in pieces(spans, shift):
        words = [f"meta day {one_of([quoted(WEEKDAYS[day]) for day in days])}"] if days else []

        # The last second still counts for nft
        if (start, end) != (0, DAY):
            words.append(f'meta hour "{clock(start)}:00"-"{clock((end - 1) % DAY)}:59"')

        found.append(" ".join(words))

    return found


def protocol_words(line, version):
    """Return the conditions for the protocols of one IP version, or both."""
    protos = protocols_of(line)

    if "all" in protos:
        return [""]

    numbers = set()
    found = []

    for proto in protos:
        if proto not in PROTOCOLS and not proto.isdigit():
            raise ConfigError(f"{line.kind} {line.label}: the protocol {proto} is not known, its number would do")

        # ICMP is another one in IPv6, a rule for both has both
        both = ({1} if version != 6 else set()) | ({58} if version != 4 else set())
        numbers |= both if proto == "icmp" else {PROTOCOLS.get(proto) or int(proto)}

    if version == 4:
        numbers.discard(58)

    ports = " ".join(filter(None, [port_words("sport", line.list("sport")), port_words("dport", line.list("port"))]))

    if line["icmp"]:
        for number, place, word in ((1, 0, "icmp"), (58, 1, "icmpv6")):
            if number in numbers:
                found += icmp_words(line, place, word)
                numbers.discard(number)

    if numbers:
        found.append(f"meta l4proto {one_of(sorted(numbers))}" + (f" {ports}" if ports else ""))

    return found


def icmp_words(line, place, word):
    """Return the conditions for the types of ICMP."""
    kinds = []

    for name in line.list("icmp"):
        kind, _, code = name.partition("/")

        if kind.isdigit() and (not code or code.isdigit()):
            kinds.append((int(kind), int(code)) if code else int(kind))
        elif name in ICMP:
            kinds.append(ICMP[name][place])
        else:
            raise ConfigError(f"{line.kind} {line.label}: the ICMP type {name} is not known, its number would do, like 3/4 for type and code")

    whole = sorted({kind for kind in kinds if isinstance(kind, int)})
    found = [f"{word} type {one_of(whole)}"] if whole else []
    return found + [f"{word} type {kind[0]} {word} code {kind[1]}" for kind in kinds if isinstance(kind, tuple)]


class Table:
    """The table for one host."""

    def __init__(self, config, lines, shift=0):
        """LINES has the lines of the host by kind, without those to remove.

        SHIFT is how many minutes after midnight the days of its kernel begin.
        """
        self.config = config
        self.shift = shift
        self.lines = lines
        self.zones = Zones(lines["zone"])
        self.chains = {name: [] for name in HOOKS}

    def zones_there(self, line):
        """Raise an error when a zone of a line is not there."""
        for way in ("from", "to"):
            for name in line.list(way):
                if name not in self.zones.names + [ANY, ROUTER]:
                    raise ConfigError(f"{line.kind} {line.label}: there is no zone {name}")

    def some(self, names):
        """Return the zones that names stand for."""
        return self.zones.names if names == [ANY] else [name for name in names if name != ROUTER]

    def conditions(self, line, family=0, spans=None):
        """Return what a packet has to be for a line, in one or more ways.

        SPANS is another time than that of the line.
        """
        words = []

        for part in parts(self.config, line):
            found = fit(self.config, part)
            versions = [found.family or family] if found.family or family else [4, 6] if found.src or found.dst else [0]

            for version in versions:
                where = [addresses("saddr", found.src, version), addresses("daddr", found.dst, version)] if version else []

                # Without an address the version has to be said
                if version and not any(where):
                    where = [f"meta nfproto ipv{version}"]

                words += [" ".join(filter(None, [*where, proto, mark_match(line["mark"])])) for proto in protocol_words(part, version)]

        if line["state"] or line["cast"]:
            # Open connections are let through before, so new are all that are
            # not invalid. Those that a cut= sends here again count as new
            state = {"new": "ct state != invalid", "invalid": "ct state invalid"}.get(line["state"], "")
            more = " ".join(filter(None, [state, f"meta pkttype {line['cast']}" if line["cast"] else ""]))
            words = [" ".join(filter(None, [more, word])) for word in words]

        times = time_words(self.config.times(line) if spans is None else spans, self.shift)
        return found, [" ".join(filter(None, [word, when])) for word in words for when in times]

    @staticmethod
    def comment(line):
        """Return what tells which line a rule is from."""
        return f"comment {quoted(f'{line.kind}/{line.name}'[:120])}"

    def add(self, chain, ways, words, action, line=None, limit=""):
        """Add a rule for each way and each condition."""
        for way in ways:
            for word in words:
                self.chains.setdefault(chain, []).append(" ".join(filter(None, [way, word, limit, "counter", action, self.comment(line) if line else ""])))

    def action(self, chain, do, ways=("",), line=None, words=("",), extra="", limit=""):
        """Add what is done with packets; to reject is another word for TCP."""
        action = {"accept": "accept", "drop": "drop", "reject": "jump refuse"}[do]
        self.add(chain, ways, words, " ".join(filter(None, [extra, action])), line, limit)

    def make(self):
        """Return the table as nft reads it."""
        for line in self.lines["rule"] + self.lines["redirect"] + self.lines["nat"] + self.lines["mark"] + self.lines["forward"]:
            self.zones_there(line)

        self.filter_chains()
        self.mark_chains()
        self.nat_chains()
        text = [f"table {TABLE}", f"delete table {TABLE}", "", f"table {TABLE} {{"]
        text += ["    chain refuse {", "        meta l4proto 6 reject with tcp reset", "        reject", "    }"]

        # A chain has to be there before another one jumps to it
        for name in [name for name in self.chains if name not in HOOKS] + list(HOOKS):
            rules = self.chains[name]

            if rules:
                text += ["", f"    chain {name} {{"] + ([f"        {HOOKS[name]}"] if name in HOOKS else []) + [f"        {rule}" for rule in rules] + ["    }"]

        return "\n".join([*text, "}"]) + "\n"

    def filter_chains(self):
        """What may pass."""
        if not self.zones.names:
            return

        start = ["ct state established,related counter accept"]
        self.chains["input"] = ['iifname "lo" counter accept', *start, f"icmpv6 type {{ {NEEDED_ICMP6} }} counter accept"]
        self.chains["output"] = ['oifname "lo" counter accept', *start, f"icmpv6 type {{ {NEEDED_ICMP6} }} counter accept"]
        self.chains["forward"] = list(start)

        for name in self.zones.names:
            self.zone_chains(name)

            for chain, way in (("input", "iifname"), ("forward", "iifname"), ("output", "oifname")):
                self.chains[chain] += [f"{way} jump {chain}_{name}".strip() for way in self.zones.match(way, [name])]

        for line in self.lines["rule"]:
            if line["cut"] and not line["off"]:
                self.cut(line)

    def cut(self, line):
        """Let open connections of a rule be looked at anew out of its time.

        What does that is before the rule that accepts all that is open. For
        them it is as if they were new: the first rule that fits decides.
        """
        chain = hook(line)
        accepts = "ct state established,related counter accept"
        again = f"again_{chain}"
        rules = self.chains[chain]
        place = rules.index(accepts)

        if again not in self.chains:
            self.chains[again] = rules[place + 1:]

        spans = self.config.times(line)
        words = self.conditions(line, spans=rest(spans) if line["do"] == "accept" else spans)[1]
        own, far = ("to", "from") if chain == "output" else ("from", "to")
        ways = self.zones.match("oifname" if chain == "output" else "iifname", self.some(line.list(own)))

        if chain == "forward" and line[far] != ANY:
            ways = [f"{way} {out}".strip() for way in ways for out in self.zones.match("oifname", self.some(line.list(far)))]

        # Only what the one who opened it sends: without that it ends
        rules[place:place] = [" ".join(filter(None, [way, "ct state established ct direction original", word, "counter goto", again, self.comment(line)])) for way in ways for word in words]

    def zone_chains(self, name):
        """The rules for one zone, those for all zones are in every one."""
        zone = self.zones.lines[name]

        for chain in ("input", "forward", "output"):
            self.chains[f"{chain}_{name}"] = []

        for line in self.lines["rule"]:
            if line["off"]:
                continue

            out = line["from"] == ROUTER
            chain = hook(line)
            own, far = (line.list("to"), []) if out else (line.list("from"), line.list("to"))

            if name not in self.some(own):
                continue

            # To any zone is wherever it goes, also where no zone is
            ways = self.zones.match("oifname", self.some(far)) if chain == "forward" and far != [ANY] else [""]
            limit = f"limit rate {self.limit(line['limit'])}" if line["limit"] else ""
            log = f"log prefix {quoted(self.log_words(line))}" if line["log"] else ""
            self.action(f"{chain}_{name}", line["do"], ways, line, self.conditions(line)[1], log, limit)

        for line in self.lines["forward"]:
            if line["from"] == name:
                self.action(f"forward_{name}", "accept", self.zones.match("oifname", [line["to"]]), line)

        if any(name in self.some(line.list("from")) and not line["off"] for line in self.lines["redirect"]):
            for chain in ("input", "forward"):
                self.chains[f"{chain}_{name}"].append("ct status dnat counter accept")

        # Between two interfaces of a zone its policy holds. To another zone
        # nothing goes that no line lets through
        self.action(f"forward_{name}", zone["forward"], self.zones.match("oifname", [name]))
        others = [other for other in self.zones.names if other != name]
        self.action(f"forward_{name}", "drop" if zone["forward"] == "drop" else "reject", self.zones.match("oifname", others) if others else [])
        self.action(f"input_{name}", zone["input"])
        self.action(f"output_{name}", zone["output"])

    @staticmethod
    def limit(text):
        """Return a rate as nft has it."""
        count, _, unit = text.partition("/")
        return f"{count}/{UNITS[unit[0]]}"

    @staticmethod
    def log_words(line):
        """Return what stands before each packet in the log."""
        return f"{line.label}: " if line["log"] == "yes" else line["log"]

    def mark_chains(self):
        """The marks, and the size of the packets that fit a tunnel."""
        for line in self.lines["mark"]:
            if line["off"]:
                continue

            words = self.conditions(line)[1]
            action = mark_set(line["set"])
            ways_out = self.zones.match("oifname", line.list("to")) if line["to"] else [""]

            if line["from"] == ROUTER:
                who = self.sender(line)
                self.add("mark_output", ways_out, [" ".join(filter(None, [who, word])) for word in words], action, line)
                continue

            ways = [" ".join(filter(None, [way, out])) for way in self.zones.match("iifname", self.some(line.list("from"))) for out in ways_out]
            self.add("mark_forward" if line["to"] else "mark_prerouting", ways, words, action, line)

        for name, zone in self.zones.lines.items():
            if zone["mss"]:
                for way in ("iifname", "oifname"):
                    self.add("mark_forward", self.zones.match(way, [name]), ["tcp flags & (fin | syn | rst) == syn"], "tcp option maxseg size set rt mtu")

    @staticmethod
    def sender(line):
        """Return the condition for who on the host sends it."""
        words = []

        if line["user"]:
            words.append(f"meta skuid {line['user'] if line['user'].isdigit() else quoted(line['user'])}")

        if line["cgroup"].isdigit():
            words.append(f"meta cgroup {line['cgroup']}")
        elif line["cgroup"]:
            path = line["cgroup"].strip("/")
            words.append(f"socket cgroupv2 level {path.count('/') + 1} {quoted(path)}")

        return " ".join(words)

    def nat_chains(self):
        """The port forwards, the NAT rules, and what hides behind the host."""
        for line in self.lines["redirect"]:
            if not line["off"]:
                self.redirect(line)

        for line in self.lines["nat"]:
            if line["off"]:
                continue

            new = f"{'ip6' if ':' in line['address'] else 'ip'} to {self.with_port(line['address'], line['toport'])}" if line["address"] else ""
            action = {"keep": "accept", "masquerade": "masquerade", "snat": f"snat {new}" if new else f"masquerade to :{line['toport']}"}[line["do"]]
            self.add("srcnat", self.zones.match("oifname", [line["to"]]), self.conditions(line, 4)[1], action, line)

        for name, zone in self.zones.lines.items():
            if zone["masq"]:
                self.add("srcnat", self.zones.match("oifname", [name]), ["meta nfproto ipv4"], "masquerade")

    @staticmethod
    def with_port(address, port):
        """Return an address with a port, when there is one."""
        return (f"[{address}]:{port}" if ":" in address else f"{address}:{port}") if port else address

    def redirect(self, line):
        """One port forward."""
        found, words = self.conditions(line)
        chain, ways = "dstnat_output", [""]

        if line["from"] != ROUTER:
            chain, ways = "dstnat", self.zones.match("iifname", self.some([line["from"]]))

            # Only what is for the host itself, not all that passes it
            words = words if found.dst else [f"{word} fib daddr type local".strip() for word in words]

        action = f"dnat {'ip6' if ':' in found.host else 'ip'} to {self.with_port(found.host, line['toport'])}"
        self.add(chain, ways, words, action, line)


def chains_that_drop(text):
    """Return the tables of others that may stop packets, from a rule set."""
    found = []
    table = chain = ""
    rules = {}

    for row in text.splitlines():
        words = row.split()

        if words[:1] == ["table"] and row.endswith("{"):
            table = " ".join(words[1:3])
        elif words[:1] == ["chain"] and row.endswith("{"):
            chain = words[1]
            rules[table, chain] = {"hook": "", "drops": False, "to": set()}
        elif chain and (table, chain) in rules:
            about = rules[table, chain]
            hook = re.search(r"type filter hook (input|forward|output) .*?(policy (\w+))?;?$", row.strip())

            if hook:
                about["hook"] = hook.group(1)

            about["drops"] = about["drops"] or bool(re.search(r"\b(drop|reject)\b", re.sub(r'"[^"]*"', "", row)))
            about["to"] |= set(re.findall(r"\b(?:jump|goto) (\S+)", re.sub(r'"[^"]*"', "", row)))

    def drops(table, chain, seen):
        """Tell whether a chain, or one it goes to, stops packets."""
        about = rules.get((table, chain))

        if not about or chain in seen:
            return False

        return about["drops"] or any(drops(table, other, seen | {chain}) for other in about["to"])

    for (table, chain), about in rules.items():
        if table != TABLE and about["hook"] and drops(table, chain, set()):
            found.append(f"{table} ({about['hook']})")

    return found
