"""The rules of iptables on a Linux host, as lines of the files.

They are read as iptables-save prints them, so it does not matter which script
or program made them. What iptables says by interface, the files say by zone:
every name of an interface in the rules becomes a zone, and one more has all
other interfaces. Chains are followed, so that each line stands for itself.

What the files have no words for is not taken, and named.
"""

import dataclasses
import difflib
import ipaddress
import itertools
import re
import shlex

from .firewall import port_range
from .lines import ANY, KINDS, OPTION_RE, ROUTER, is_interfaces, is_limit, mark_of
from .nft import ICMP, PROTOCOLS

FAMILIES = ("4", "6")

# The chains that these programs keep up to date themselves
PROGRAMS = {
    "Docker": r"DOCKER.*", "libvirt": r"LIBVIRT_.*", "Kubernetes": r"(KUBE|CNI|FLANNEL|cali|CILIUM).*",
    "Podman": r"NETAVARK.*", "fail2ban": r"(f2b|fail2ban)-.*", "sshguard": r"sshguard", "Tailscale": r"ts-.*",
}

# The tables of nftables that belong to iptables
TABLES = ("filter", "nat", "mangle", "raw", "security")

HOOKS = {"INPUT": "in", "FORWARD": "fwd", "OUTPUT": "out"}

STATES = {"NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"}
OPEN = {"ESTABLISHED", "RELATED"}

# What a rule may be called after, by its port
SERVICES = {
    "20-21": "ftp", "21": "ftp", "22": "ssh", "25": "smtp", "53": "dns", "67": "dhcp", "67-68": "dhcp", "68": "dhcp-client", "69": "tftp", "80": "http", "80,443": "web",
    "111": "rpc", "123": "ntp", "137": "netbios", "137-138": "netbios", "143": "imap", "161": "snmp", "443": "https", "445": "smb", "514": "syslog", "546": "dhcpv6-client", "547": "dhcpv6",
    "631": "ipp", "993": "imaps", "1194": "openvpn", "1900": "ssdp", "2049": "nfs", "3306": "mysql", "3389": "rdp", "5353": "mdns", "5432": "postgres", "51820": "wireguard",
}

# The fields that go together when only one of them is different, all of the
# others have one value or are the same
SETS = ("from", "to", "src", "dst", "port", "proto", "icmp")

# What lines of each kind can say
FIELDS = {
    "rule": {"from", "to", "src", "nsrc", "dst", "ndst", "proto", "port", "nport", "sport", "nsport", "icmp", "mark", "state", "cast", "limit", "log"},
    "redirect": {"from", "src", "nsrc", "dst", "ndst", "proto", "port", "nport", "mark", "local"},
    "nat": {"to", "src", "nsrc", "dst", "ndst", "proto", "port", "nport", "mark"},
    "mark": {"from", "to", "src", "nsrc", "dst", "ndst", "proto", "port", "nport", "sport", "nsport", "mark", "user", "cgroup"},
}

ICMP_NAMES = {
    4: {0: "echo-reply", 3: "destination-unreachable", 5: "redirect", 8: "echo-request", 9: "router-advertisement", 10: "router-solicitation", 11: "time-exceeded", 12: "parameter-problem"},
    6: {1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 4: "parameter-problem", 128: "echo-request", 129: "echo-reply"},
}


class Odd(Exception):
    """A rule has something that the files cannot say."""


@dataclasses.dataclass
class Rule:
    """One rule of iptables, or what is left of some when chains are followed.

    WHEN has what a packet has to be, by the fields of the files. Interfaces
    are lists of (True for all but these, name) until the zones are known.
    """

    when: dict
    target: str
    extra: dict
    text: str
    words: str = ""


def tokens(row):
    """Return the parts of a rule as (option, not, values)."""
    found = []
    no = False

    for word in shlex.split(row):
        if word == "!":
            no = True
        elif re.match(r"--?[A-Za-z]", word):
            found.append((word, no, []))
            no = False
        elif found:
            found[-1][2].append(word)

    return found


def port_list(text):
    """Return ports as the files have them; those of iptables begin at 0."""
    found = []

    for part in text.split(","):
        first, _, last = part.partition(":")
        low, high = max(int(first or 0), 1), int(last or (65535 if ":" in part else first))

        if high < low:
            raise Odd("the port 0")

        found.append(str(low) if low == high else f"{low}-{high}")

    return frozenset(found)


def net_list(text):
    """Return addresses as the files have them."""
    found = []

    for part in text.split(","):
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError as error:
            raise Odd(f"the address {part}") from error

        found.append(str(net.network_address) if net.num_addresses == 1 else str(net))

    return frozenset(found)


def icmp_type(text, family):
    """Return a type of ICMP as the files have it, None for every type."""
    if text in ("any", "255", "255/255"):
        return None

    if text in ICMP:
        return frozenset([text])

    kind, _, code = text.partition("/")

    if not kind.isdigit() or code and not code.isdigit():
        raise Odd(f"the ICMP type {text}")

    return frozenset([text if code else ICMP_NAMES[family].get(int(kind), kind)])


def narrower(one, other):
    """Return the addresses that are in both of two sets."""
    nets = [[ipaddress.ip_network(value) for value in values] for values in (one, other)]
    found = {min(pair, key=lambda net: net.num_addresses) for pair in itertools.product(*nets) if pair[0].overlaps(pair[1])}
    return net_list(",".join(map(str, found))) if found else frozenset()


def shared_ports(one, other):
    """Return the ports that are in both of two sets."""
    both = [(max(a[0], b[0]), min(a[1], b[1])) for a in map(port_range, one) for b in map(port_range, other)]
    return frozenset(str(low) if low == high else f"{low}-{high}" for low, high in both if low <= high)


def both(one, other):
    """Return what a packet has to be that fits two rules, None when none does."""
    found = dict(one)

    for field, value in other.items():
        mine = found.get(field)

        if mine is None or mine == value:
            found[field] = value
        elif field in ("ins", "outs"):
            found[field] = mine + value
        elif field in ("nsrc", "ndst", "nport", "nsport"):
            found[field] = mine | value
        elif field in ("src", "dst"):
            found[field] = narrower(mine, value)
        elif field in ("port", "sport"):
            found[field] = shared_ports(mine, value)
        elif field in ("proto", "icmp", "states"):
            found[field] = mine & value
        else:
            raise Odd(f"{field} twice")

        if not found[field]:
            return None

    return found


class Reader:
    """The rules of one IP version, as iptables-save prints them."""

    def __init__(self, text, family):
        self.family = family
        self.policy = {}
        self.chains = {}

        # Whether the host said what it has. Without that nothing is known, and
        # that must not look like a host that lets everything through
        self.failed = any(row.startswith("# netconfig: failed") or "filter' is incompatible" in row for row in text.splitlines())
        self.odd = []

        # The programs whose chains are left alone, by where a rule goes there
        self.programs = {}
        table = ""

        for row in text.splitlines():
            if row.startswith("*"):
                table = row[1:].strip()
            elif row.startswith(":"):
                name, policy = row[1:].split()[:2]
                self.chains[table, name] = []
                self.policy[table, name] = policy
            elif row.startswith("-A "):
                name, _, rest = row[3:].partition(" ")
                self.chains.setdefault((table, name), []).append(rest)

        # An answer without any tables: nobody has used this iptables since the start
        self.answered = any(row == "# netconfig: read" for row in text.splitlines())

    @property
    def known(self):
        """Tell whether it is sure what happens at the end of its chains."""
        return not self.failed and bool(self.chains)

    def __bool__(self):
        """Tell whether somebody made anything there."""
        return any(self.chains.values()) or "DROP" in self.policy.values()

    def leave(self, table, chain, row, why):
        """Name a rule that is not taken."""
        self.odd.append(f"{'iptables' if self.family == 4 else 'ip6tables'} -t {table} -A {chain} {row}: {why}")

    def rule(self, row):
        """Return a rule as it is, with what it needs a packet to be."""
        when, extra, target, words = {}, {}, "", ""

        for option, no, values in tokens(row):
            value = values[0] if values else ""

            if option in ("-m", "--match"):
                continue

            if option in ("-j", "-g"):
                target = value
                extra["goto"] = option == "-g"
            elif option == "--comment":
                words = value
            elif target:
                extra[option] = value
            else:
                again = both(when, self.condition(option, no, values))

                if again is None:
                    raise Odd("it fits nothing")

                when = again

        return Rule(when, target, extra, row, words)

    def condition(self, option, no, values):
        """Return the field for one option."""
        value = values[0] if values else ""

        if option in ("-i", "-o"):
            return {"ins" if option == "-i" else "outs": ((no, value),)}

        if option in ("-s", "-d"):
            side = "src" if option == "-s" else "dst"
            return {("n" if no else "") + side: net_list(value)}

        if option in ("--dport", "--dports", "--sport", "--sports"):
            side = "port" if option.startswith("--d") else "sport"
            return {("n" if no else "") + side: port_list(value)}

        if option in ("--state", "--ctstate"):
            states = set(value.split(","))

            if states - STATES:
                raise Odd(f"{option} {value}")

            return {"states": frozenset(STATES - states if no else states)}

        if option == "--mark":
            mark, mask = mark_of(value)
            return {"mark": ("!" if no else "") + f"{mark:#x}" + (f"/{mask:#x}" if mask != 0xFFFFFFFF else "")}

        if no:
            raise Odd(f"! {option}")

        if option == "-p":
            proto = {"ipv6-icmp": "icmpv6"}.get(value, value)

            if proto == "all":
                return {}

            if proto not in PROTOCOLS and not proto.isdigit():
                raise Odd(f"the protocol {proto}")

            return {"proto": frozenset([proto])}

        if option in ("--icmp-type", "--icmpv6-type"):
            kind = icmp_type(value, self.family)
            return {"icmp": kind} if kind else {}

        if option == "--pkt-type" and value in ("multicast", "broadcast"):
            return {"cast": value}

        if option == "--limit" and not is_limit(value):
            return {"limit": value}

        if option == "--limit-burst":
            return {"burst": value}

        if option == "--uid-owner" and value.isdigit():
            return {"user": value}

        if option in ("--cgroup", "--path"):
            return {"cgroup": value.strip("/") if option == "--path" else str(int(value, 0))}

        if option == "--dst-type" and value == "LOCAL":
            return {"local": "yes"}

        if option == "--tcp-flags":
            return {"flags": " ".join(values)}

        raise Odd(f"{option} {' '.join(values)}".strip())

    def program(self, name):
        """Return the program that a chain belongs to, empty for none."""
        return next((program for program, pattern in PROGRAMS.items() if re.fullmatch(pattern, name)), "")

    def walk(self, table, chain, when=None, way=()):
        """Return the rules of a chain in their order, with those it goes to."""
        found = []

        for row in self.chains.get((table, chain), []):
            try:
                rule = self.rule(row)
                alone = not rule.when
                rule.when = both(when or {}, rule.when)
            except (Odd, ValueError) as error:
                program = next((self.program(one) for option, _, values in tokens(row) if option in ("-j", "-g") for one in values), "")

                if not program:
                    self.leave(table, chain, row, f"there are no words for {error}" if isinstance(error, Odd) else "it cannot be read")

                continue

            # Without a target a rule only counts
            if rule.when is None or not rule.target:
                continue

            if rule.target == "RETURN" and alone:
                break

            if rule.target == "RETURN" and not way and chain in HOOKS:
                rule.target = self.policy.get((table, chain), "ACCEPT")
                found.append(rule)
                continue

            if rule.target == "RETURN" or rule.extra["goto"]:
                self.leave(table, chain, row, "what it skips cannot be said, so the rest of this chain is not taken")
                break

            if self.program(rule.target):
                self.programs.setdefault(self.program(rule.target), set()).add(f"{table} {way[0] if way else chain}")
            elif (table, rule.target) in self.chains:
                if rule.target not in (*way, chain):
                    found += self.walk(table, rule.target, rule.when, (*way, chain))
            else:
                found.append(rule)

                if alone and rule.target in ("ACCEPT", "DROP", "REJECT"):
                    break

        return found


class Zones:
    """A zone for each name of an interface in the rules, and one for the rest."""

    def __init__(self, names):
        self.interfaces = {}

        for name in sorted(names, key=self.by_name):
            its = name[:-1] + "*" if name.endswith("+") else name

            if name in ("lo", "+") or is_interfaces(its):
                continue

            base = re.sub(r"[^A-Za-z0-9_-]", "_", its.rstrip("*")).strip("_-") or "zone"
            self.interfaces[self.free(base + ("-all" if name.endswith("+") and base in names else ""))] = its

        self.rest = self.free("other")
        self.interfaces[self.rest] = "*"

    @staticmethod
    def by_name(name):
        """Return what sorts names of interfaces: eth2 before eth10, eth+ last."""
        return [(part == "+", not part.isdigit(), int(part) if part.isdigit() else 0, part) for part in re.findall(r"\d+|\+|[^\d+]+", name)]

    def free(self, base):
        """Return a name for a zone that is not used yet."""
        base = f"zone-{base}" if base in (ANY, ROUTER) else base
        return next(name for name in itertools.chain([base], (f"{base}-{number}" for number in itertools.count(2))) if name not in self.interfaces)

    def of(self, way):
        """Return the zones that fit, and whether lo does."""
        zones, own = set(self.interfaces), True

        for no, name in way:
            begin = name[:-1] if name.endswith("+") else None

            if name != "lo" and name != "+" and is_interfaces((begin + "*") if begin is not None else name):
                raise Odd(f"the interface {name}: a + stands for anything only as the last letter, so no interface has a name like that")

            fits = {zone for zone, its in self.interfaces.items() if (its.startswith(begin) if begin is not None else its == name)}

            # What has no name of its own only a + alone has
            fits = set(self.interfaces) if name == "+" else fits - ({self.rest} if begin != "" else set())
            lo = "lo".startswith(begin) if begin is not None else name == "lo"
            zones = zones - fits if no else zones & fits
            own = own and lo != no

        return zones, own

    def words(self, zones):
        """Return zones for from= or to=, in their order."""
        return ANY if zones == set(self.interfaces) else ",".join(name for name in self.interfaces if name in zones)


# How iptables says what a kind of line has no field for
OPTIONS = {
    "user": "--uid-owner", "cgroup": "--cgroup", "local": "--dst-type LOCAL", "flags": "--tcp-flags", "limit": "--limit", "burst": "--limit-burst", "sport": "--sport", "nsport": "! --sport",
    "icmp": "--icmp-type", "cast": "--pkt-type", "state": "--ctstate", "to": "-o", "from": "-i",
}


def allowed(kind, when):
    """Raise an error when a kind of line has no field for a condition."""
    for field in when:
        if field not in FIELDS[kind]:
            raise Odd(f"{OPTIONS.get(field, field)} here")


def differs(one, other):
    """Return the only field that is different when both can be one rule."""
    fields = [field for field in {**one, **other} if one.get(field) != other.get(field)]

    if len(fields) != 1 or fields[0] not in SETS:
        return ""

    values = one.get(fields[0]), other.get(fields[0])
    return fields[0] if all(isinstance(value, frozenset) for value in values) else ""


def merged(rules):
    """Return fewer rules that say the same.

    Where rules that all do the same follow each other, their order does not
    matter. Two of them that differ in one field are one with both values.
    """
    found = []

    for _, run in itertools.groupby(enumerate(rules), lambda pair: (pair[1]["do"], pair[0] if "log" in pair[1] or "limit" in pair[1] else -1)):
        kept = []

        for _, rule in run:
            place = len(kept)

            # The one that grew may fit another one then
            while (index := next((index for index, one in enumerate(kept) if differs(one, rule)), None)) is not None:
                other = kept.pop(index)
                field = differs(other, rule)
                rule = {**other, field: other[field] | rule[field]}
                place = min(place, index)

            kept.insert(place, rule)

        found += kept

    return found


def by_family(four, six):
    """Return the rules of both IP versions in one list.

    A rule of one version never fits a packet of the other one, so only the
    order within each of them has to stay.
    """
    if four == six:
        return four

    def only(rules, family):
        """Return rules for one version; an address says which one it is."""
        return [rule if {"src", "dst", "nsrc", "ndst"} & set(rule) else {**rule, "family": family} for rule in rules]

    keys = [[tuple(sorted((field, value if isinstance(value, str) else tuple(sorted(value))) for field, value in rule.items())) for rule in rules] for rules in (four, six)]
    found = []

    for what, a, b, c, d in difflib.SequenceMatcher(None, *keys, autojunk=False).get_opcodes():
        found += four[a:b] if what == "equal" else only(four[a:b], "ipv4") + only(six[c:d], "ipv6")

    return found


class Rules:
    """The lines for all rules of iptables of a host, as (kind, name, options, text)."""

    def __init__(self, texts):
        """TEXTS has what iptables-save says, by the IP version 4 or 6."""
        self.readers = [Reader(texts.get(name, ""), int(name)) for name in FAMILIES]
        self.odd = []
        self.notes = []
        self.lines = []
        self.masq, self.mss = set(), set()
        self.forwards = False
        self.names = set()

        # All rules first: the names in them make the zones
        self.found = {}

        for reader in self.readers:
            for table, chain in reader.chains:
                if chain in ("PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"):
                    self.found[reader.family, table, chain] = reader.walk(table, chain)

        found = [name for rules in self.found.values() for rule in rules for way in ("ins", "outs") for _, name in rule.when.get(way, ())]
        self.zones = Zones(list(dict.fromkeys(found)))

    def __bool__(self):
        """Tell whether there is anything to take."""
        return any(self.found.values()) or any("DROP" in reader.policy.values() for reader in self.readers)

    def note(self, text):
        """Say something that is good to know, once."""
        if text not in self.notes:
            self.notes.append(text)

    def make(self):
        """Make all lines."""
        six = self.readers[1]

        if not six.known and six.answered and not six.failed:
            self.note("Nothing is set in ip6tables on the host, so it lets all IPv6 through now. The rules that were taken stop all of it: to the host, from it and through it. Change them if the host should let IPv6 through.")
        elif not six.known:
            self.note("It could not be read what the host does with IPv6 (ip6tables), so the rules that were taken stop all of it: to the host, from it and through it. Change them if the host should let IPv6 through.")

        self.other_chains()
        nat, marks = self.nat(), self.marks()
        rules = {chain: self.hook(chain) for chain in HOOKS}

        for name, its in self.zones.interfaces.items():
            options = {"interfaces": its, **{way: self.policy(4, chain) for way, chain in (("input", "INPUT"), ("output", "OUTPUT"), ("forward", "FORWARD"))}}
            options.update({"masq": "yes" if name in self.masq else "", "mss": "yes" if name in self.mss else ""})
            self.lines.append(("zone", name, options, "All other interfaces" if name == self.zones.rest else ""))

        for chain, found in rules.items():
            for rule in found:
                self.line("rule", HOOKS[chain], rule)

        for kind, rule in nat:
            self.line(kind, "to" if kind == "redirect" else "nat", rule)

        for rule in marks:
            self.line("mark", "mark", rule)

        for reader in self.readers:
            self.odd += reader.odd

            for program, ways in reader.programs.items():
                self.note(f"{program} makes rules itself (from {', '.join(sorted(ways))}). They stay on the host and are not taken. What they let through needs a rule in netconfig too, or it is stopped.")

        return self

    def policy(self, family, chain):
        """Return what happens at the end of a chain."""
        reader = self.readers[family == 6]

        # What is not known is stopped, it is never let through
        return reader.policy.get(("filter", chain), "ACCEPT").lower() if reader.known else "drop"

    def each(self, family, table, chain, make):
        """Collect what MAKE returns for each rule, and name those that are odd."""
        found = []

        for rule in self.found.get((family, table, chain), []):
            try:
                found += make(rule, dict(rule.when)) or []
            except Odd as error:
                self.readers[family == 6].leave(table, chain, rule.text, f"there are no words for {error}")

        return found

    def other_chains(self):
        """Name the rules at places that the files have nothing for."""
        known = {("filter", chain) for chain in HOOKS} | {("nat", chain) for chain in ("PREROUTING", "OUTPUT", "POSTROUTING")} | {("mangle", chain) for chain in ("PREROUTING", "FORWARD", "OUTPUT", "POSTROUTING")}

        for (family, table, chain), rules in self.found.items():
            if (table, chain) not in known:
                for rule in rules:
                    self.readers[family == 6].leave(table, chain, rule.text, "the files have nothing for this place")

    # What may pass

    def hook(self, chain):
        """Return the rules of one chain for both IP versions."""
        lists = [self.filter_rules(family, chain) for family in (4, 6)]
        policies = [self.policy(family, chain) for family in (4, 6)]
        usual = policies[0]

        for index, rules in enumerate(lists):
            whole = rules and not set(rules[-1]) - {"do", "from", "to", "log", "words"} and self.everywhere(rules[-1], chain)

            # Zones have a policy for what is within one of them. What a port
            # forward sends on would pass, when no rule stops it
            if rules and not whole and (policies[index] != usual or chain == "FORWARD" and policies[index] == "accept" or self.forwards and chain != "OUTPUT"):
                rules.append(self.last(chain, policies[index]))

        if not any(lists):
            found = [{**self.last(chain, policies[1]), "family": "ipv6", "base": "ipv6"}] if policies[1] != usual else []
            return found + ([self.last(chain, usual)] if chain == "FORWARD" and usual == "accept" or self.forwards and chain != "OUTPUT" else [])

        lists = [merged(rules) for rules in lists]

        # One rule at the top for an IP version without rules, so the others
        # do not have to name theirs
        for index, name in enumerate(("ipv4", "ipv6")):
            if not lists[index] and (policies[index] != usual or any(not {"src", "dst", "nsrc", "ndst"} & set(rule) for rule in lists[1 - index])):
                if policies[index] == "accept" and chain != "OUTPUT":
                    self.note(f"The host lets all {name.replace('ipv', 'IPv')} through (iptables {chain}). The first rule that was taken does the same, change it if you do not want that.")

                return [{**self.last(chain, policies[index]), "family": name, "base": name}] + lists[1 - index]

        return by_family(*lists)

    def everywhere(self, rule, chain):
        """Tell whether a rule is for all zones."""
        return all(rule[way] in (ROUTER, frozenset(self.zones.interfaces)) for way in ("from", "to"))

    def last(self, chain, do):
        """Return the rule for all that is left at the end of a chain."""
        every = frozenset(self.zones.interfaces)
        return {"do": do, "from": ROUTER if chain == "OUTPUT" else every, "to": ROUTER if chain == "INPUT" else every}

    def filter_rules(self, family, chain):
        """Return the rules of a chain for one IP version."""
        rules = self.found.get((family, "filter", chain), [])
        found = []
        early = 0
        opened = lo = False
        logs = []

        def make(rule, when):
            """Return the rule for one of iptables."""
            nonlocal early, opened, lo
            states = when.pop("states", None)

            if rule.target not in ("ACCEPT", "DROP", "REJECT", "LOG"):
                raise Odd(f"-j {rule.target}")

            if states is not None and not states - OPEN:
                if rule.target != "ACCEPT":
                    raise Odd("this: here connections that are open always go on")

                opened = opened or not when
                return []

            if states is not None and not states & {"NEW", "INVALID"}:
                raise Odd("--ctstate UNTRACKED")

            if states is not None and not {"NEW", "INVALID"} <= states:
                when["state"] = "new" if "NEW" in states else "invalid"

            zones, own = self.ways(when, chain)

            if zones is None:
                if own and rule.target == "ACCEPT":
                    lo = lo or not when
                elif own and not lo:
                    raise Odd("lo: here it is always let through")

                return []

            burst = when.pop("burst", "5")

            if burst != "5":
                self.note("Rules with a limit let 5 packets through at once before the limit holds. The host has another number there (--limit-burst), which is not taken.")

            allowed("rule", when)
            do = rule.target.lower()
            one = {**zones, **when, **({"words": rule.words} if rule.words else {})}

            if do == "log":
                logs.append((one, rule))
                return [{**one, "do": "log", "log": rule.extra.get("--log-prefix") or "yes"}]

            early += do != "accept" and not opened and "state" not in when
            return [{"do": do, **one}]

        found = self.logged(self.each(family, "filter", chain, make), family, chain)
        label = f"ip{'6' if family == 6 else ''}tables {chain}"

        if early and opened:
            self.note(f"{f'{early} rules stop' if early > 1 else '1 rule stops'} packets of connections that are open already ({label}). In netconfig such {'rules are' if early > 1 else 'a rule is'} for new connections only, open ones go on.")

        if rules and not opened and self.policy(family, chain) == "drop":
            self.note(f"The host has no rule that lets open connections go on ({label}). With netconfig they always go on.")

        if rules and chain != "FORWARD" and not lo and self.policy(family, chain) == "drop":
            self.note(f"The host does not let all traffic with itself through, on lo ({label}). Netconfig always does.")

        return found

    def ways(self, when, chain):
        """Take the interfaces out of WHEN; return from and to, and if lo fits.

        Without a zone that fits it is None.
        """
        found, own = {"from": ROUTER, "to": ROUTER}, True

        for option, way, chains in (("ins", "from", ("INPUT", "FORWARD", "PREROUTING")), ("outs", "to", ("OUTPUT", "FORWARD", "POSTROUTING"))):
            names = when.pop(option, ())

            if chain in chains:
                zones, lo = self.zones.of(names)
                own = own and lo and bool(names)
                found[way] = frozenset(zones)
            elif names:
                raise Odd(f"-{option[0]} at this place")

        return found if all(found.values()) else None, own

    def logged(self, rules, family, chain):
        """Put what writes to the log and what comes after it into one rule."""
        found = []
        done = None

        for index, rule in enumerate(rules):
            if rule is done:
                continue

            if rule["do"] != "log":
                found.append(rule)
                continue

            later = rules[index + 1:]
            same = {key: value for key, value in rule.items() if key not in ("do", "log", "limit", "words")}

            if all(one["do"] == "log" for one in later):
                do = self.policy(family, chain)
            elif later[0]["do"] != "log" and {key: value for key, value in later[0].items() if key not in ("do", "words")} == same:
                do = later[0]["do"]
                done = None if "limit" in rule else later[0]
            else:
                self.readers[family == 6].leave("filter", chain, f"-j LOG --log-prefix {shlex.quote(rule['log'])}", "it only writes to the log. Here log= is part of a rule that lets through or stops")
                continue

            # With a limit what is over it is for the rule after this one
            found.append({**rule, "do": do})

        return found

    # NAT

    def nat(self):
        """Return the port forwards and the NAT rules."""
        found = []

        for family in (4, 6):
            done = set()
            found += self.each(family, "nat", "PREROUTING", lambda rule, when, family=family: self.redirect(rule, when, family, "PREROUTING"))
            found += self.each(family, "nat", "OUTPUT", lambda rule, when, family=family: self.redirect(rule, when, family, "OUTPUT"))
            found += self.each(family, "nat", "POSTROUTING", lambda rule, when, family=family, done=done: self.source(rule, when, family, done))

        self.forwards = any(kind == "redirect" and rule["from"] != ROUTER for kind, rule in found)
        return found

    @staticmethod
    def place(text, address=True):
        """Return an address and a port of iptables."""
        match = re.fullmatch(r"\[([^\]]+)\](?::([0-9-]+))?|([0-9.]+)(?::([0-9-]+))?|()(?::([0-9-]+))?|([0-9a-fA-F:]+)()", text)

        if not match or address and not text or text.startswith(":") and address and not re.search("[a-fA-F0-9]*:[a-fA-F0-9]*:", text):
            raise Odd(f"more than one address in {text}")

        parts = match.groups()
        return next(filter(None, parts[::2]), ""), next(filter(None, parts[1::2]), "")

    def redirect(self, rule, when, family, chain):
        """Return the port forwards for a rule."""
        if rule.target != "DNAT":
            raise Odd(f"-j {rule.target} at this place")

        if when.get("outs"):
            raise Odd("-o at this place")

        host, port = self.place(rule.extra.get("--to-destination", ""))
        zones = self.ways(when, chain)[0] if chain == "PREROUTING" else {"from": ROUTER}

        if zones is None:
            raise Odd("lo at this place")

        allowed("redirect", when)
        local = when.pop("local", "")

        if local and (chain == "OUTPUT" or {"dst", "ndst"} & set(when)):
            raise Odd("--dst-type LOCAL together with this")

        # Without an address a port forward is only for those of the host
        if not local and chain == "PREROUTING" and not {"dst", "ndst"} & set(when):
            when["dst"] = frozenset(["0.0.0.0/0" if family == 4 else "::/0"])

        froms = [ROUTER] if zones["from"] == ROUTER else [ANY] if self.zones.words(zones["from"]) == ANY else self.zones.words(zones["from"]).split(",")
        return [("redirect", {"from": one, **when, "host": host, "toport": port, "words": rule.words}) for one in froms]

    def source(self, rule, when, family, done):
        """Return the NAT rules for a rule, one for each zone it leaves to."""
        do = {"MASQUERADE": "masquerade", "SNAT": "snat", "ACCEPT": "keep"}.get(rule.target)

        if not do:
            raise Odd(f"-j {rule.target} at this place")

        zones = self.ways(when, "POSTROUTING")[0]

        if zones is None:
            raise Odd("lo at this place")

        allowed("nat", when)
        address, port = self.place(rule.extra.get("--to-source", "")) if do == "snat" else ("", rule.extra.get("--to-ports", ""))
        left = [name for name in self.zones.interfaces if name in zones["to"] and name not in done]

        if not when:
            # Nothing after it gets there
            done.update(left)

            if do == "keep":
                return []

            if do == "masquerade" and not port and family == 4:
                self.masq.update(left)
                return []

        if port and do == "masquerade":
            do = "snat"

        return [("nat", {"do": do, "to": name, **when, "address": address, "toport": port, "family": "ipv6" if family == 6 else "", "words": rule.words}) for name in left]

    # Marks

    def marks(self):
        """Return the marks, in the order in which the host sets them."""
        found = []

        for chain in ("PREROUTING", "OUTPUT", "FORWARD", "POSTROUTING"):
            lists = [self.each(family, "mangle", chain, lambda rule, when, chain=chain: self.mark(rule, when, chain)) for family in (4, 6)]
            found += by_family(*lists)

        return found

    def mark(self, rule, when, chain):
        """Return the mark for a rule."""
        if rule.target == "TCPMSS" and "--clamp-mss-to-pmtu" in rule.extra and chain in ("FORWARD", "POSTROUTING") and when.pop("flags", "") == "SYN,RST SYN" and when.pop("proto") == {"tcp"}:
            zones = self.ways(when, chain)[0]

            if when or not zones or chain == "FORWARD" and zones["from"] != set(self.zones.interfaces) != zones["to"]:
                raise Odd("this: the files have mss= for a whole zone")

            self.mss |= zones["from"] if chain == "FORWARD" and zones["to"] == set(self.zones.interfaces) else zones["to"]
            return []

        if rule.target != "MARK" or "--set-xmark" not in rule.extra or chain == "POSTROUTING":
            raise Odd(f"-j {rule.target} at this place")

        value, mask = mark_of(rule.extra["--set-xmark"])

        if value & ~mask:
            raise Odd(f"--set-xmark {rule.extra['--set-xmark']}")

        zones = self.ways(when, chain)[0]

        if zones is None:
            raise Odd("lo at this place")

        every = set(self.zones.interfaces)

        # Without an interface it leaves by, a mark is set before that is known
        if chain == "FORWARD" and zones["to"] == every:
            raise Odd("a mark in FORWARD without -o")

        if chain == "PREROUTING" or zones["to"] == every:
            del zones["to"]

        allowed("mark", when)
        return [{"set": f"{value:#x}" + (f"/{mask:#x}" if mask != 0xFFFFFFFF else ""), **zones, **when, "words": rule.words}]

    # Lines

    def line(self, kind, front, rule):
        """Add the line for a rule."""
        options = {}

        for field in KINDS[kind].fields:
            values = rule.get(field.key, "")

            if field.key in ("from", "to") and not isinstance(values, str):
                values = self.zones.words(values)
            elif not isinstance(values, str):
                values = ",".join(self.in_order(field.key, values))

            if f"n{field.key}" in rule:
                values = ",".join(filter(None, [values] + [f"!{value}" for value in self.in_order(field.key, rule[f"n{field.key}"])]))

            options[field.key] = values

        if kind in ("rule", "redirect"):
            options["proto"] = options["proto"] or ANY

        text = rule.get("words", "")

        # Words like KEY=VALUE at the begin would be read as part of the line
        text = f"- {text}" if OPTION_RE.match(text) else text
        self.lines.append((kind, self.name(front, options, rule.get("base", "")), options, " ".join(text.split())))

    @staticmethod
    def in_order(field, values):
        """Return the values of a field in an order that is easy to read."""
        if field in ("port", "sport"):
            return sorted(values, key=port_range)

        if field in ("src", "dst"):
            return sorted(values, key=lambda value: (ipaddress.ip_network(value).version, ipaddress.ip_network(value)))

        return sorted(values)

    def name(self, front, options, base):
        """Return a name for a line that says a bit of what it does."""
        words = [front] + ([options["do"]] if options.get("do", "accept") in ("drop", "reject", "keep") else [])

        if base:
            words.append(base)
        elif options.get("port") and "!" not in options["port"]:
            ports = options["port"]
            words.append(SERVICES.get(ports) or (f"{options['proto'].replace(',', '-')}-{ports}" if "," not in ports else "ports"))
        elif options.get("icmp"):
            words.append({"echo-request": "ping"}.get(options["icmp"], "icmp"))
        elif options.get("cast") or options.get("state"):
            words.append(options.get("cast") or options.get("state"))
        elif options.get("proto") not in (None, "", ANY):
            words.append(options["proto"].replace(",", "-"))

        zones = [value for way in ("from", "to") for value in [options.get(way, "")] if value and value not in (ANY, ROUTER) and "," not in value]
        words += zones if len(words) < 3 or front != "fwd" else []

        if len(words) == 1 or words[1:] == [options.get("do")]:
            words.append("rest" if options.get("from") in (ANY, ROUTER) and options.get("to") in (ANY, ROUTER) and not options.get("src") and not options.get("dst") else "some")

        base = "-".join(words)
        name = next(name for name in itertools.chain([base], (f"{base}-{number}" for number in itertools.count(2))) if name not in self.names)
        self.names.add(name)
        return name


def texts_of(part_of):
    """Return what iptables-save says, as {kind: {IP version: text}}.

    PART_OF returns a part of the answer of a host. There are two kinds of
    iptables, and both may have rules at the same time.
    """
    return {kind: {family: part_of(f"iptables {kind} {family}") for family in FAMILIES} for kind in ("nft", "legacy")}


def chosen(kinds, ruleset):
    """Return the text of iptables-save to take by IP version, and what is wrong.

    KINDS is what texts_of returns, RULESET is what nft lists. Each version may
    be in another kind of iptables.
    """
    texts, wrong = {}, []

    for family in FAMILIES:
        name = "iptables" if family == "4" else "ip6tables"
        every = {kind: its.get(family, "") for kind, its in kinds.items()}
        full = [text for text in every.values() if Reader(text, int(family))]
        failed = [text for text in every.values() if Reader(text, int(family)).failed]
        best = full or [text for text in every.values() if Reader(text, int(family)).known] or [text for text in every.values() if text] or [""]

        # What one kind says is not enough when the other one could not be read
        texts[family] = "\n".join(best[:1] + [text for text in failed if text != best[0]])

        if len(full) > 1:
            wrong.append(f"the rules of {name}: the host has some in both kinds of iptables, nf_tables and legacy. Move them all to one kind, then import again")
        elif (misses := drops_of(ruleset, family) - {chain for (table, chain), policy in Reader(texts[family], int(family)).policy.items() if table == "filter" and policy == "DROP"}) and not failed:
            # Two programs of the host say different things, so neither is taken
            texts[family] += f"\n# netconfig: failed nft says that {', '.join(sorted(misses))} drops\n"

    return texts, wrong


def drops_of(ruleset, family):
    """Return the chains of iptables that drop at their end, as nft lists them."""
    found = set()
    table = chain = ""

    for row in ruleset.splitlines():
        if match := re.match(r"table (\S+ \S+) \{", row):
            table = match.group(1)
        elif match := re.match(r"\s+chain (\S+) \{", row):
            chain = match.group(1)
        elif table == ("ip filter" if family == "4" else "ip6 filter") and chain in HOOKS and re.search(r"type filter hook .*policy drop;", row):
            found.add(chain)

    return found


def others_of(ruleset):
    """Return the tables of nftables that no iptables and no program made."""
    names = re.findall(r"^table (\S+ \S+) \{", ruleset, re.MULTILINE)
    programs = r"libvirt_network|docker.*|netavark|f2b-table|kube-proxy|cilium.*|flannel.*|ts-.*|tailscale.*"
    return [name for name in names if not (name.split()[0] in ("ip", "ip6") and name.split()[1] in TABLES) and not re.fullmatch(programs, name.split()[1])]
