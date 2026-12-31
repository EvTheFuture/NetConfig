"""The firewall of an OpenWrt device, from the files, as uci commands.

All of it is written as the sections that LuCI shows too: rules and marks
under Traffic Rules, port forwards under Port Forwards, and NAT rules under
NAT Rules.
"""

import itertools
import re

from . import uci
from .firewall import clock_warnings, fit, nets, pairs, parts, ports, protocols, protocols_of, spread
from .lines import ANY, ROUTER, mark_of
from .model import ConfigError
from .times import DAY, DAYS, clock, pieces

# What a line is called in the steps of a plan
WORDS = {"rule": "rule", "mark": "mark", "redirect": "port forward", "nat": "NAT rule"}

WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

NAT = {"masquerade": "MASQUERADE", "snat": "SNAT", "keep": "ACCEPT"}


def same_mark(one, other):
    """Tell whether two marks are the same one, however they are written."""
    try:
        return one.startswith("!") == other.startswith("!") and mark_of(one.replace(" ", "")) == mark_of(other.replace(" ", ""))
    except ValueError:
        return one == other


def is_marking(section):
    """Tell whether a rule of the device sets a mark."""
    return section.get("target").upper() == "MARK"


def for_every_zone(source, target):
    """Tell whether the device looks at a rule before those of its zones."""
    return source == ANY or (source == ROUTER and target == ANY)


def time_options(piece):
    """Return a piece of a time as the options of a rule."""
    days, start, end = piece
    whole = (start, end) == (0, DAY)

    # Midnight has no hour of its own at the end of a day
    return {
        "weekdays": " ".join(WEEKDAYS[day] for day in days) or None,
        "start_time": None if whole else f"{clock(start)}:00",
        "stop_time": None if whole else "23:59:59" if end == DAY else f"{clock(end)}:00",
    }


def full_time(text):
    """Return a time of the day with its seconds."""
    return ":".join((part.zfill(2) for part in (text.split(":") + ["00", "00"])[:3])) if text else ""


def weekdays(text):
    """Return the days of a text, without one for every day."""
    days = {word[:3].lower() for word in text.replace("!", " ").split()}
    return set(DAYS) - days if text.lstrip().startswith("!") else days


def base_label(label, known):
    """Return the name of a line for one of the rules that were made of it."""
    base = re.sub(r" \([^()]+\)$", "", label)
    return base if label not in known and base in known else label


class Firewall:
    """The part of the plan of a router that is about its firewall."""

    def firewall(self):
        """The zones, the ways between them, and the rules."""
        there = [one.get("name") for one in self.sections("firewall", "zone")]
        lines = self.lines("zone")
        gone = {line.name for line in lines if line.removed}
        self.zones = list(dict.fromkeys([name for name in there if name not in gone] + [line.name for line in lines if not line.removed]))

        for line in lines:
            self.zone(line)

        for line in self.lines("forward"):
            section = next((one for one in self.sections("firewall", "forwarding") if (one.get("src"), one.get("dest")) == (line["from"], line["to"])), None)

            if not self.gone_or_wanted(line, [section] if section else [], f"forward {line['from']} to {line['to']}") and self.zones_there(line):
                self.want("firewall", "forwarding", section, f"forward_{line.name}", {"src": line["from"], "dest": line["to"]}, f"forward {line['from']} to {line['to']}", line.key)

        self.order([self.rules(), self.marks(), self.redirects(), self.nats()])
        timed = [line for kind in ("rule", "mark", "redirect") for line in self.lines(kind) if line["time"] and not line.removed]
        self.plan.warnings += clock_warnings(self.state.facts, timed)

        if timed and self.stale():
            self.plan.warnings.append("its clock was changed since the firewall was loaded, so all time= are off by as much: service system reload; service firewall restart, or a restart of the device, makes them right")

    def stale(self):
        """Tell whether the hours that are loaded are not those of the settings.

        They are loaded in UTC, so they move when summer begins or ends.
        """
        loaded = self.state.facts.get("hours", {})
        found = {}

        for one in self.sections("firewall"):
            if one.get("start_time") and one.get("stop_time") and one.get("enabled") != "0":
                found.setdefault(one.get("name"), set()).add(f"{full_time(one.get('start_time'))}-{full_time(one.get('stop_time'))}")

        return any(name in loaded and not hours & set(loaded[name]) for name, hours in found.items())

    def zone(self, line):
        """One zone."""
        default = next(iter(self.sections("firewall", "defaults")), uci.Section("", ""))
        networks = {one.name for one in self.sections("network", "interface")} | {name.partition(".")[2] for name in self.kept if name.startswith("network.")}
        section = next((one for one in self.sections("firewall", "zone") if one.get("name") == line.name), None)

        if self.gone_or_wanted(line, [section] if section else [], f"zone {line.name}"):
            return

        if "*" in line.list("interfaces"):
            self.wrong(line, f"zone {line.name}: interfaces=* is for Linux hosts, here every zone needs its networks or interfaces")
            return

        options = {"name": line.name, "network": line.list("networks") or None}
        options.update({way: line[way].upper() for way in ("input", "output", "forward")})
        options.update({"masq": "1" if line["masq"] else None, "mtu_fix": "1" if line["mss"] else None})

        # What somebody else gave the zone stays, when the files say nothing
        if line["interfaces"] or (section and f"firewall.{section.name}" in self.owned):
            options["device"] = [re.sub(r"\*$", "+", name) for name in line.list("interfaces")] or None

        same = {way: lambda one, way=way: (one.get(way) or default.get(way) or "DROP").upper() == line[way].upper() for way in ("input", "output", "forward")}
        same.update({"masq": lambda one: one.on("masq") == bool(line["masq"]), "mtu_fix": lambda one: one.on("mtu_fix") == bool(line["mss"])})
        self.want("firewall", "zone", section, f"zone_{line.name}", options, f"zone {line.name}", line.key, same)

        for name in sorted(set(line.list("networks")) - networks):
            self.plan.warnings.append(f"zone {line.name}: there is no network {name}")

    def gone_or_wanted(self, line, sections, label):
        """Remove what a line says to remove; tells if that was all."""
        self.note(line, "firewall", sections[0] if sections else None)

        for section in sections if line.removed else []:
            self.drop("firewall", section, label, line.key)

        return line.removed

    def zones_there(self, line):
        """Tell whether the zones of a line are there."""
        for way in ("from", "to"):
            for name in line.list(way):
                if name not in self.zones + [ANY, ROUTER]:
                    self.wrong(line, f"{WORDS.get(line.kind, line.kind)} {line.label}: there is no zone {name}")
                    return False

        return True

    def labelled(self, line):
        """Return the sections of a line, those made of one line included."""
        kind = "rule" if line.kind == "mark" else line.kind
        every = [one for one in self.sections("firewall", kind) if kind != "rule" or is_marking(one) == (line.kind == "mark")]
        labels = {other.label for other in self.lines(line.kind)}
        fits = [one for one in every if one.get("name") == line.label]
        more = [one for one in every if one not in fits and f"firewall.{one.name}" in self.owned and one.get("name") not in labels and base_label(one.get("name"), {line.label}) == line.label]

        if len(fits) > 1:
            self.plan.warnings.append(f"{len(fits)} of the firewall are called {line.label}: the first one is taken")

        return fits[:1] + more

    def write(self, line, sections):
        """Write a line as one section, or as many; returns their names.

        SECTIONS has the options of each one, and the words that make its name
        different from the others.
        """
        kind = "rule" if line.kind == "mark" else line.kind
        there = self.labelled(line)
        by_label = {one.get("name"): one for one in there}
        labels = [f"{line.label} ({words})" if words else line.label for _, words in sections]
        free = [one for one in there if one.get("name") not in labels]
        names = []

        for (options, words), label in zip(sections, labels):
            # A rule that is written in another number of parts keeps its first
            section = by_label.get(label) or (free.pop(0) if free else None)
            name = "_".join(filter(None, [line.kind, line.name, words.replace(" to ", "_")]))
            same = self.same_rule(line, options)
            names.append(self.want("firewall", kind, section, name, {"name": label, **options}, f"{WORDS[line.kind]} {label}", line.key, same))

        return names

    @staticmethod
    def same_rule(line, options):
        """Return how to compare what can be written in more than one way."""
        words = lambda option: options.get(option) if isinstance(options.get(option), list) else [options[option]] if options.get(option) else []
        none = {"all"} if line.kind == "nat" else {"tcp", "udp"}
        same = {
            "proto": lambda one: (protocols(one.words("proto")) if one.words("proto") else none) == protocols(options["proto"] or []),
            "enabled": lambda one: (one.get("enabled") != "0") == (not line["off"]),
            "family": lambda one: one.get("family").replace("any", "") == (options.get("family") or ""),
            "target": lambda one: (one.get("target").upper() or {"redirect": "DNAT", "nat": "MASQUERADE"}.get(line.kind, "")) == options["target"],
            "log": lambda one: (options["log"] == "1" and one.on("log")) or ("" if one.get("log") == "0" else one.get("log")) == (options["log"] or ""),
        }
        same.update({option: lambda one, option=option: nets(one.words(option)) == nets(words(option)) for option in ("src_ip", "src_dip", "dest_ip", "snat_ip")})
        same.update({option: lambda one, option=option: ports(one.words(option)) == ports(words(option)) for option in ("src_port", "src_dport", "dest_port", "snat_port")})
        same.update({option: lambda one, option=option: full_time(one.get(option)) == (options.get(option) or "") for option in ("start_time", "stop_time")})
        same["weekdays"] = lambda one: weekdays(" ".join(one.words("weekdays"))) == weekdays(options.get("weekdays") or "")
        same.update({option: lambda one, option=option: same_mark(one.get(option), options.get(option) or "") for option in ("mark", "set_mark")})
        return same

    def ready(self, line):
        """Return what a line has to be written for, an empty list for nothing.

        Each is (line, addresses, time, number): one rule there has the same
        ports for all of its protocols, and one time of the day. NUMBER is
        empty for the first one.
        """
        if self.gone_or_wanted(line, self.labelled(line), f"{WORDS[line.kind]} {line.label}") or not self.zones_there(line):
            return []

        try:
            found = [(part, fit(self.config, part)) for part in parts(self.config, line)]
        except ConfigError as error:
            self.wrong(line, str(error))
            return []

        if line["state"] or line["cast"]:
            self.wrong(line, f"{line.kind} {line.label}: state= and cast= are for Linux hosts, the settings of OpenWrt have no words for them")
            return []

        if line["cut"] and not line["off"]:
            self.plan.warnings.append(f"rule {line.label}: cut= is for Linux hosts. Here a connection that is open goes on when the time is over")

        every = [(part, its, time_options(piece)) for part, its in found for piece in pieces(self.config.times(line))]
        return [(*one, str(number) if number > 1 else "") for number, one in enumerate(every, 1)]

    @staticmethod
    def zone_option(name):
        """Return a zone of the files as the firewall names it."""
        return {ROUTER: None, ANY: "*", "": None}.get(name, name)

    def for_ways(self, ways, every):
        """Return the options of a line for each way between zones."""
        return [({"src": self.zone_option(source), "dest": self.zone_option(target), **options}, f"{words} {number}".strip()) for source, target, words in ways for options, number in every]

    @staticmethod
    def proto_option(line):
        """Return the protocols as the firewall has them."""
        return ["all"] if "all" in protocols_of(line) else line.list("proto") or None

    def rules(self):
        """The rules; returns their sections in the order of the file."""
        ready = {line.key: found for line in self.lines("rule") for found in [self.ready(line)] if found}
        names = []

        for line, ways in spread(self.config, [line for line in self.lines("rule") if line.key in ready], self.zones):
            every = [({
                "family": line["family"] or None,
                "proto": self.proto_option(part),
                "src_ip": found.src or None,
                "src_port": part.list("sport") or None,
                "dest_ip": found.dst or None,
                "dest_port": part.list("port") or None,
                "icmp_type": part.list("icmp") or None,
                **when,
                "mark": line["mark"] or None,
                "limit": line["limit"] or None,
                "log": "1" if line["log"] == "yes" else line["log"] or None,
                "target": line["do"].upper(),
                "enabled": "0" if line["off"] else None,
            }, number) for part, found, when, number in ready[line.key]]
            made = self.write(line, self.for_ways(ways, every))
            names += made

            if any(for_every_zone(source, target) for source, target, _ in ways):
                self.wide |= set(made)

        return names

    def marks(self):
        """The marks; returns their sections in the order of the file."""
        names = []

        for line in self.lines("mark"):
            ready = self.ready(line)

            if not ready:
                continue

            if line["user"] or line["cgroup"]:
                self.wrong(line, f"mark {line.label}: user= and cgroup= are for Linux hosts, the firewall of OpenWrt does not know them")
                continue

            # The device marks before it chooses the way only for one zone each
            sources = self.zones if line["from"] == ANY else line.list("from")
            targets = line.list("to") or [ROUTER if line["from"] == ROUTER else ANY]
            every = [({
                "family": line["family"] or None,
                "proto": self.proto_option(part),
                "src_ip": found.src or None,
                "src_port": part.list("sport") or None,
                "dest_ip": found.dst or None,
                "dest_port": part.list("port") or None,
                "icmp_type": part.list("icmp") or None,
                **when,
                "mark": line["mark"] or None,
                "target": "MARK",
                "set_mark": line["set"],
                "enabled": "0" if line["off"] else None,
            }, number) for part, found, when, number in ready]
            names += self.write(line, self.for_ways(pairs(sources, targets), every))

        return names

    def single(self, line, every):
        """Return options once for every value, where one may have only one.

        EVERY has the options of each part of a line. Returns none when that
        cannot be written.
        """
        found = []

        for options in every:
            some = self.alone(line, options)

            if not some:
                return []

            found += some

        return [(options, str(number) if number > 1 else "") for number, options in enumerate(found, 1)]

    def alone(self, line, options):
        """Return the options of one part once for every value."""
        several = {option: value for option, value in options.items() if isinstance(value, list) and option != "proto"}

        if any(len(value) > 1 and any(one.startswith("!") for one in value) for value in several.values()):
            self.wrong(line, f"{WORDS[line.kind]} {line.label}: of what has a ! OpenWrt takes only one here")
            return []

        return [dict(options, **dict(zip(several, values))) for values in itertools.product(*[value or [None] for value in several.values()])]

    def redirects(self):
        """The port forwards; returns their sections in the order of the file."""
        names = []

        for line in self.lines("redirect"):
            ready = self.ready(line)

            if not ready:
                continue

            if line["from"] == ROUTER:
                self.wrong(line, f"port forward {line.label}: from=router is for Linux hosts, the firewall of OpenWrt does not have it")
                continue

            sections = self.single(line, [{
                "target": "DNAT",
                "dest": self.zone_option(line["to"]),
                "proto": self.proto_option(part),
                "src_ip": found.src,
                "src_dip": found.dst,
                "src_dport": part.list("port"),
                "dest_ip": found.host,
                "dest_port": line["toport"] or None,
                **when,
                "mark": line["mark"] or None,
                "enabled": "0" if line["off"] else None,
            } for part, found, when, _ in ready])

            # A port forward for all zones is refused there
            zones = self.zones if line["from"] == ANY else [line["from"]]

            if sections:
                names += self.write(line, [({"src": zone, **options}, " ".join(filter(None, [zone if len(zones) > 1 else "", words]))) for zone in zones for options, words in sections])

        return names

    def nats(self):
        """The NAT rules; returns their sections in the order of the file."""
        names = []

        for line in self.lines("nat"):
            ready = self.ready(line)

            if not ready:
                continue

            sections = self.single(line, [{
                "target": NAT[line["do"]],
                "src": line["to"],
                "family": line["family"] or ("ipv6" if found.family == 6 else None),
                "proto": self.proto_option(part),
                "src_ip": found.src,
                "dest_ip": found.dst,
                "dest_port": part.list("port"),
                "snat_ip": line["address"] or None,
                "snat_port": line["toport"] or None,
                "mark": line["mark"] or None,
                "enabled": "0" if line["off"] else None,
            } for part, found, _, _ in ready])

            if sections:
                names += self.write(line, sections)

        return names

    def order(self, groups):
        """Let the rules have the order of the file, the others stay put.

        GROUPS has the sections of every kind, the kinds do not get mixed.
        """
        # New sections come at the end, in the order they are made
        made = [match.group(1) for step in self.plan.steps for command in step.commands for match in [re.match(r"u set firewall\.([^.=]+)=", command)] if match]
        every = [one.name for one in self.sections("firewall")] + made
        before = list(every)

        for wanted in groups:
            spots = [index for index, name in enumerate(every) if name in wanted]
            now = [every[index] for index in spots]

            # Rules for all zones are looked at first, also when they stand last
            if sorted(now, key=lambda name: name not in self.wide) == sorted(wanted, key=lambda name: name not in self.wide):
                continue

            for index, name in zip(spots, wanted):
                every[index] = name

        if every != before:
            self.step("the order of the rules of the firewall", [f"u reorder firewall.{name}={index}" for index, name in enumerate(every)])
