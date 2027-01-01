"""The plan and the import of a Linux host, with its firewall.

The file on the host has the lines it was made of at its top, so what is
different can be said line by line, and an import can take them back.
"""

import dataclasses
import ipaddress

from .firewall import clock_warnings, places
from .fw_iptables import Rules, chosen, others_of
from .ifupdown import MAIN, Interfaces
from .imports import Import
from .lines import FIREWALL, NAMES, Line, check_line, read_line
from .model import ConfigError
from .net_linux import NetPlan, import_lines, listed, refreshed, unlike
from .nft import Table, chains_that_drop
from .plan import Plan, Step
from .router import tunnel_interface
from .times import zone
from .wg_linux import by_hand, sections, to_take

HEAD = "# Made by netconfig from its files. A change here is gone with its next deploy.\n"
LINE = "#: "
NAME = "#@ "
CLOCK = "#+ "

WORDS = {"zone": "zone", "forward": "forward", "rule": "rule", "redirect": "port forward", "nat": "NAT rule", "mark": "mark"}


def without_device(line):
    """Return a line as the host has it: no device, no group, no description."""
    text = Line(line.kind, f"x/{line.kind}/{line.name}", line.options).write()
    return " ".join(text.split()).removeprefix("x/")


def lines_of(text):
    """Return the lines that a file on a host was made of, by KIND/NAME."""
    found = {}

    for row in text.splitlines():
        if row.startswith(LINE):
            try:
                line = read_line("firewall.conf", "x/" + row.removeprefix(LINE), "the file on the host")
            except ConfigError:
                # From another version of netconfig: it counts as not there
                continue

            found[f"{line.kind}/{line.name}"] = line

    return found


def names_of(text):
    """Return the names in a file on a host: NAME, service/NAME or time/NAME."""
    return dict(row.removeprefix(NAME).split(None, 1) for row in text.splitlines() if row.startswith(NAME) and len(row.split()) == 3)


def name_words(name):
    """Return one of these names as it is shown."""
    kind, _, short = name.rpartition("/")
    return f"@{short}" + (f" of the {kind}s" if kind else "")


def clock_of(text):
    """Return the time zone that a file on a host was made for."""
    return next((row.removeprefix(CLOCK) for row in text.splitlines() if row.startswith(CLOCK)), "")


class LinuxPlan:
    """The plan of one host."""

    def __init__(self, switch, config, state, states=None):
        """STATES are of every device, for the keys of WireGuard."""
        self.switch = switch
        self.config = config
        self.state = state
        self.states = states or {}
        self.plan = Plan()
        self.lines = {kind: config.of_kind(kind, switch.name) for kind in FIREWALL}
        self.wanted = {kind: [line for line in lines if not line.removed] for kind, lines in self.lines.items()}

    def make(self):
        """Return the plan."""
        facts = self.state.facts
        old = facts.get("text", "")
        net = NetPlan(self.switch, self.config, self.state, self.plan, self.states)
        net.make()
        self.plan.net = net.change

        for line in [line for lines in self.lines.values() for line in lines]:
            if f"{line.kind}/{line.name}" in lines_of(old):
                self.plan.found[line.key] = "own"

        if not facts.get("nft"):
            if any(self.wanted.values()) or old:
                self.plan.errors.append("nftables is not installed there (apk add nftables, or apt install nftables)")

            return self.plan

        self.check()

        if self.plan.errors:
            return self.plan

        try:
            self.plan.text = self.text() if any(self.wanted.values()) else ""
        except ConfigError as error:
            self.plan.errors.append(str(error))
            return self.plan

        self.steps(old, self.plan.text)

        if self.plan.text:
            self.look_around()

        return self.plan

    def wrong(self, line, text):
        """Add an error that is about a line of the files."""
        self.plan.errors.append(text)
        self.plan.wrong[line.key] = text

    def table(self):
        """Return the table that the lines make."""
        clock = self.state.facts.get("clock", {})
        return Table(self.config, self.wanted, clock.get("zone", 0) - clock.get("kernel", 0))

    def check(self):
        """Look at each line alone, so that every error has its line."""
        for line in self.wanted["zone"]:
            # A line of a group may have both, for devices of both kinds
            if line["networks"] and not line["interfaces"]:
                self.wrong(line, f"zone {line.name}: networks= are those of OpenWrt, a Linux host needs interfaces=")

        try:
            table = self.table()
        except ConfigError as error:
            self.plan.errors.append(str(error))
            return

        for line in [line for kind in FIREWALL[1:] for line in self.wanted[kind]]:
            try:
                table.zones_there(line)

                if line.kind != "forward":
                    table.conditions(line)
            except ConfigError as error:
                self.wrong(line, str(error))

    def text(self):
        """Return the file for the host."""
        lines = [line for lines in self.wanted.values() for line in lines]
        names = self.config.names_in(lines)
        text = HEAD

        # The hours are loaded for this zone, in summer it is another one
        if any(line["time"] and not line["off"] for line in lines):
            text += f"{CLOCK}{zone(self.state.facts.get('clock', {}).get('zone', 0))}\n"

        text += "".join(f"{NAME}{'' if kind == 'address' else f'{kind}/'}{name} {','.join(values)}\n" for (kind, name), values in names.items())
        text += "".join(f"{LINE}{without_device(line)}\n" for line in lines)
        return text + self.table().make()

    def step(self, text, about=""):
        """Add a change; ABOUT is the line of the files it comes from."""
        self.plan.steps.append(Step("nft", text, 0, about=about))

    def steps(self, old, new):
        """Say what is different, the file is written as a whole."""
        before, after = lines_of(old), lines_of(new)
        keys = {f"{line.kind}/{line.name}": line.key for lines in self.wanted.values() for line in lines}

        for name, line in after.items():
            label = f"{WORDS[line.kind]} {line.name}"
            was = before.get(name)

            if not was:
                self.step(f"{label}: new, " + ", ".join(f"{field} {value}" for field, value in line.options.items()), keys[name])
            elif was.options != line.options:
                words = [f"{field} {was[field] or '-'} to {line[field] or '-'}" for field in dict.fromkeys([*was.options, *line.options]) if was[field] != line[field]]
                self.step(f"{label}: " + ", ".join(words or ["written anew"]), keys[name])

        for name, line in before.items():
            if name not in after:
                self.step(f"{WORDS[line.kind]} {line.name}: removed")

        names = names_of(old), names_of(new)

        for name in names[1]:
            if name in names[0] and names[0][name] != names[1][name]:
                self.step(f"{name_words(name)}: {names[0][name]} to {names[1][name]}")

        if [name for name in before if name in after] != [name for name in after if name in before]:
            self.step("the order of the rules of the firewall")

        clocks = clock_of(old), clock_of(new)

        # The changes of the interfaces are in the plan already
        steps = [step for step in self.plan.steps if step.kind == "nft"]

        if not steps and all(clocks) and clocks[0] != clocks[1]:
            self.step(f"its clock went from {clocks[0]} to {clocks[1]}: the times are loaded again")
            return

        if not steps and old != new:
            self.step("the same rules, written in another way")

        if not steps and old == new and new and not self.state.facts.get("same"):
            self.step("the table there was changed by somebody else: loaded again")

    def look_around(self):
        """Warn about what else decides on the host."""
        facts, warnings = self.state.facts, self.plan.warnings
        zones = self.table().zones
        warnings += clock_warnings(facts, [line for lines in self.wanted.values() for line in lines])
        there = facts.get("interfaces", {})
        coming = [line.name for line in self.config.of_kind("interface", self.switch.name) if line["type"] and not line.removed]
        coming += [tunnel_interface(line) for line in self.config.of_kind("tunnel", self.switch.name) if line.device == self.switch.name and not line["key"]]

        for name, zone in zones.interfaces.items():
            if not name.endswith("*") and name not in there and name not in coming:
                warnings.append(f"zone {zone}: there is no interface {name} now")

        for name in zones.names:
            if name not in zones.interfaces.values():
                warnings.append(f"zone {name}: it has no interfaces=, so nothing is in it")

        outside = [name for name, its in there.items() if its and name != "lo" and not zones.zone_of(name)]

        if outside and zones.names:
            warnings.append(f"{', '.join(sorted(outside))}: in no zone, so netconfig lets through what goes in and out there")

        for table in chains_that_drop(facts.get("others", "")):
            warnings.append(f"the table {table} of somebody else drops packets too, what it drops no rule here lets through")

        if facts.get("legacy"):
            warnings.append(f"the old iptables (legacy) has rules there too, in {', '.join(facts['legacy'])}: they hold beside those of netconfig")

        routing = self.wanted["forward"] or self.wanted["redirect"] or [line for line in self.wanted["rule"] if "router" not in (line["from"], line["to"])]
        needed = {places(self.config, line, "host")[0] for line in self.wanted["redirect"] if line["from"] != "router"}

        if routing and not facts.get("forwarding", {}).get("ipv6" if needed and all(ipaddress.ip_address(host).version == 6 for host in needed) else "ipv4"):
            warnings.append("the host does not pass packets on: net.ipv4.ip_forward is 0 (sysctl)")

        if any("socket cgroupv2" in row for row in self.plan.text.splitlines()):
            warnings.append("a mark by cgroup= holds from when the cgroup is there: it has to be there now, and at the start of the host the mark is left out when it is not")


class LinuxImport(Import):
    """The lines for one host, from the file of netconfig there, or from iptables."""

    def make(self):
        """Collect all lines."""
        text = self.state.facts.get("text", "")
        names = names_of(text)
        left = []

        for line in lines_of(text).values():
            if any(line.name == mine.name for mine in self.config.of_kind(line.kind, self.switch.name)):
                continue

            line = Line(line.kind, f"{self.switch.name}/{line.kind}/{line.name}", line.options)
            check_line(line, line.key)
            self.lines.append(line)
            left += [(kind, part.removeprefix("!")[1:]) for kind, fields in NAMES.items() for field in fields for part in line.list(field) if part.removeprefix("!").startswith("@")]

        done = set()

        while left:
            kind, name = left.pop(0)
            values = names.get(name if kind == "address" else f"{kind}/{name}")

            if (kind, name) in done or not values or any(line.name == name for line in self.config.of_kind(kind)) or (kind == "address" and name in self.config.switches):
                continue

            # What the rules lean on comes first, and what a name has in it
            done.add((kind, name))
            line = Line(kind, name, {"is": values})
            check_line(line, line.key)
            self.lines.insert(0, line)
            left += [(kind, part[1:]) for part in line.list("is") if part.startswith("@")]

        if self.whole and not text and not any(self.config.of_kind(kind, self.switch.name) for kind in FIREWALL):
            self.iptables()

        known = {line.name for line in self.config.of_kind("interface", self.switch.name)} | self.wireguard()
        lines, odd = import_lines(self.switch.name, self.state, known)
        self.odd += odd

        for line in lines:
            try:
                check_line(line, line.key)
                self.lines.append(line)
            except ConfigError as error:
                self.odd.append(str(error))

        # Those that were in the files before are looked at with them
        self.temporary = [line for line in lines if line["save"] == "no"]

        if self.whole and self.state.facts.get("net"):
            self.refresh()

        if self.temporary:
            self.notes.append(f"Seen as temporary, because the host runs them in another way than {MAIN} says. Saving on the host leaves that file as it is for them. To keep one after a restart, empty its field Saved:")
            self.notes += [f"  {one}" for one in unlike(self.temporary, self.state.facts["net"])]

        return self

    def refresh(self):
        """Look at the lines of interfaces that are in the files already."""
        net = self.state.facts["net"]
        guests, kept = [], []

        for line in self.config.of_kind("interface", self.switch.name):
            new = refreshed(line, net)
            self.temporary += [new] if new["save"] and not new.ignored and net["manager"] == "ifupdown" else []

            if new.write() == line.write():
                continue

            self.changed[line.key] = new
            guests += [line.name] if line["ports"] != new["ports"] else []
            kept += [line.name] if line["save"] and not new["save"] else []

        if guests:
            self.notes.append(f"Virtual machines and containers stay connected to {listed(guests)}. Netconfig leaves their ports to the host from now on, so nothing has to be changed when one starts or stops.")

        if kept:
            self.notes.append(f"No longer seen as temporary, because {MAIN} has them as they run now: {listed(kept)}. Changes that you make to them are saved like all others.")

    def wireguard(self):
        """Take the tunnels, and return the names of all that have a line."""
        state, name = self.state, self.switch.name
        net = state.facts.get("net")

        if not net or not net.get("wireguard"):
            return set()

        text = Interfaces({path: one for path, one in {**net["files"], **net["waiting"]}.items() if one}) if net["manager"] == "ifupdown" else None
        found, left = to_take(state, text)

        # One that is left alone may be in the files as an interface
        alone = {line.name for line in self.config.of_kind("interface", name) if line.ignored}
        found = {its: one for its, one in found.items() if its not in alone}

        # The same as those of an OpenWrt device from here on
        self.state = dataclasses.replace(state, uci={"network": sections(state, found)})
        self.tunnels()
        self.state = state

        for index, line in enumerate(self.lines):
            if line.kind != "tunnel" or line["key"]:
                continue

            its = tunnel_interface(line)
            before = next((one for one in self.config.of_kind("interface", name) if one.name == its), None)
            options = dict(line.options, start="no") if by_hand(state, its, text) else line.options
            self.lines[index] = Line("tunnel", line.key, options, before.text if before else line.text)

            # The line of the tunnel has its address too
            if before:
                self.dropped.append(before)

        if left:
            self.odd.append(f"{len(left)} WireGuard tunnels in /etc/wireguard that are not up and that nothing starts: {', '.join(left[:8])}{' ...' if len(left) > 8 else ''}")

        return {tunnel_interface(line) for line in self.known("tunnel") if line.device == name and not line["key"]}

    def iptables(self):
        """Take the rules of iptables, for a host that has none of netconfig.

        They are taken all at once or not at all: a part of them would stop
        what the others let through.
        """
        facts = self.state.facts
        self.odd += [f"the table {name} of nftables: only rules of iptables can be taken" for name in others_of(facts.get("others", ""))]
        texts, wrong = chosen(facts.get("iptables", {}), facts.get("others", ""))
        rules = Rules(texts)

        if wrong:
            self.odd += wrong
        elif not rules.readers[0].known and (rules or rules.readers[0].failed):
            # Without the rules for IPv4 nothing could be said that is right
            self.odd.append("the rules of iptables: those for IPv4 could not be read, so none were taken. On the host, iptables-save has to show them")
        elif not rules and rules.readers[1].failed:
            self.odd.append("the rules of ip6tables: they could not be read. On the host, ip6tables-save has to show them")
        elif rules:
            rules.make()
            self.odd += rules.odd
            self.notes += rules.notes

            for kind, name, options, words in rules.lines:
                self.add(kind, f"{self.switch.name}/{kind}/{name}", options, words)

            self.notes.append("The iptables rules of the host stay there too. After a deploy a packet has to pass both those and the ones of netconfig. When all works, take the old ones out of the script or service that loads them.")

    def labels(self, kind):
        """Return the names of the rules of a kind in their order there."""
        return [line.label for line in lines_of(self.state.facts.get("text", "")).values() if line.kind == kind]
