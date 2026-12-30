"""The plan and the import of the firewall of a Linux host.

The file on the host has the lines it was made of at its top, so what is
different can be said line by line, and an import can take them back.
"""

import ipaddress

from .firewall import places
from .imports import Import
from .lines import FIREWALL, Line, check_line, read_line
from .model import ConfigError
from .nft import Table, chains_that_drop
from .plan import Plan, Step

HEAD = "# Made by netconfig from its files. A change here is gone with its next deploy.\n"
LINE = "#: "
NAME = "#@ "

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
    """Return the names for addresses in a file on a host."""
    return dict(row.removeprefix(NAME).split(None, 1) for row in text.splitlines() if row.startswith(NAME) and len(row.split()) == 3)


class LinuxPlan:
    """The plan of one host."""

    def __init__(self, switch, config, state):
        self.switch = switch
        self.config = config
        self.state = state
        self.plan = Plan()
        self.lines = {kind: config.of_kind(kind, switch.name) for kind in FIREWALL}
        self.wanted = {kind: [line for line in lines if not line.removed] for kind, lines in self.lines.items()}

    def make(self):
        """Return the plan."""
        facts = self.state.facts
        old = facts.get("text", "")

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

    def check(self):
        """Look at each line alone, so that every error has its line."""
        for line in self.wanted["zone"]:
            # A line of a group may have both, for devices of both kinds
            if line["networks"] and not line["interfaces"]:
                self.wrong(line, f"zone {line.name}: networks= are those of OpenWrt, a Linux host needs interfaces=")

        try:
            table = Table(self.config, self.wanted)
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
        used = {}

        for lines in self.wanted.values():
            for line in lines:
                for field in ("src", "dst", "host"):
                    for part in line.list(field):
                        name = part.removeprefix("!")

                        if name.startswith("@"):
                            used[name[1:]] = self.config.addresses(name[1:], line.key)

        text = HEAD + "".join(f"{NAME}{name} {','.join(values)}\n" for name, values in used.items())
        text += "".join(f"{LINE}{without_device(line)}\n" for lines in self.wanted.values() for line in lines)
        return text + Table(self.config, self.wanted).make()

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
                self.step(f"@{name}: {names[0][name]} to {names[1][name]}")

        if [name for name in before if name in after] != [name for name in after if name in before]:
            self.step("the order of the rules of the firewall")

        if not self.plan.steps and old != new:
            self.step("the same rules, written in another way")

        if not self.plan.steps and new and not self.state.facts.get("same"):
            self.step("the table there was changed by somebody else: loaded again")

    def look_around(self):
        """Warn about what else decides on the host."""
        facts, warnings = self.state.facts, self.plan.warnings
        zones = Table(self.config, self.wanted).zones
        there = facts.get("interfaces", {})

        for name, zone in zones.interfaces.items():
            if not name.endswith("*") and name not in there:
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
            warnings.append(f"the old iptables (legacy) has rules there too, in {', '.join(facts['legacy'])}: netconfig does not see them")

        routing = self.wanted["forward"] or self.wanted["redirect"] or [line for line in self.wanted["rule"] if "router" not in (line["from"], line["to"])]
        needed = {places(self.config, line, "host")[0] for line in self.wanted["redirect"] if line["from"] != "router"}

        if routing and not facts.get("forwarding", {}).get("ipv6" if needed and all(ipaddress.ip_address(host).version == 6 for host in needed) else "ipv4"):
            warnings.append("the host does not pass packets on: net.ipv4.ip_forward is 0 (sysctl)")

        if any("socket cgroupv2" in row for row in self.plan.text.splitlines()):
            warnings.append("a mark by cgroup= holds from when the cgroup is there: it has to be there now, and at the start of the host the mark is left out when it is not")


class LinuxImport(Import):
    """The lines for one host, from the file that netconfig made there."""

    def make(self):
        """Collect all lines."""
        text = self.state.facts.get("text", "")
        used = set()

        for line in lines_of(text).values():
            if any(line.name == mine.name for mine in self.config.of_kind(line.kind, self.switch.name)):
                continue

            line = Line(line.kind, f"{self.switch.name}/{line.kind}/{line.name}", line.options)
            check_line(line, line.key)
            self.lines.append(line)
            used |= {part.removeprefix("!")[1:] for field in ("src", "dst", "host") for part in line.list(field) if part.removeprefix("!").startswith("@")}

        for name, values in names_of(text).items():
            if name in used and name not in self.config.lines_of["addresses.conf"] and name not in self.config.switches:
                # What the rules lean on comes first
                self.lines.insert(0, Line("address", name, {"is": values}))

        return self

    def labels(self, kind):
        """Return the names of the rules of a kind in their order there."""
        return [line.label for line in lines_of(self.state.facts.get("text", "")).values() if line.kind == kind]
