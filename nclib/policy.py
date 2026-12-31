"""The rules of a firewall as a table: one rule in a row, one thing in a cell.

A cell has objects in it: zones, names for addresses, services and times, or
plain values. The table is another way to look at firewall.conf, nothing more:
what a cell gets is written as the usual fields of the line.
"""

import dataclasses
import re

from . import view
from .firewall import protocols
from .lines import ANY, FIREWALL, ICMPS, KINDS, NAMES, ROUTER, Line, check_line, is_services
from .model import ConfigError

# The tables, each with the kinds of lines in it
TABLES = {"rule": ("rule",), "nat": ("redirect", "nat"), "mark": ("mark",)}

# What the fields are called that share a cell of their own
RULE_MORE = ("log", "limit", "mark", "family", "state", "cast", "sport", "cut", "name")
MARK_MORE = ("mark", "user", "cgroup", "family", "sport", "name")

# How many values of an object are told
SHOWN = 12


@dataclasses.dataclass(frozen=True)
class Column:
    """A column, with the fields that each kind of line has in it."""

    key: str
    title: str
    fields: dict
    help: str = ""


def same(kinds, *fields):
    """Return the same fields for several kinds."""
    return dict.fromkeys(kinds, fields)


BOTH = TABLES["nat"]

COLUMNS = {
    "rule": (
        Column("name", "Name", same(("rule",))),
        Column("from", "From", same(("rule",), "from"), "the zone it comes from"),
        Column("src", "Source", same(("rule",), "src"), "the address it comes from"),
        Column("to", "To", same(("rule",), "to"), "the zone it goes to"),
        Column("dst", "Destination", same(("rule",), "dst"), "the address it goes to"),
        Column("service", "Service", same(("rule",), "service"), "protocol and port"),
        Column("do", "Action", same(("rule",), "do")),
        Column("time", "Time", same(("rule",), "time"), "when it holds"),
        Column("more", "Options", same(("rule",), *RULE_MORE), "log, limit, a mark, the IP version and more"),
        Column("text", "Comment", same(("rule",)), "kept here only"),
    ),
    "nat": (
        Column("name", "Name", same(BOTH)),
        Column("from", "From", {"redirect": ("from",)}, "the zone it comes from"),
        Column("src", "Source", same(BOTH, "src"), "the address it comes from"),
        Column("to", "To", same(BOTH, "to"), "the zone it goes to"),
        Column("dst", "Destination", same(BOTH, "dst"), "the address it goes to, before anything is changed"),
        Column("service", "Service", same(BOTH, "service"), "protocol and port, before anything is changed"),
        Column("newsrc", "New source", {"nat": ("do", "address")}, "the address the others see it come from"),
        Column("newdst", "New destination", {"redirect": ("host",)}, "the host inside that gets it"),
        Column("newport", "New port", same(BOTH, "toport"), "of a port forward the one at the host, of a NAT rule the one it comes from"),
        Column("time", "Time", {"redirect": ("time",)}, "when it holds"),
        Column("more", "Options", {"redirect": ("mark", "name"), "nat": ("mark", "family", "name")}, "a mark, the IP version, its name on the device"),
        Column("text", "Comment", same(BOTH), "kept here only"),
    ),
    "mark": (
        Column("name", "Name", same(("mark",))),
        Column("from", "From", same(("mark",), "from"), "the zone it comes from"),
        Column("src", "Source", same(("mark",), "src"), "the address it comes from"),
        Column("to", "To", same(("mark",), "to"), "the zone it goes to; empty is before the way is chosen"),
        Column("dst", "Destination", same(("mark",), "dst"), "the address it goes to"),
        Column("service", "Service", same(("mark",), "service"), "protocol and port"),
        Column("set", "Set mark", same(("mark",), "set")),
        Column("time", "Time", same(("mark",), "time"), "when it holds"),
        Column("more", "Options", same(("mark",), *MARK_MORE), "another mark, the user, the IP version and more"),
        Column("text", "Comment", same(("mark",)), "kept here only"),
    ),
}

# The cells that take objects, more than one of them, and a not
OBJECTS = {"src": "address", "dst": "address", "service": "service", "time": "time"}
NEGATED = ("src", "dst", "time")
ZONES = ("from", "to")

# What an option is called in its cell
SHORT = {
    "log": "log", "limit": "at most {}", "mark": "has mark {}", "family": "{}", "state": "{}", "cast": "{}", "sport": "from port {}", "cut": "cuts open ones",
    "name": "there: {}", "user": "user {}", "cgroup": "cgroup {}",
}


@dataclasses.dataclass
class Item:
    """One thing in a cell."""

    text: str
    value: str = ""

    # any, zone, name, value, action, option or none
    sort: str = "value"
    title: str = ""

    @property
    def no(self):
        """Tell whether it is about all but this."""
        return self.value.startswith("!")


@dataclasses.dataclass
class Row:
    """A row: a rule, a heading, or what holds after all rules."""

    # rule, there (only on the device), head or fixed
    sort: str
    cells: dict
    line: object = None
    number: int = 0
    label: str = ""
    mark: str = ""
    colour: str = view.PLAIN
    why: str = ""


def table_of(kind):
    """Return the table that a kind of line is in, empty for none."""
    return next((table for table, kinds in TABLES.items() if kind in kinds), "")


def column_of(kind, key):
    """Return a column of the table of a kind."""
    found = next((column for column in COLUMNS.get(table_of(kind), ()) if column.key == key), None)

    if not found:
        raise ConfigError(f"a {KINDS[kind].one} has no {key}")

    return found


def fields_of(kind, key):
    """Return the fields that a cell is for, none when it has none."""
    return column_of(kind, key).fields.get(kind, ())


# Services: the files have them in two ways, a cell in one


def plain_services(line):
    """Tell whether protocol and port can be written as services."""
    return not line["sport"] and "!" not in line["port"]


def services_of(line):
    """Return the services of a line, none for all of them."""
    if line["service"]:
        return line.list("service")

    if not line["proto"] and line.kind in ("nat", "mark"):
        return []

    # Without a word about it a rule is for tcp and udp
    protos = line.list("proto") if line["proto"] and "tcpudp" not in line.list("proto") else sorted(protocols(line.list("proto")))

    if protocols(protos) == {"all"}:
        return []

    found = []

    for proto in protos:
        what = line.list("port") if proto in ("tcp", "udp") else line.list("icmp") if proto in ICMPS else []
        found += [f"{proto}/{one}" for one in what] or [proto]

    return found


def with_services(line, values):
    """Return the options of a line for these services.

    What fits in proto=, port= and icmp= is written there, unless the line has
    service= already. So a line that others can read stays like that.
    """
    if not plain_services(line):
        raise ConfigError("it has a port with a ! or a port that it comes from: that goes in all fields only")

    options = {key: value for key, value in line.options.items() if key not in ("service", "proto", "port", "icmp")}

    if not values:
        return {**options, "proto": "any"} if line.kind in ("rule", "redirect") else options

    plain = [value for value in values if not value.startswith("@")]

    if any(value.startswith("!") for value in values):
        raise ConfigError("services have no !: a rule above this one can take some out")

    if plain and is_services(",".join(plain)):
        raise ConfigError(is_services(",".join(plain)))

    if len(plain) == len(values) and not line["service"]:
        ports = {}

        for value in values:
            proto, _, what = value.partition("/")
            ports.setdefault(proto, []).append(what)

        every = list(ports.values())

        if all(sorted(one) == sorted(every[0]) for one in every) and ("" not in every[0] or len(every[0]) == 1) and len({proto in ICMPS for proto in ports}) == 1:
            what = ",".join(filter(None, every[0]))
            return {**options, "proto": ",".join(ports), "icmp" if next(iter(ports)) in ICMPS else "port": what}

    return {**options, "service": ",".join(values)}


# Cells


def meaning(config, kind, value):
    """Return what an object stands for, as short text."""
    name = value.removeprefix("!")

    if not name.startswith("@"):
        return ""

    try:
        found = config.named(kind, name[1:], name)
    except ConfigError as error:
        return str(error)

    return ", ".join(found[:SHOWN]) + (f" and {len(found) - SHOWN} more" if len(found) > SHOWN else "")


def objects(config, kind, values):
    """Return values as the things in a cell."""
    found = []

    for value in values:
        name = value.removeprefix("!")
        text = name.removeprefix("@")
        found.append(Item(("not " if name != value else "") + text, value, "name" if name != text else "value", meaning(config, kind, value)))

    return found or [Item("Any", "", "any")]


def zone_items(names):
    """Return zones as the things in a cell."""
    return [Item("Any", "", "any") if name == ANY else Item(name, name, "zone") for name in names]


def cell_items(config, line, key):
    """Return what is in the cell of a line."""
    fields = fields_of(line.kind, key)

    if key == "name":
        return [Item(line.name, line.name)]

    if key == "text":
        return [Item(line.text, line.text)] if line.text else []

    if not fields:
        return [Item("-", "", "none", f"a {KINDS[line.kind].one} has none")]

    if key == "service":
        if plain_services(line):
            return objects(config, "service", services_of(line))

        protos = "+".join(sorted(protocols(line.list("proto"))))
        return [Item(f"{protos} {line['port'].replace('!', 'not ')}".strip(), line["port"])]

    if key in OBJECTS:
        return objects(config, OBJECTS[key], line.list(key))

    if key in ZONES:
        return zone_items(line.list(key)) or [Item("-", "", "none", "it is set before the way is chosen" if line.kind == "mark" else "")]

    if key == "do":
        return [Item(line["do"], line["do"], "action")]

    if key == "newsrc":
        return [Item({"masquerade": "that of the interface", "keep": "as it is"}.get(line["do"], line["address"] or "as it is"), line["do"], "action")]

    if key == "newdst":
        return objects(config, "address", line.list("host"))

    if key == "newport":
        return [Item(line["toport"], line["toport"])] if line["toport"] else [Item("the same", "", "none")]

    if key == "more":
        return [Item(SHORT[field].format(line[field]) + (f": {line[field]}" if field == "log" and line[field] != "yes" else ""), line[field], "option") for field in fields if line[field]]

    return [Item(line[key], line[key])]


def cells_of(config, line):
    """Return all cells of a line, by their column."""
    return {column.key: cell_items(config, line, column.key) for column in COLUMNS[table_of(line.kind)]}


def values_of(line, key):
    """Return the values of a cell that takes several, as they are written."""
    if key == "service":
        return services_of(line)

    return [] if line[key] == ANY else line.list(key)


def takes_objects(kind, key):
    """Tell whether a cell takes several values that can be dropped on it."""
    return bool(fields_of(kind, key)) and (key in OBJECTS or (key in ZONES and kind in ("rule", "mark")))


def in_order(line, options):
    """Return a line with other options, in the order of its fields."""
    keys = [field.key for field in KINDS[line.kind].fields] + ["remove"]
    return Line(line.kind, line.key, {key: options[key] for key in keys if options.get(key)}, line.text)


def with_cell(line, key, values):
    """Return a line with other values in one of its cells."""
    if not takes_objects(line.kind, key):
        raise ConfigError(f"a {KINDS[line.kind].one} takes no objects there")

    values = list(dict.fromkeys(values))

    if key == "service":
        found = in_order(line, with_services(line, values))
    else:
        # A zone has to be said, an empty cell is for every one
        word = ANY if key in ZONES and not (line.kind == "mark" and key == "to") else ""
        found = in_order(line, {**line.options, key: ",".join(values) or word})

    check_line(found, found.key)
    return found


def switched(line, off):
    """Return a line that is switched off, or on again."""
    return in_order(line, {**line.options, "off": "yes" if off else ""})


def negated(values):
    """Return values with a ! before each, or without when all have one."""
    if values and all(value.startswith("!") for value in values):
        return [value.removeprefix("!") for value in values]

    return [value if value.startswith("!") else f"!{value}" for value in values]


def with_not(line, key):
    """Return a line that is about all but what is in a cell, or the other way round."""
    if key not in NEGATED or not fields_of(line.kind, key):
        raise ConfigError("only source, destination and time can be turned into all but these")

    values = values_of(line, key)

    if not values:
        raise ConfigError("it is Any: put something in first")

    return with_cell(line, key, negated(values))


# New rules


def free_name(config, front, base):
    """Return a name that no line with this front has yet: BASE and a number."""
    base = re.sub(r"[-_]?[0-9]+$", "", base) or base
    used = set(config.lines_of["firewall.conf"])
    number = 1

    while f"{front}{base}{number}" in used:
        number += 1

    return f"{base}{number}"


def blank_rule(config, name, near=None):
    """Return a new rule that does nothing yet, for the place next to another one."""
    front = near.front if near else f"{name}/rule/"
    return Line("rule", front + free_name(config, front, "rule"), {"do": "drop", "from": ANY, "to": ANY, "proto": "any", "off": "yes"})


def copy_of(config, line):
    """Return the same line with a name of its own."""
    # Two rules with one name on the device could not be told apart
    options = {key: value for key, value in line.options.items() if key not in ("name", "remove")}
    return Line(line.kind, line.front + free_name(config, line.front, line.name), options, line.text)


# The table


def heading(text):
    """Return a row that is a heading."""
    return Row("head", {}, label=text)


def table_rows(work, name, table):
    """Return the rows of a table for a device."""
    rows = []
    own, only = [], []
    number = 0

    for kind in TABLES[table]:
        facts = view.line_facts(work, name, kind)
        own += [(kind, fact) for fact in facts if fact[1]]
        only += [(kind, fact) for fact in facts if not fact[1]]

    before = None

    for kind, (line, _, label, mark, colour, why) in own:
        part = kind, line.group

        if part != before:
            title = KINDS[kind].title if len(TABLES[table]) > 1 else f"Of {name}" if line.group or any(one.group for _, (one, *_) in own) else ""
            title = f"{title}: all of the group {line.group}" if line.group and len(TABLES[table]) > 1 else f"All of the group {line.group}" if line.group else title
            rows += [heading(title)] if title else []
            before = part

        number += 1
        rows.append(Row("rule", cells_of(work.config, line), line, number, label, mark, colour, why))

    if only:
        rows.append(heading(f"Only on {name}, not in the files. There they may stand before the others"))
        rows += [Row("there", cells_of(work.config, line), line, 0, label, mark, colour, why) for _, (line, _, label, mark, colour, why) in only]

    after = fixed_rows(work, name, table)
    return rows + ([heading("After the rules")] + after if after else [])


def fixed(cells, why, line=None, text=""):
    """Return a row for what holds without a rule."""
    return Row("fixed", {"name": [Item(text, "", "none")] if text else [], **cells}, line, why=why)


def fixed_rows(work, name, table):
    """Return what holds for the packets that no rule fits: forwards and zones."""
    state = work.states.get(name)
    more = work.there(name).lines if state else []

    def every(kind):
        """Return the lines of a kind, with those that only the device has."""
        return [line for line in work.config.of_kind(kind, name) + [one for one in more if one.kind == kind] if not line.removed]

    zones = every("zone")
    open_any = [Item("Any", "", "any")]
    rows = []

    if table == "nat":
        masked = [zone.name for zone in zones if zone["masq"]]

        if masked:
            rows.append(fixed({"to": zone_items(masked), "src": open_any, "dst": open_any, "service": open_any, "newsrc": [Item("that of the interface", "", "action")], "more": [Item("ipv4", "", "option")]}, "from masq=yes of the zone", text="zones"))

    if table != "rule":
        return rows

    def row(sources, targets, do, why, line=None, text="zones"):
        """Return one of the rows of the rules."""
        return fixed({"from": sources, "to": targets, "src": open_any, "dst": open_any, "service": open_any, "do": [Item(do, do, "action")]}, why, line, text)

    for line in every("forward"):
        rows.append(row(zone_items([line["from"]]), zone_items([line["to"]]), "accept", "a forward between zones" + (f": {line.text}" if line.text else ""), line, line.name))

    sources = list(dict.fromkeys(line["from"] for line in every("redirect") if not line["off"] and line["from"] != ROUTER))

    if sources:
        rows.append(row(zone_items(sources), [Item("port forwards", "", "none")], "accept", "what a port forward sends on is let through, when no rule stops it", text="NAT"))

    for way, why in (("input", "what goes to the device itself"), ("output", "what the device sends itself"), ("forward", "between the networks of one zone")):
        for do in ("accept", "reject", "drop"):
            its = zone_items([zone.name for zone in zones if zone[way] == do])

            if its:
                sides = {"input": (its, zone_items([ROUTER])), "output": (zone_items([ROUTER]), its), "forward": (its, [Item("the same zone", "", "none")])}[way]
                rows.append(row(*sides, do, f"{why}: {way}= of the zone"))

    if len(zones) > 1:
        rows.append(row(open_any, [Item("another zone", "", "none")], "stop", "to another zone goes only what a rule or a forward lets through"))

    return rows


# The objects


def object_groups(work, name):
    """Return what can be put into the cells of a device, by what it is.

    Each is (sort, title, entries); an entry is (value, name, text, line). The
    line is there for what can be changed as an object.
    """
    config = work.config
    more = [line for line in work.there(name).lines if line.kind in ("zone", "network")] if name in work.states else []
    zones = list(dict.fromkeys(line.name for line in config.of_kind("zone", name) + [one for one in more if one.kind == "zone"]))
    found = [("zone", "Zones", [(ROUTER, ROUTER, "the device itself", None)] + [(zone, zone, "", None) for zone in zones])]
    lines = {kind: config.of_kind(kind) for kind in NAMES}

    for kind, title in (("address", "Addresses"), ("service", "Services"), ("time", "Times")):
        found.append((kind, title, [(f"@{line.name}", line.name, line.text or line["is"], line) for line in lines[kind]]))

    taken = {line.name for line in lines["address"]}
    found.append(("device", "Devices", [(f"@{one}", one, config.switches[one].address, None) for one in config.switches if one not in taken and not meaning_fails(config, one)]))
    return found


def meaning_fails(config, name):
    """Tell whether a device cannot be used as an address."""
    try:
        config.named("address", name, name)
    except ConfigError:
        return True

    return False


def users_of(config, line):
    """Return the lines that have an object in them."""
    fields = ("is", *NAMES[line.kind])
    lines = config.of_kind(line.kind) + [one for kind in FIREWALL for one in config.of_kind(kind)]
    return [one for one in lines if any(part.removeprefix("!") == f"@{line.name}" for field in fields for part in one.list(field))]
