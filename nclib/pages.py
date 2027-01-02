"""The pages of an OpenWrt device or a Linux host: interfaces, networks, WiFi, the firewall."""


from . import qr, view
from .imports import kinds_text
from .known import closed, free_cards, in_columns, radios, suggest, takes_many
from .lines import FIREWALL, IGNORED, KINDS, NAMES, YES, Line, check_line
from .model import ConfigError
from .policy import TABLES
from .policy_page import PolicyPage, is_table
from .work import client_text

NO_KEY = "netconfig does not have its private key, so there is no QR code to scan. Such a key is kept with the saved logins"

# What a new line starts with
FRESH = {
    "interface": {"type": "bridge", "address": "none"},
    "ssid": {"security": "wpa2+wpa3"},
    "zone": {"input": "reject", "output": "accept", "forward": "reject"},
    "rule": {"do": "accept", "to": "router"},
    "redirect": {"from": "wan", "to": "lan", "proto": "tcp"},
    "nat": {"do": "masquerade", "to": "wan"},
    "mark": {"from": "lan"},
    "tunnel": {"port": "51820"},
}

MENU = (
    ("ports", "Ports and VLANs", "which VLAN is on which port"),
    ("interface", "Interfaces", "addresses, VLANs, bridges and others"),
    ("network", "Networks", "addresses and DHCP"),
    ("ssid", "WiFi", "the WiFi networks and their passwords"),
    ("radio", "Radios", "channel, width, country, power"),
    ("tunnel", "WireGuard", "tunnels to other devices and phones"),
    ("zone", "Firewall: zones", "which networks or interfaces belong together"),
    ("forward", "Firewall: forwards", "which zone may reach which"),
    ("rule", "Firewall: rules", "what is let through and what is not, rule by rule"),
    ("nat", "Firewall: NAT", "port forwards to a host inside, and which address the others see"),
    ("mark", "Firewall: marks", "packets get a number, for a route or another rule"),
    ("address", "Objects: addresses", "names for hosts and networks, the same for all devices"),
    ("service", "Objects: services", "names for protocols and ports"),
    ("time", "Objects: times", "names for days and hours"),
    ("fwgroups", "Firewall: groups", "lines that more than one device gets"),
)

# What a Linux host has of it, and what the kinds are called
LINUX = ("interface", "tunnel", *FIREWALL, *NAMES, "fwgroups")
KIND_WORDS = {"openwrt": "OpenWrt", "linux": "Linux host"}

FEET = {
    "interface": ", i ignore",
    "ssid": ", P password",
    "tunnel": ", i ignore, c the file for a phone",
}


def menu_of(kind):
    """Return the menu of a kind of device."""
    return [entry for entry in MENU if (entry[0] in LINUX if kind == "linux" else entry[0] != "interface")]


def front_of(name, line, group=""):
    """Return what stands before the name of a new line."""
    if line.kind in FIREWALL:
        return f"[{group}]/{line.kind}/" if group else f"{name}/{line.kind}/"

    return {"ssid": "", **dict.fromkeys(NAMES, ""), "tunnel": f"{line.parts[0]}/"}.get(line.kind, f"{name}/")


def fw_entries(config):
    """Return the groups of firewall rules, each with what it is for."""
    found = []

    for group in config.fw_groups:
        count = sum(line.group == group for line in config.lines_of["firewall.conf"].values())
        users = [switch.name for switch in config.switches.values() if group in switch.fw]
        found.append(f"{group}  {count} line{'' if count == 1 else 's'}, for {', '.join(users) or 'no device'}")

    return found


def client_file(work, line):
    """Return the text of the file for a phone."""
    if not line["key"]:
        raise ConfigError(f"{line.device} is set up from here, only a phone needs a file")

    work.unlock()
    return client_text(work, line)


def client_lines(work, line):
    """Return the file for a phone, under a picture of it to scan."""
    text = client_file(work, line)

    if not work.has_client_key(line):
        return [*text, "", NO_KEY]

    picture = qr.picture("\n".join(text))
    return [*picture, f"Too large for the window? It needs {len(picture) + 5} lines: use smaller letters", "", *text]


def import_lines(work, odd, notes=()):
    """Return in words what an import took, and what it did not."""
    lines = [f"In the files now: {kinds_text(work.imported)}" if work.imported else "Nothing new was found."]

    if odd:
        lines += ["", "Not taken, netconfig cannot handle these. They stay on the device as they are:"] + [f"  {one}" for one in odd]

    if notes:
        lines += ["", "Good to know:"] + [f"  {one}" for one in notes]

    return lines + ["", "Nothing was changed on the device."]


def password_there(work, line):
    """Tell whether a WiFi network needs no password to be typed."""
    if not line["security"].startswith("wpa"):
        return True

    return work.secret(f"wifi:{line.key}") is not None or bool(work.on_devices(line))


def check_password(text):
    """Look at a new password of a WiFi network."""
    if not 8 <= len(text) <= 63 or not text.isascii() or not text.isprintable():
        raise ConfigError("a WiFi password has 8 to 63 letters, digits and signs, no others like å")


class RouterPages(PolicyPage):
    """These pages. The screen itself is in ui.py."""

    def device(self, name):
        """The menu of a device."""
        chosen = 0

        while True:
            its = self.work.config.switches[name].kind
            menu = menu_of(its)
            rows = [f"{title:<26} {self.count(name, kind):<14} {text}" for kind, title, text in menu]
            chosen = self.choose(f"{name}, {KIND_WORDS[its]}", rows, chosen)

            if chosen is None:
                return

            if menu[chosen][0] == "ports":
                self.ports(self.work.config.switches[name].stack)
            elif menu[chosen][0] == "fwgroups":
                self.guard(self.fw_groups, name)
            elif is_table(menu[chosen][0]):
                self.guard(self.policy, name, menu[chosen][0])
            else:
                self.guard(self.lines, name, menu[chosen][0])

    def fw_groups(self, name):
        """Choose the groups of firewall rules that a device gets."""
        config = self.work.config
        title = f"{name} gets the lines of these groups, after its own"
        known = fw_entries(config)

        if known:
            value = self.mark_many(title, known, config.switches[name].fw, "A new group", self.wrong_groups)
        else:
            value = self.type_more(title, "The name of a new group, there is none yet", self.wrong_groups) or None

        if value is not None:
            config.put_fw(name, value)

    def which_group(self, name, kind):
        """Ask who gets a new line: the group, empty for the device alone."""
        groups = self.work.config.switches[name].fw if kind in FIREWALL else []

        if not groups:
            return ""

        chosen = self.choose(f"Who gets the new {KINDS[kind].one}?", [f"Only {name}"] + in_columns([f"All of the group {entry}" for entry in fw_entries(self.work.config) if entry.split("  ")[0] in groups]), apart=1)

        return None if chosen is None else "" if chosen == 0 else [group for group in self.work.config.fw_groups if group in groups][chosen - 1]

    def count(self, name, kind):
        """Return how many of a kind a device has, as short text."""
        if kind == "fwgroups":
            return ",".join(self.work.config.switches[name].fw) or "-"

        if kind in NAMES:
            return str(len(self.work.config.of_kind(kind)))

        if name not in self.work.states:
            return "never asked"

        if kind == "ports":
            return str(len(self.work.states[name].ports))

        rows = [row for one in TABLES.get(kind, (kind,)) for row in view.line_rows(self.work, name, one)[1]]
        waits = sum(row[3] in (view.WARN, view.BAD) for row in rows)
        return f"{len(rows)}" + (f", {waits} waiting" if waits else "")

    def lines(self, name, kind):
        """The page with the lines of one kind."""
        chosen = 0
        backdrop = self.backdrop
        kept = None

        while name in self.work.config.switches:
            kept = self.up_to_date(kept, view.line_rows, name, kind)
            head, rows = kept[1]
            waiting = sum(row[3] == view.WARN and row[0] == "line" for row in rows)
            title = f"{KINDS[kind].title} of {name}" + (f", {waiting} not on the device yet: u deploys" if waiting else "")
            title += ", NOT SAVED: S saves" if self.work.saved(name)[0] is False else ""
            foot = f"Enter change, a add, d description, D remove{FEET.get(kind, '')}, p show changes, u deploy, S save, s shell, Esc back"
            chosen = max(0, min(chosen, len(rows) - 1))
            self.list_page(title, foot, head, rows, chosen, None)

            if not rows and not self.note:
                self.put(3, 2, f"none yet: a adds a {KINDS[kind].one}")

            self.note = ""
            key = self.page_key()
            row = rows[chosen] if rows else None
            place = self.move(key, chosen, len(rows)) if rows else None

            # Any other key can change what the rows say
            kept = kept if place is not None else None

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                self.backdrop = backdrop
                return
            elif key in ("p", "u"):
                self.guard(self.changes, [name], key == "u")
            elif key == "S":
                self.guard(self.save, [name])
            elif key == "s":
                self.guard(self.shell, name)
            elif key == "a":
                self.guard(self.add_line, name, kind)
            elif row and key == "i" and kind in IGNORED:
                self.guard(self.ignore_row, name, kind, row[1])
            elif row and key == "enter" and row[0] == "there":
                self.guard(self.take, name, row[1])
            elif row and row[0] == "line":
                line = next(line for line in self.work.config.of_kind(kind) if line.key == row[1])
                self.line_key(key, name, line)

    def line_key(self, key, name, line):
        """Do what a key says for one line."""
        if key == "enter":
            self.guard(self.change_line, name, line)
        elif key == "d":
            self.guard(self.line_text, line)
        elif key == "D" or key == "delete":
            self.guard(self.remove, line)
        elif key == "P" and line.kind == "ssid":
            self.guard(self.wifi_password, line)
        elif key == "c" and line.kind == "tunnel":
            self.guard(self.client, line)

    def ignore_row(self, name, kind, one):
        """Leave the thing of a row alone, or no more; ONE is a line or its key."""
        line = one if isinstance(one, Line) else next(line for line in self.work.config.of_kind(kind, name) if line.key == one)
        self.work.ignore(name, line, not line.ignored)
        self.note = f"{line.key} " + ("is taken care of again, p shows what would change" if line.ignored else "is ignored now: netconfig leaves it alone. i takes that back")

    def ignore_some(self, names):
        """Mark in a list what is left alone; tell whether that is another now."""
        names = [name for name in names if view.ignorable(self.work, name)]
        chosen = self.choose("Of which device?", names) if len(names) > 1 else 0
        found = {line.key.removeprefix(f"{names[chosen]}/"): (line, f"{mark:<9} {view.line_words(line)}") for line, _, mark, _ in view.ignorable(self.work, names[chosen])} if names and chosen is not None else {}

        if not found:
            return False

        width = max(len(key) for key in found)
        before = [key for key, (line, _) in found.items() if line.ignored]
        marked = self.mark_many(f"What netconfig ignores on {names[chosen]}: no deploy, save or import has to do with it", [f"{key:<{width}}  {text}" for key, (_, text) in found.items()], before)

        for key in found if marked is not None else ():
            if (key in marked) != (key in before):
                self.work.ignore(names[chosen], found[key][0], key in marked)

        return marked is not None and set(marked) != set(before)

    def take(self, name, line):
        """Take one thing of a device into the files."""
        self.busy(f"Import {line.key}", "taking it into the files...", self.work.import_router, name, self.work.states[name], line.key)

        # What was read last has no passwords in it
        self.note = f"{line.key} is in the files" + (", its password stays that of the device (P sets another)" if line["security"].startswith("wpa") else "")

    def line_text(self, line):
        """Ask for the description of a line."""
        text = self.prompt(line.key, "Its description, kept here only", line.text)

        if text is not None:
            self.work.config.put(Line(line.kind, line.key, line.options, text.strip()))

    def move_rule(self, name, line, way):
        """Let a rule change places with its neighbour."""
        lines = self.work.config.of_kind(line.kind, name)
        place = next(index for index, one in enumerate(lines) if one.key == line.key) + way

        if 0 <= place < len(lines):
            self.guard(self.work.config.swap, line, lines[place])

    def remove(self, line):
        """Remove a line, from the devices too when that is wanted."""
        found = self.work.on_devices(line)

        if line.ignored:
            if self.show(f"Remove {line.key}?", ["Only the line here goes, the device keeps it.", "The next import takes it in again, while with this line it is ignored."], confirm=True):
                self.work.config.drop(line)
        elif line.removed:
            self.note = f"{line.key} is to be removed already, u does it"
        elif not found:
            if self.show(f"Remove {line.key}?", ["It is on no device, as far as is known."], confirm=True):
                self.work.config.drop(line)
        elif "card" in found.values():
            if self.show(f"Remove {line.key}?", ["It is a card, which stays as it is set now. Only the line here goes, and netconfig leaves it alone then.", "To take its address away give it address=none."], confirm=True):
                self.work.config.drop(line)
        elif "there" not in found.values():
            if self.show(f"Remove {line.key}?", [f"u removes it from {', '.join(found)} then."], confirm=True):
                self.work.config.drop(line)
        else:
            options = [f"Remove it from {', '.join(found)} as well, with the next u", "Only forget it here, the device keeps it"]
            chosen = self.choose(f"Remove {line.key}?", options)

            if chosen == 0:
                self.work.config.put(Line(line.kind, line.key, dict(line.options, remove="yes"), line.text))
            elif chosen == 1:
                self.work.config.drop(line)

    # Adding and changing

    def add_line(self, name, kind, beside=None):
        """Ask for a new line; returns its name.

        BESIDE is the line it goes next to, and whether below it.
        """
        options = dict(FRESH.get(kind, {}))

        if kind == "interface":
            chosen = self.choose(f"A new interface of {name}", ["A bridge    joins cards, VLANs and virtual machines", "A VLAN      tagged frames on a card or a bridge", "A dummy     has no cable, only an address of the host", "A card      that is there and has no line yet"])

            if chosen is None:
                return None

            options["type"] = ("bridge", "vlan", "dummy", "")[chosen]

        if kind == "ssid":
            options["on"] = name

        if kind == "tunnel":
            return self.add_member(name)

        group = beside[0].group if beside else self.which_group(name, kind)
        return None if group is None else self.form(name, Line(kind, "", options), group=group, beside=beside)

    def change_line(self, name, line):
        """Change a line; returns its name. One that was to be removed stays then."""
        options = {key: value for key, value in line.options.items() if key != "remove"}
        return self.form(name, Line(line.kind, line.key, options, line.text), line.key)

    def add_member(self, name):
        """Add a member to a tunnel, or start one."""
        mine = [line.parts[0] for line in self.work.config.of_kind("tunnel", name) if line.device == name and not line["key"]]
        options = [f"{name} gets a tunnel, or joins that of another device"]

        if mine:
            options += ["A phone or a computer, a key for it is made here", "Another one that is not set up here, you have its public key"]

        kind = self.choose("WireGuard", options)

        if kind is None:
            return

        if kind == 0:
            there = sorted({line.parts[0] for line in self.work.config.of_kind("tunnel")} - set(mine))
            tunnel = self.pick("The tunnel", "The name of the tunnel, like vpn", there)

            if tunnel:
                self.form(name, Line("tunnel", f"{tunnel}/{name}", dict(FRESH["tunnel"])))

            return

        tunnel = mine[0] if len(mine) == 1 else self.pick("The tunnel", "Which tunnel", mine, only=True)
        other = self.prompt("WireGuard", "A name for it, like phone") if tunnel else None

        if not other:
            return

        line = Line("tunnel", f"{tunnel}/{other.strip()}", {"via": name})

        if kind == 2:
            self.form(name, line)
            return

        address = self.prompt(line.key, "Its address inside the tunnel, as ADDRESS/LENGTH")
        full = self.choose(line.key, ["Only what is for the networks behind the tunnel goes through it", "Everything goes through it, the internet as well"]) if address else None

        if full is not None:
            line = self.busy("WireGuard", f"making a key for {line.key}...", self.work.add_client, tunnel, other.strip(), {"via": name, "address": address.strip(), "full": "yes" if full else ""})
            self.note = f"{line.key} is made: u deploys it, then c shows the file for it"

    def form(self, name, line, old=None, group="", only=None, beside=None):
        """Let the fields of a line be edited until all is right; returns its name.

        ONLY has the fields to show when that is not all of them, BESIDE is
        for a new line that goes next to another one.
        """
        kind = KINDS[line.kind]
        named = only is None
        fields = [field for field in kind.fields if named or field.key in only]
        chosen = 0
        wrong = ""

        while True:
            shown = "" if line.key else "(needed)"
            rows = [("Name", line.key.split("/")[-1] if line.kind != "tunnel" else line.key, shown)] if named else []
            rows += [(field.label, line[field.key], "(needed)" if field.needed and not line[field.key] else "") for field in fields]
            rows += [("Description", line.text, "")] if named else []
            lines = [(f"{label:<20} {value or note:<44}", view.PLAIN) for label, value, note in rows]
            lines.append((f"{'Done':<65}", view.GOOD))
            field = fields[chosen - named] if 0 <= chosen - named < len(fields) else None
            help_text = wrong or (field.help if field else "")
            lines += [("", view.PLAIN), (help_text, view.BAD if wrong else view.PLAIN)]
            count = len(lines) - 2
            room = max(1, self.window.getmaxyx()[0] - 6)
            top = max(0, min(chosen - room // 2, len(lines) - room))
            self.box(f"{old or 'New ' + kind.one + (f' for [{group}]' if group else '')}", "Enter change, Delete clear, Down to Done, Esc cancel", lines, top, chosen)
            key = self.key()
            place = self.move(key, chosen, count)

            if place is not None:
                chosen, wrong = place, ""
            elif key in ("esc", "left", "q"):
                return None
            elif key == "delete" and field:
                line.options.pop(field.key, None)
            elif key == "enter" and chosen == count - 1:
                try:
                    self.finish(name, line, old, beside)
                    return line.key
                except ConfigError as error:
                    wrong = str(error).removeprefix(f"{line.key}: ")
            elif key == "enter":
                wrong = self.edit_field(name, line, field, named and chosen == 0, line.group or group)
                chosen += not wrong

    def edit_field(self, name, line, field, is_name, group=""):
        """Ask for one field; returns what is wrong with the answer."""
        if is_name:
            # A radio is there already, so its name is one of the device
            known = radios(self.work.states.get(name)) if line.kind == "radio" else []

            if line.kind == "interface" and not line["type"]:
                known = free_cards(self.work.config, name, self.work.states.get(name), lambda kind: self.there(name, kind))

            text = self.pick(KINDS[line.kind].one, "Which radio" if line.kind == "radio" and known else "Which card" if known else "Its name, like br0 or eth0.30" if line.kind == "interface" else "Its name", known, line.name)

            if text:
                line.key = front_of(name, line, group) + text.strip()

            return ""

        if not field:
            text = self.prompt(line.key or KINDS[line.kind].one, "Its description, kept here only", line.text)
            line.text = line.text if text is None else text.strip()
            return ""

        if field.choices == YES:
            line.options[field.key] = "" if line[field.key] else "yes"
            return ""

        title = f"{field.label}: {field.help}" if field.help else field.label
        known = suggest(self.work, name, line, field, lambda kind: self.there(name, kind))

        if takes_many(line, field) and known:
            value = self.mark_many(title, known, line.list(field.key), None if closed(line, field) else "Type another", field.wrong)
            value = None if value is None else ",".join(value)
        else:
            value = self.pick(field.label, title, known, line[field.key], closed(line, field), not field.needed)

        if value is None:
            return ""

        value = value.strip()
        wrong = field.wrong(value) if value else ""

        if not wrong:
            line.options[field.key] = value

        return wrong

    def there(self, name, kind):
        """Return what only the device has of a kind."""
        return [line for line in self.work.there(name).lines if line.kind == kind] if name in self.work.states else []

    def finish(self, name, line, old, beside=None):
        """Write a line that was edited."""
        if not line.key:
            raise ConfigError("it needs a name")

        line.options = {key: value for key, value in line.options.items() if value}
        check_line(line, line.key)
        file = self.work.config.lines_of[KINDS[line.kind].file]

        if line.key != old and line.key in file:
            raise ConfigError(f"{line.key} is there already")

        # First, as the saved password has to go along to the new name
        if old and old != line.key and line.kind in ("ssid", "tunnel"):
            self.unlock()

        if beside:
            self.work.config.put_beside(line, *beside)
        else:
            self.work.config.put(line, old)

        if old and old != line.key:
            self.busy(f"Rename {old}", "taking its password along...", self.work.rename_secret, line.kind, old, line.key)

        if line.kind == "ssid" and not password_there(self.work, line):
            self.wifi_password(line)

    # Passwords

    def wifi_password(self, line):
        """Ask for the password of a WiFi network."""
        if not line["security"].startswith("wpa"):
            raise ConfigError(f"{line.key} has no password, its security is {line['security']}")

        # First, so that the two passwords are not mixed up
        self.unlock()
        saved = self.work.secret(f"wifi:{line.key}")
        text = self.prompt(f"WiFi {line['ssid']}", "Its password, 8 to 63 characters. It is shown here", saved if isinstance(saved, str) else "")

        if not text:
            return

        check_password(text)
        self.busy(f"WiFi {line['ssid']}", "saving the password...", self.work.put_secret, f"wifi:{line.key}", text)
        self.note = "the password is set, u deploys it" + ("" if self.work.logins.is_open else ". It is NOT saved here, only used until netconfig ends")

    def client(self, line):
        """Show the file for a phone, as a picture too."""
        self.show(f"WireGuard for {line.name}", self.busy(f"WireGuard for {line.name}", "making its file...", client_lines, self.work, line))
