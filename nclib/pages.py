"""The pages of an OpenWrt device: networks, WiFi, WireGuard, the firewall."""

import shutil
import subprocess

from . import view
from .imports import kinds_text
from .lines import KINDS, YES, Line, check_line
from .model import ConfigError
from .work import client_text

# What a new line starts with
FRESH = {
    "ssid": {"security": "wpa2+wpa3"},
    "zone": {"input": "reject", "output": "accept", "forward": "reject"},
    "rule": {"do": "accept", "to": "router"},
    "redirect": {"from": "wan", "to": "lan", "proto": "tcp"},
    "tunnel": {"port": "51820"},
}

MENU = (
    ("ports", "Ports and VLANs", "which VLAN is on which port"),
    ("network", "Networks", "addresses and DHCP"),
    ("ssid", "WiFi", "the WiFi networks and their passwords"),
    ("radio", "Radios", "channel, width, country, power"),
    ("tunnel", "WireGuard", "tunnels to other devices and phones"),
    ("zone", "Firewall: zones", "which networks belong together"),
    ("forward", "Firewall: forwards", "which zone may reach which"),
    ("rule", "Firewall: rules", "single things that are let in or not"),
    ("redirect", "Firewall: port forwards", "from the internet to a host inside"),
)

FEET = {
    "ssid": ", P password",
    "tunnel": ", c the file for a phone",
    "rule": ", + - move it",
}


class RouterPages:
    """These pages. The screen itself is in ui.py."""

    def device(self, name):
        """The menu of a device."""
        chosen = 0

        while True:
            rows = [f"{title:<26} {self.count(name, kind):<14} {text}" for kind, title, text in MENU]
            chosen = self.choose(f"{name}, OpenWrt", rows, chosen)

            if chosen is None:
                return

            if MENU[chosen][0] == "ports":
                self.ports(self.work.config.switches[name].stack)
            else:
                self.guard(self.lines, name, MENU[chosen][0])

    def count(self, name, kind):
        """Return how many of a kind a device has, as short text."""
        if name not in self.work.states:
            return "never asked"

        if kind == "ports":
            return str(len(self.work.states[name].ports))

        rows = view.line_rows(self.work, name, kind)[1]
        waits = sum(row[3] in (view.WARN, view.BAD) for row in rows)
        return f"{len(rows)}" + (f", {waits} waiting" if waits else "")

    def lines(self, name, kind):
        """The page with the lines of one kind."""
        chosen = 0
        backdrop = self.backdrop

        while True:
            head, rows = view.line_rows(self.work, name, kind)
            waiting = sum(row[3] == view.WARN and row[0] == "line" for row in rows)
            title = f"{KINDS[kind].title} of {name}" + (f", {waiting} not on the device yet: u deploys" if waiting else "")
            title += ", NOT SAVED: s saves" if self.work.saved(name)[0] is False else ""
            foot = f"Enter change, a add, d description, D remove{FEET.get(kind, '')}, p show changes, u deploy, s save, Esc back"
            chosen = max(0, min(chosen, len(rows) - 1))
            self.list_page(title, foot, head, rows, chosen, None)

            if not rows and not self.note:
                self.put(3, 2, f"none yet: a adds a {KINDS[kind].one}")

            self.note = ""
            key = self.key()
            row = rows[chosen] if rows else None
            place = self.move(key, chosen, len(rows)) if rows else None

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                self.backdrop = backdrop
                return
            elif key in ("p", "u"):
                self.guard(self.changes, [name], key == "u")
            elif key == "s":
                self.guard(self.save, [name])
            elif key == "a":
                self.guard(self.add_line, name, kind)
            elif row and key == "enter" and row[0] == "there":
                self.guard(self.take, name, row[1])
            elif row and row[0] == "line":
                line = next(line for line in self.work.config.of_kind(kind) if line.key == row[1])
                chosen += self.line_key(key, name, line) or 0

    def line_key(self, key, name, line):
        """Do what a key says for one line; returns how far the row moves."""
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
        elif key in ("+", "-") and line.kind == "rule":
            return self.move_rule(name, line, 1 if key == "+" else -1)

        return 0

    def take(self, name, line):
        """Take one thing of a device into the files."""
        self.work.import_router(name, self.work.states[name], line.key)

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

        if not 0 <= place < len(lines):
            return 0

        self.guard(self.work.config.swap, line, lines[place])
        return way

    def remove(self, line):
        """Remove a line, from the devices too when that is wanted."""
        found = self.work.on_devices(line)

        if line.removed:
            self.note = f"{line.key} is to be removed already, u does it"
        elif not found:
            if self.show(f"Remove {line.key}?", ["It is on no device, as far as is known."], confirm=True):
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

    def add_line(self, name, kind):
        """Ask for a new line."""
        options = dict(FRESH.get(kind, {}))

        if kind == "ssid":
            options["on"] = name

        if kind == "tunnel":
            self.add_member(name)
            return

        self.form(name, Line(kind, "", options))

    def change_line(self, name, line):
        """Change a line. One that was to be removed stays then."""
        options = {key: value for key, value in line.options.items() if key != "remove"}
        self.form(name, Line(line.kind, line.key, options, line.text), line.key)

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

        tunnel = mine[0] if len(mine) == 1 else self.pick("The tunnel", "Its name", mine)
        other = self.prompt("WireGuard", "A name for it, like phone") if tunnel else None

        if not other:
            return

        line = Line("tunnel", f"{tunnel}/{other.strip()}", {"via": name})

        if kind == 2:
            self.form(name, line)
            return

        address = self.prompt(line.key, "Its address inside the tunnel, like 10.0.99.10/32")
        full = self.choose(line.key, ["Only what is for the networks behind the tunnel goes through it", "Everything goes through it, the internet as well"]) if address else None

        if full is not None:
            line = self.work.add_client(tunnel, other.strip(), {"via": name, "address": address.strip(), "full": "yes" if full else ""})
            self.note = f"{line.key} is made: u deploys it, then c shows the file for it"

    def form(self, name, line, old=None):
        """Let the fields of a line be edited until all is right."""
        kind = KINDS[line.kind]
        chosen = 0
        wrong = ""

        while True:
            shown = "" if line.key else "(needed)"
            rows = [("Name", line.key.split("/")[-1] if line.kind != "tunnel" else line.key, shown)]
            rows += [(field.label, line[field.key], "(needed)" if field.needed and not line[field.key] else "") for field in kind.fields]
            rows += [("Description", line.text, "")]
            lines = [(f"{label:<20} {value or note:<44}", view.PLAIN) for label, value, note in rows]
            lines.append((f"{'Done':<65}", view.GOOD))
            field = kind.fields[chosen - 1] if 0 < chosen <= len(kind.fields) else None
            help_text = wrong or (field.help if field else "")
            lines += [("", view.PLAIN), (help_text, view.BAD if wrong else view.PLAIN)]
            count = len(lines) - 2
            room = max(1, self.window.getmaxyx()[0] - 6)
            top = max(0, min(chosen - room // 2, len(lines) - room))
            self.box(f"{old or 'New ' + kind.one}", "Enter change, Delete clear, Down to Done, Esc cancel", lines, top, chosen)
            key = self.key()
            place = self.move(key, chosen, count)

            if place is not None:
                chosen, wrong = place, ""
            elif key in ("esc", "left", "q"):
                return
            elif key == "delete" and field:
                line.options.pop(field.key, None)
            elif key == "enter" and chosen == count - 1:
                try:
                    self.finish(name, line, old)
                    return
                except ConfigError as error:
                    wrong = str(error).removeprefix(f"{line.key}: ")
            elif key == "enter":
                wrong = self.edit_field(name, line, field, chosen == 0)
                chosen += not wrong

    def edit_field(self, name, line, field, is_name):
        """Ask for one field; returns what is wrong with the answer."""
        if is_name:
            text = self.prompt(KINDS[line.kind].one, "Its name", line.name)

            if text:
                front = {"ssid": "", "tunnel": f"{line.parts[0]}/", "network": f"{name}/", "radio": f"{name}/"}.get(line.kind, f"{name}/{line.kind}/")
                line.key = front + text.strip()

            return ""

        if not field:
            text = self.prompt(line.key or KINDS[line.kind].one, "Its description, kept here only", line.text)
            line.text = line.text if text is None else text.strip()
            return ""

        if field.choices == YES:
            line.options[field.key] = "" if line[field.key] else "yes"
            return ""

        title = f"{field.label}: {field.help}" if field.help else field.label
        known = list(field.choices) or self.suggest(name, line, field)
        value = self.pick(field.label, title, known, line[field.key], bool(field.choices), not field.needed, field.key in ("networks", "on"))

        if value is None:
            return ""

        value = value.strip()
        wrong = field.wrong(value) if value else ""

        if not wrong:
            line.options[field.key] = value

        return wrong

    def suggest(self, name, line, field):
        """Return the values that are likely, with a text after two spaces."""
        config = self.work.config

        if field.key == "vlan":
            return [f"{vid}  {vlan.name} {vlan.description}".rstrip() for vid, vlan in sorted(config.vlans_of(config.switches[name]).items())]

        if field.key in ("from", "to"):
            zones = [one.name for one in config.of_kind("zone", name)] + [one.name for one in self.there(name, "zone")]
            return (["router  the router itself"] if line.kind == "rule" else []) + zones + (["any  every zone"] if line.kind == "rule" else [])

        if field.key == "networks":
            return [one.name for one in config.of_kind("network", name)] + [one.name for one in self.there(name, "network")] + [one["interface"] or one.parts[0] for one in config.of_kind("tunnel", name) if one.device == name]

        if field.key == "on":
            return ["all  every OpenWrt device"] + [one.name for one in config.switches.values() if one.kind == "openwrt"]

        return []

    def there(self, name, kind):
        """Return what only the device has of a kind."""
        return [line for line in self.work.there(name).lines if line.kind == kind] if name in self.work.states else []

    def pick(self, title, question, known, value="", only=False, empty=False, many=False):
        """Let one of the known values be chosen, or type another one.

        ONLY is for when there are no others, EMPTY for when none is fine and
        MANY for when there can be more than one.
        """
        other = "Type another, or more than one with commas" if many else "Type another"
        rows = list(known) + ([] if only else [other]) + (["(empty)"] if empty and known else [])

        if not known:
            return self.prompt(title, question, value)

        now = next((index for index, row in enumerate(rows) if row.split("  ")[0] == value), len(known) if value and not only else 0)
        chosen = self.choose(question, rows, now)

        if chosen is None:
            return None

        if rows[chosen] == "(empty)":
            return ""

        return self.prompt(title, question, value) if rows[chosen] == other else rows[chosen].split("  ")[0]

    def finish(self, name, line, old):
        """Write a line that was edited."""
        if not line.key:
            raise ConfigError("it needs a name")

        line.options = {key: value for key, value in line.options.items() if value}
        check_line(line, line.key)
        file = self.work.config.lines_of[KINDS[line.kind].file]

        if line.key != old and line.key in file:
            raise ConfigError(f"{line.key} is there already")

        self.work.config.put(line, old)

        if old and old != line.key:
            self.work.rename_secret(line.kind, old, line.key)

        if line.kind == "ssid" and not self.password_there(line):
            self.wifi_password(line)

    def password_there(self, line):
        """Tell whether a WiFi network needs no password to be typed."""
        if not line["security"].startswith("wpa"):
            return True

        return self.work.secret(f"wifi:{line.key}") is not None or bool(self.work.on_devices(line))

    # Passwords

    def wifi_password(self, line):
        """Ask for the password of a WiFi network."""
        if not line["security"].startswith("wpa"):
            raise ConfigError(f"{line.key} has no password, its security is {line['security']}")

        # First, so that the two passwords are not mixed up
        self.work.unlock()
        saved = self.work.secret(f"wifi:{line.key}")
        text = self.prompt(f"WiFi {line['ssid']}", "Its password, 8 to 63 characters. It is shown here", saved if isinstance(saved, str) else "")

        if not text:
            return

        if not 8 <= len(text) <= 63 or not text.isascii() or not text.isprintable():
            raise ConfigError("a WiFi password has 8 to 63 letters, digits and signs, no others like å")

        self.work.put_secret(f"wifi:{line.key}", text)
        self.note = "the password is set, u deploys it" + ("" if self.work.logins.is_open else ". It is NOT saved here, only used until netconfig ends")

    def client(self, line):
        """Show the file for a phone, as a picture too."""
        if not line["key"]:
            raise ConfigError(f"{line.device} is set up from here, only a phone needs a file")

        self.work.unlock()
        text = client_text(self.work, line)
        lines = list(text)

        if shutil.which("qrencode"):
            # The key goes in through its input, a command line can be seen
            done = subprocess.run(["qrencode", "-t", "UTF8", "-m", "2"], input="\n".join(text), capture_output=True, text=True, check=False)
            lines += ["", *done.stdout.splitlines()]
        else:
            lines += ["", "As a QR code to scan: apk add libqrencode-tools"]

        self.show(f"WireGuard for {line.name}", lines)

    def imported(self, name, odd):
        """Show what an import took and what it did not."""
        lines = [f"In the files now: {kinds_text(self.work.imported)}" if self.work.imported else "Nothing new was found."]

        if odd:
            lines += ["", "Left alone, they are used in a way that the files cannot say:"] + [f"  {one}" for one in odd]

        self.show(f"Import of {name}", lines + ["", "Nothing was changed on the device."])
