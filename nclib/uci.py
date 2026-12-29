"""The settings of OpenWrt: reading what uci shows, and changing it."""

import re
import shlex

LINE_RE = re.compile(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]+))?=")

# One value as uci shows it. A ' in it is written as '\''
VALUE_RE = re.compile(r"'((?:[^']|'\\'')*)'(?!\\'')")

# Options that nobody has to see, and that are not written to the disk here
SECRETS = ("key", "key1", "key2", "key3", "key4", "sae_password", "private_key", "preshared_key", "password", "auth_secret", "acct_secret", "priv_key_pwd", "wpa_psk_file")
HIDDEN = "(secret)"


class Section:
    """One section of a package."""

    def __init__(self, name, kind, options=None):
        self.name = name
        self.kind = kind
        self.options = options or {}

    def get(self, option):
        """Return a value as text, empty when it is not there."""
        value = self.options.get(option, "")
        return " ".join(value) if isinstance(value, list) else value

    def words(self, option):
        """Return a value as a list, however it was written."""
        value = self.options.get(option, [])
        return value if isinstance(value, list) else value.split()

    def on(self, option):
        """Tell whether a switch is on."""
        return self.get(option) in ("1", "on", "true", "yes", "enabled")


def parse(text):
    """Return the sections in what "uci -X show PACKAGE" says.

    Each one is [name, type, {option: text or list}], so it fits into JSON.
    """
    sections = {}
    place = 0

    while place < len(text):
        match = LINE_RE.match(text, place)

        if not match:
            # An empty line, or something that is no setting
            place = text.find("\n", place) + 1 or len(text)
            continue

        _, name, option = match.groups()
        place = match.end()

        if option is None:
            end = text.find("\n", place)
            end = len(text) if end < 0 else end
            sections[name] = [name, text[place:end].strip("'"), {}]
            place = end + 1
            continue

        values = []

        while True:
            value = VALUE_RE.match(text, place)

            if not value:
                break

            values.append(value.group(1).replace("'\\''", "'"))
            place = value.end()

            if text[place:place + 1] != " ":
                break

            place += 1

        if name in sections and values:
            sections[name][2][option] = values if len(values) > 1 else values[0]

        place = text.find("\n", place) + 1 or len(text)

    return list(sections.values())


def sections(state, package, kind=None):
    """Return the sections of a package, or those of one type."""
    return [Section(*entry) for entry in state.uci.get(package, []) if kind in (None, entry[1])]


def without_secrets(packages):
    """Return the settings with every secret replaced."""
    return {
        package: [[name, kind, {option: HIDDEN if option in SECRETS and value else value for option, value in options.items()}] for name, kind, options in entries]
        for package, entries in packages.items()
    }


def safe_name(text):
    """Return a text as the name of a section."""
    return re.sub(r"[^A-Za-z0-9_]", "_", text) or "_"


def make(package, name, kind):
    """Return the command for a new section."""
    return f"u set {package}.{name}={shlex.quote(kind)}"


def put(package, name, option, value):
    """Return the commands that set an option, or remove it for None."""
    where = f"{package}.{name}.{option}"

    if value is None or value == []:
        return [f"u -q delete {where} || true"]

    if isinstance(value, list):
        return [f"u -q delete {where} || true"] + [f"u add_list {where}={shlex.quote(one)}" for one in value]

    return [f"u set {where}={shlex.quote(value)}"]


def drop(package, name):
    """Return the command that removes a section."""
    return f"u delete {package}.{name}"
