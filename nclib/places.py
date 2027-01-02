"""Where devices are on the map: positions, and the cities to find them by."""

import functools
import json
import os
import re
import unicodedata

from .model import ConfigError

NAMES = os.path.join(os.path.dirname(os.path.realpath(__file__)), "web", "static", "map", "names.json")
POSITION_RE = re.compile(r"(-?[0-9]{1,3}(?:\.[0-9]+)?)(?:\s*,\s*|\s+)(-?[0-9]{1,3}(?:\.[0-9]+)?)")

# So many cities are offered for a name
MOST = 12


def read_position(text, where=""):
    """Return a position as LATITUDE,LONGITUDE, an empty one for no text."""
    text = text.strip()

    if not text:
        return ""

    found = POSITION_RE.fullmatch(text)
    values = [float(value) for value in found.groups()] if found else []

    if not found or abs(values[0]) > 90 or abs(values[1]) > 180:
        raise ConfigError((f"{where}: " if where else "") + f"{text!r} is no position: expected LATITUDE,LONGITUDE in degrees, south and west with a - in front")

    # Six digits are a tenth of a metre. Adding 0 makes 0 of -0
    return ",".join(f"{round(value, 6) + 0:.6f}".rstrip("0").rstrip(".") for value in values)


def plain(text):
    """Return a name without accents, in small letters."""
    return "".join(char for char in unicodedata.normalize("NFKD", text) if not unicodedata.combining(char)).casefold().strip()


@functools.lru_cache(maxsize=1)
def cities():
    """Return the cities, the biggest first: words to find each by, and itself."""
    with open(NAMES, encoding="utf-8") as file:
        rows = json.load(file)["cities"]

    return [([plain(name) for name in (row[0], *row[6].split("|")) if name], row) for row in rows]


def find_cities(text):
    """Return the cities with a name that begins so, as value and text.

    Those that have just that name are first. After a comma there may be a
    part of the region or the country.
    """
    name, _, area = map(str.strip, plain(text).partition(","))

    if not name:
        return []

    found = [(name not in names, row) for names, row in cities() if any(one.startswith(name) for one in names) and area in plain(f"{row[1]}, {row[2]}")]
    found.sort(key=lambda one: one[0])
    return [(read_position(f"{row[3]},{row[4]}"), ", ".join(dict.fromkeys(part for part in row[:3] if part))) for _, row in found[:MOST]]


def shared_folder(folders):
    """Return the folder that all of these are in, or below."""
    return "/".join(os.path.commonprefix([folder.split("/") for folder in folders]))


def positions(config):
    """Return the positions in use, each with a name and its devices.

    The name is the folder that the position is of, else the one that all
    devices there share, else their location, else their own names. Two places get no name that is the same.
    """
    there = {}

    for switch in config.switches.values():
        position = config.position_of(switch)

        if position:
            there.setdefault(position, []).append(switch)

    choices = {}

    for position, switches in there.items():
        locations = {switch.location for switch in switches}
        names = [switch.name for switch in switches]
        owners = {config.placed_folder(config.folder_of(switch.stack)) for switch in switches if not switch.position}
        choices[position] = [
            owners.pop() if len(owners) == 1 else "",
            shared_folder([config.folder_of(switch.stack) for switch in switches]),
            locations.pop() if len(locations) == 1 else "",
            ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else ""),
        ]

    found = []

    for position, switches in there.items():
        others = [choices[other] for other in there if other != position]
        name = next((name for index, name in enumerate(choices[position]) if name and all(other[index] != name for other in others)), choices[position][-1])
        found.append((position, name, [switch.name for switch in switches]))

    return found
