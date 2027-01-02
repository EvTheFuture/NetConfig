"""A copy of a device in the files, under another name and address."""

import ipaddress
import os

from .config import split_unique
from .drivers import user_of
from .lines import NAMES, Line, owner_of, place_of
from .model import ConfigError
from .routes import ROUTES, split_address

# What holds the address of the device itself: with the size of its network
# on an interface, and alone in the firewall
OWN_FIELDS = ("address", "dns", *NAMES["address"])


def ip_of(address):
    """Return the IP address of a line of switches.conf, None for a host name."""
    try:
        return ipaddress.ip_address(split_address(address)[0])
    except ValueError:
        return None


def wrong_address(config, source, address):
    """Return why a copy of a device cannot get an address, or an empty text."""
    if len(address.split()) != 1:
        return "It needs an address, without spaces"

    # Behind another jump host the same address can be another device
    via = config.switches[source].options.get("via", "")
    wanted = split_address(address)
    taken = next((switch.name for switch in config.switches.values() if switch.options.get("via", "") == via and split_address(switch.address) == wanted), None)
    return f"{taken} has this address: the copy needs another one" if taken else ""


def wrong_name(config, source, name):
    """Return why a copy of a device cannot get a name, or an empty text."""
    return f"{source} has this name: the copy needs another one" if name == source else config.wrong_switch_name(source, name)


def with_address(line, old, new):
    """Return a line with another address where it has that of the device."""
    if not old or not new or old.version != new.version:
        return line

    options = dict(line.options)

    for field in OWN_FIELDS:
        parts = line.list(field)

        for index, part in enumerate(parts):
            no = "!" if part.startswith("!") else ""
            host, slash, size = part.removeprefix("!").partition("/")

            # In the firewall one with a size is a whole network
            if slash and field != "address" and size != str(old.max_prefixlen):
                continue

            try:
                same = ipaddress.ip_address(host) == old
            except ValueError:
                continue

            if same:
                parts[index] = f"{no}{new}{slash}{size}"

        if parts != line.list(field):
            options[field] = ",".join(parts)

    return Line(line.kind, line.key, options, line.text)


def without_far_gateway(line):
    """Return a line without the gateways that are in none of its networks."""
    nets = [ipaddress.ip_interface(part).network for part in line.list("address") if "/" in part]
    near = []

    for part in line.list("gateway"):
        gateway = ipaddress.ip_address(part)

        if gateway.is_link_local or any(gateway in net for net in nets if net.version == gateway.version):
            near.append(part)

    return Line(line.kind, line.key, dict(line.options, gateway=",".join(near)), line.text)


def copied(config, line, source, name, old, new, notes):
    """Return a line of a device for its copy; NOTES gets what to look at."""
    changed = with_address(config.with_device(line, source, name), old, new)

    if line.kind not in ("interface", "network"):
        return changed

    if changed["address"] != line["address"] and changed["gateway"]:
        near = without_far_gateway(changed)

        if near["gateway"] != changed["gateway"]:
            notes.append(f"[warn] {line.name}: the gateway {changed['gateway']} is in no network of {changed['address']}, so it is left out: set the right one")
            changed = near

    same = [part for part in changed.list("address") if "/" in part and part in line.list("address")]

    if same and not line.removed and not line.ignored:
        gives = ", and DHCP gives addresses there" if line["dhcp"] not in ("", "off") else ""
        notes.append(f"[warn] {line.name} has the address {','.join(same)} like {source}{gives}: change it if both are in the same network")

    return changed


def switch_options(config, source, user, notes):
    """Return the options of the copy in switches.conf."""
    switch = config.switches[source]
    options = dict(switch.options)

    # The other ways lead to the device that is copied
    if options.pop(ROUTES, ""):
        notes.append(f"[warn] The other addresses of {source} (alt=) are NOT copied")

    # The members of a stack share these, and only one may have them
    if options.pop("stack", ""):
        options["groups"] = ",".join(config.groups_of(switch))
        options["folder"] = config.folder_of(switch.stack)
        notes.append(f"It is on its own, not in the stack {switch.stack}")

    if options.get("insecure") == "yes":
        notes.append(f"[warn] Any certificate is taken from it, like from {source} (insecure=yes)")

    if user is not None and user != user_of(switch):
        if len(user.split()) > 1:
            raise ConfigError("a user has no spaces in its name")

        options["user"] = user

    return options


def copied_file(config, place, source, name, old, new, notes):
    """Return the new lines of a file, and how many of them are for the copy."""
    file, owner = owner_of(place)
    lines = config.lines(place)
    found = []
    last = len(lines)

    for index, key in enumerate(config.keys(place, lines)):
        line = config.lines_of[file].get(key)

        if line and line.kind == "ssid" and source in line.list("on"):
            lines[index] = Line(line.kind, line.key, dict(line.options, on=",".join([*line.list("on"), name])), line.text).write()
            notes.append(f"It is on the air with the WiFi network {line.key}")
        elif line and line.device == source:
            changed = copied(config, line, source, name, old, new, notes)
            found.append(changed.write())
            last = index + 1

            # In a file of its own a line that stays is as it was written
            if owner and (changed.options != line.options or lines[index].split()[0] == key):
                lines[index] = changed.write()

    return (lines if owner else lines[:last] + found + lines[last:]), len(found)


def clone_plan(config, source, name, address, user=None):
    """Return the files with a copy of a device in them, and notes about it.

    The copy gets what the files say about the device. Where that has the
    address or the name of the device itself, it has those of the copy. USER
    is the one to log in as, None for the same.
    """
    if source not in config.switches:
        raise ConfigError(f"there is no device {source} any more")

    wrong = wrong_name(config, source, name) or wrong_address(config, source, address)

    if wrong:
        raise ConfigError(wrong)

    notes = []
    switch = config.switches[source]
    old, new = ip_of(switch.address), ip_of(address)
    lines = config.lines("switches.conf")
    place = next(index for index, line in enumerate(lines) if line.split()[:1] == [source]) + 1
    text = config.switch_line(name, address, switch_options(config, source, user, notes))
    files = {"switches.conf": lines[:place] + [text] + lines[place:]}
    counts = []

    ports = config.lines("ports.conf")
    mine = [(index, line.split(None, 2)) for index, line in enumerate(ports) if line.split() and line.split()[0].rpartition("/")[0] == source]

    if mine:
        end = mine[-1][0] + 1
        files["ports.conf"] = ports[:end] + [config.port_line(name, words[0].rpartition("/")[2], *words[1:]) for _, words in mine] + ports[end:]
        counts.append(f"ports.conf: {len(mine)}")

    for file in ("networks.conf", "wifi.conf", place_of("interfaces.conf", source), place_of("firewall.conf", source)):
        if not os.path.exists(config.path(file)):
            continue

        kind, owner = owner_of(file)
        target = place_of(kind, name) if owner else file

        if owner and os.path.exists(config.path(target)):
            raise ConfigError(f"there is a file {target} already, of an earlier {name}: remove it first, or take another name")

        found, count = copied_file(config, file, source, name, old, new, notes)

        if owner or found != config.lines(file):
            files[target] = found

        if count:
            counts.append(f"{target}: {count}")

    # Two members with the same address would take the packets from each other
    for line in config.of_kind("tunnel"):
        if line.device == source and not line["key"]:
            notes.append(f"[warn] The tunnel {line.parts[0]} is NOT copied: each member needs an address of its own there, so add {name} to it by hand")

    used = split_unique(f"{line.key} in {line.place}" for line in config.places_of(source) if line.device != source)

    if used:
        notes.append(f"[warn] Only {source} is meant by @{source} in these, add @{name} where it shall be too: {', '.join(used)}")

    head = [f"switches.conf: {' '.join(text.split())}"]

    if counts:
        head.append(f"Lines that are copied: {', '.join(counts)}")

    return files, head + sorted(notes, key=lambda note: note.startswith("[warn]"))


def clone(config, source, name, address, user=None):
    """Write a copy of a device into the files, all of it or nothing."""
    files, notes = clone_plan(config, source, name, address, user)
    config.store_all(files)
    return notes
