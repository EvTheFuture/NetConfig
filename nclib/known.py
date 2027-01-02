"""What a field of a line may likely hold, for the lists to choose from.

Every entry is a value, or a value and a text after two spaces.
"""

import ipaddress

from . import uci
from .drivers import user_of
from .lines import ANY, FIREWALL, ROUTER, ROUTERS, is_ip
from .move import ports_text
from .net_linux import is_other
from .places import positions
from .router import radio_band
from .routes import split_address
from .view import cell, inside_words, text_width

# The same on every device, by the key of the field
COMMON = {
    "address": ("dhcp  it gets one from another router", "none  the network has none here"),
    "dhcp": ("100-249", "100-199", "10-249", "off  it gives none"),
    "lease": ("30m", "1h", "12h", "24h", "7d", "infinite"),
    "ip6": ("64  one network", "62  room for 4 networks", "60  room for 16 networks", "56  room for 256 networks"),
    "power": ("10  10 mW", "14  25 mW", "17  50 mW", "20  100 mW", "23  200 mW", "30  1000 mW"),
    "keepalive": ("25  for one behind NAT",),
    "mtu": ("1420  the usual one", "1412  over PPPoE", "1280  the smallest"),
    "proto": ("tcp", "udp", "icmp", "igmp", "esp", "ah", "gre", "any  all of them"),
    "icmp": (
        "echo-request  ping", "echo-reply", "destination-unreachable", "packet-too-big", "time-exceeded", "bad-header",
        "unknown-header-type", "router-solicitation", "router-advertisement", "neighbour-solicitation", "neighbour-advertisement",
    ),
    "log": ("yes  with the name of the rule before it",),
    "limit": ("10/minute", "10/sec", "100/sec", "1000/sec"),
    "country": (
        "AT  Austria", "AU  Australia", "BE  Belgium", "CA  Canada", "CH  Switzerland", "CZ  Czechia", "DE  Germany", "DK  Denmark",
        "EE  Estonia", "ES  Spain", "FI  Finland", "FR  France", "GB  United Kingdom", "GR  Greece", "HU  Hungary", "IE  Ireland",
        "IS  Iceland", "IT  Italy", "JP  Japan", "LT  Lithuania", "LV  Latvia", "NL  Netherlands", "NO  Norway", "NZ  New Zealand",
        "PL  Poland", "PT  Portugal", "RO  Romania", "SE  Sweden", "TH  Thailand", "US  United States",
    ),
}

BANDS = ("2g  2.4 GHz", "5g  5 GHz", "6g  6 GHz")

SERVICES = (
    "22  ssh", "53  DNS", "67  DHCP, to the router", "80  http", "123  time", "443  https", "546  DHCPv6, to a client",
    "547  DHCPv6, to the router", "853  DNS over TLS", "1883  MQTT", "5353  mDNS", "8123  Home Assistant", "51820  WireGuard",
)

# The same as protocol and port, for service= and services.conf
NAMED_SERVICES = (
    "tcp/22  ssh", "tcp/53  DNS", "udp/53  DNS", "udp/67  DHCP, to the router", "tcp/80  http", "udp/123  time", "tcp/443  https",
    "udp/443  https with QUIC", "tcp/853  DNS over TLS", "tcp/1883  MQTT", "udp/5353  mDNS", "tcp/8123  Home Assistant", "udp/51820  WireGuard",
    "icmp/echo-request  ping", "esp  IPsec", "gre  tunnels",
)

TIMES = (
    "mon-fri/08:00-17:00  working hours", "sun-thu/22:00-06:00  the nights before a working day", "22:00-06:00  every night", "mon-fri  whole days", "sat-sun  the weekend",
    "mon", "tue", "wed", "thu", "fri", "sat", "sun",
)

CHANNELS = {
    "2g": ("1", "6", "11", "2", "3", "4", "5", "7", "8", "9", "10", "12", "13"),
    "5g": tuple(f"{number}" for number in (36, 40, 44, 48)) + tuple(f"{number}  shared with radar" for number in (52, 56, 60, 64, *range(100, 145, 4))) + ("149", "153", "157", "161", "165"),
    "6g": tuple(str(number) for number in range(1, 234, 4)),
}

# The fields that take more than one value, with commas
MANY = ("bands", "dns", "dst", "icmp", "interfaces", "is", "networks", "on", "port", "proto", "routes", "service", "src", "time", "via")

# These say all by themselves, so nothing goes with them
ALONE = ("all", ANY, ROUTER, "*")


def value_of(entry):
    """Return the value of an entry, without its text."""
    return entry.split("  ")[0]


def in_columns(entries, names=None):
    """Return entries with their texts below each other, after the values.

    NAMES is what to show for the values, else it is the values.
    """
    values = [value_of(entry) for entry in entries]
    texts = [entry[len(value):].strip() for entry, value in zip(entries, values)]
    names = names or values

    # A very long value does not push the texts of all others away
    width = max([text_width(name) for name, text in zip(names, texts) if text and text_width(name) <= 40], default=0)
    return [f"{cell(name, max(width, text_width(name)))}   {text}" if text else name for name, text in zip(names, texts)]


def once(entries):
    """Return the entries without those whose value came before."""
    found = {}

    for entry in entries:
        found.setdefault(value_of(entry), entry)

    return list(found.values())


def takes_many(line, field):
    """Tell whether a field can have more than one value."""
    # Rules and marks can be for more than one zone
    if field.key in ("from", "to"):
        return line.kind in ("rule", "mark")

    # A tunnel listens on one port only
    return field.key in MANY and not (line.kind == "tunnel" and field.key == "port")


def gateway_entries(work, network):
    """Return the likely gateways of switches in a network."""
    found = [f"{state.info['Gateway']}  as {name}" for name, state in work.states.items() if state.info.get("Gateway")]
    first = str(network.network_address + 1)
    found = [entry for entry in found if ipaddress.ip_address(value_of(entry)) in network]
    return once(found + [f"{first}  the first address of {network}"])


def management_entries(work, name, state):
    """Return the VLANs that a switch can be managed from, with their ports."""
    vlans = work.config.vlans_of(work.config.switches[name])
    named = {vid: vlans[vid].name if vid in vlans else vlan.name for vid, vlan in state.vlans.items()}
    return [f"{vid}  {named[vid]:<12} {ports_text(state, vid)}" for vid in sorted(state.vlans)]


def group_entries(config):
    """Return the VLAN groups, each with how many VLANs it has."""
    return [f"{group}  {len(vlans)} VLAN{'' if len(vlans) == 1 else 's'}" for group, vlans in config.groups.items()]


def location_entries(config):
    """Return the places where the switches are, each one once."""
    return sorted({switch.location for switch in config.switches.values()} - {""})


def position_entries(config):
    """Return the positions on the map in use, each with its name."""
    return [f"{position}  {name}" for position, name, _ in positions(config)]


def folder_entries(config):
    """Return the folders, each with how much is in it."""
    return [f"{folder}  {inside_words(len(members), len(config.groups_in(folder)))}" for kind, folder, _, members in config.tree() if kind == "folder"]


def folder_names(entries):
    """Return the names of folders as a tree: the last level, moved in."""
    paths = [value_of(entry).split("/") for entry in entries]
    return ["    " * (len(path) - 1) + path[-1] for path in paths]


def jump_entries(config, name):
    """Return the ways to reach a device through others, with their names.

    NAME is the device itself, which is no way to itself.
    """
    found = {"": "None, directly"}

    # A device that is behind another one is passed after that one
    for switch in config.switches.values():
        if switch.kind in ROUTERS and switch.name != name:
            host, port = split_address(switch.address)
            hop = f"{user_of(switch)}@{f'[{host}]' if ':' in host else host}" + (f":{port}" if port else "")
            via = switch.options.get("via")
            hops = f"{via},{hop}" if via else hop
            found.setdefault(hops, f"{switch.name:<14} {hops}")

    # And those in use for other devices
    for switch in config.switches.values():
        for route in switch.routes:
            found.setdefault(route.via, f"{'':<14} {route.via}")

    return found


def closed(line, field):
    """Tell whether nothing else than what is listed can be right."""
    return bool(field.choices) or field.key in ("bands", "on", "via")


def router_addresses(config, name):
    """Return the addresses that the other devices have, without their size."""
    found = []

    for line in config.of_kind("network"):
        if line.device != name and "/" in line["address"]:
            found += [f"{part.partition('/')[0]}  {line.key}" for part in line.list("address")]

    return found


def networks_of(lines):
    """Return the address ranges of networks."""
    found = []

    for line in lines:
        if "/" in line["address"]:
            found += [f"{ipaddress.ip_interface(part).network}  {line.key}" for part in line.list("address")]

    return found


def zones_for(config, name, line, field, there):
    """Return what a line of the firewall can have as its zone."""
    zones = [one.name for one in config.of_kind("zone", name)] + [one.name for one in there("zone")]
    words = []

    if line.kind == "rule" or (field.key == "from" and (line.kind == "mark" or (line.kind == "redirect" and config.switches[name].kind == "linux"))):
        words.append(f"{ROUTER}  the {'host' if config.switches[name].kind == 'linux' else 'router'} itself")

    if line.kind == "rule" or (field.key == "from" and line.kind in ("mark", "redirect")):
        words.append(f"{ANY}  every zone")

    return once(words[:1] + zones + words[1:])


def address_entries(config, name, there, alone):
    """Return the names for addresses, and the networks of a device.

    ALONE is for a field that takes one host only.
    """
    names = [entry for entry in name_entries(config, "address") if not (alone and any(mark in entry.split("  ")[1] for mark in (",", "/")))]
    return once(names + ([] if alone else networks_of(config.of_kind("network", name) + there("network"))))


def name_entries(config, kind, without=""):
    """Return the names of a kind, but not the one that is being changed."""
    return [f"@{line.name}  {line['is']}" for line in config.of_kind(kind) if line.name != without]


def own_addresses(config, name, state):
    """Return the addresses that a device has itself."""
    found = [f"{part.partition('/')[0]}  {line.name}" for line in config.of_kind("network", name) if "/" in line["address"] for part in line.list("address")]
    return once(found + [f"{part.partition('/')[0]}  {port}" for port, values in (state.facts.get("interfaces", {}) if state else {}).items() if port != "lo" for part in values])


def mark_entries(config):
    """Return the marks that are in use, by what sets them."""
    return once([f"{line['set']}  as {line.key}" for line in config.of_kind("mark")])


def interfaces(state):
    """Return the ports and the other interfaces of a device."""
    if not state:
        return []

    if "interfaces" in state.facts:
        return [f"{name}  {', '.join(values)}".rstrip() for name, values in state.facts["interfaces"].items() if name != "lo"]

    names = [f"{port}  port" for port in state.ports]
    names += [f"{name}  VLAN device" for name in state.facts.get("virtual", ())]
    names += [f"{one.get('name')}  {one.get('type') or 'device'}" for one in uci.sections(state, "network", "device") if one.get("name")]
    return names + [f"{one.get('device')}  of {one.name}" for one in uci.sections(state, "network", "interface") if one.get("device") not in ("", "lo")]


def interface_entries(config, name, line, key, state, there):
    """Return what a field of an interface is likely to get, None for others."""
    lines = config.of_kind("interface", name) + there("interface")
    net = state.facts.get("net") if state else None
    links = net["links"] if net else {}

    if key in ("ports", "parent"):
        # A VLAN can be on a bridge, but a bridge in no other one
        kinds = ("card", "vlan") if key == "ports" else ("card", "bridge")
        words = {"card": "card", "vlan": "VLAN", "bridge": "bridge"}
        names = {one.name: one["type"] or "card" for one in lines}
        names.update({its: link["kind"] for its, link in links.items() if its not in names and its != "lo" and not is_other(its)})
        used = {port: one.name for one in lines if one.key != line.key for port in one.list("ports")}
        return [f"{its}  {words[kind]}" + (f", in {used[its]}" if key == "ports" and its in used else "") for its, kind in names.items() if kind in kinds and its != line.name]

    if key == "vlan":
        return once(f"{vid}  {vlan.name} {vlan.description}".rstrip() for vlans in config.groups.values() for vid, vlan in sorted(vlans.items()))

    if key == "address":
        return ["none  no address", "dhcp  gets one", "other  another program sets it, it is left alone"]

    if key == "mtu":
        return ["1500  the usual one", "9000  jumbo frames", "1492  behind PPPoE"]

    if key == "gateway":
        return once([f"{gateway}  now of {its}" for its, gateways in (net["gateways"] if net else {}).items() for gateway in gateways] + router_addresses(config, name))

    return None


def free_cards(config, name, state, there):
    """Return the cards of a host that have no line yet, for a new one."""
    net = state.facts.get("net") if state else None
    taken = {one.name for one in config.of_kind("interface", name) + there("interface")}
    return [f"{its}  a card without an address" for its, link in (net["links"] if net else {}).items() if link["kind"] == "card" and its not in taken and not is_other(its)]


def radios(state):
    """Return the bands and the radios of a device, all bands when not known."""
    if not state:
        return list(BANDS)

    found = uci.sections(state, "wireless", "wifi-device")
    bands = [f"{radio_band(radio)}  every radio for it" for radio in found if radio_band(radio)]
    return once(bands + [f"{radio.name}  only this one, {radio_band(radio) or 'band not known'}" for radio in found])


def channels(line, state):
    """Return the channels of a radio."""
    band = line.name

    for radio in uci.sections(state, "wireless", "wifi-device") if state else []:
        if radio.name == line.name:
            band = radio_band(radio)

    return ["auto  the radio chooses", *CHANNELS.get(band, ())]


def suggest(work, name, line, field, there):
    """Return what a field of a line for the device NAME is likely to get.

    THERE gives the lines of a kind that only the device has.
    """
    config = work.config
    state = work.states.get(name)
    key = field.key

    if field.choices:
        return list(field.choices)

    if line.kind == "interface":
        found = interface_entries(config, name, line, key, state, there)

        if found is not None:
            return found

    if key == "vlan":
        vlans = [f"{vid}  {vlan.name} {vlan.description}".rstrip() for vid, vlan in sorted(config.vlans_of(config.switches[name]).items())]
        return once(vlans + [f"{vid}  on {name}, in no group" for vid in sorted(state.vlans if state else [])])

    if key == "device":
        return once(interfaces(state))

    if key in ("from", "to"):
        return zones_for(config, name, line, field, there)

    if key == "interfaces":
        return once(interfaces(state) + (["*  all that are in no other zone"] if config.switches[name].kind == "linux" else []))

    if key == "is":
        hosts = [f"{split_address(switch.address)[0]}  {switch.name}" for switch in config.switches.values() if not is_ip(split_address(switch.address)[0])]
        names = name_entries(config, line.kind, line.name)
        return once(names + {"service": list(NAMED_SERVICES), "time": list(TIMES)}.get(line.kind, networks_of(config.of_kind("network")) + hosts))

    if key == "service":
        return name_entries(config, "service") + list(NAMED_SERVICES)

    if key == "time":
        return name_entries(config, "time") + list(TIMES)

    if key in ("set", "mark"):
        return mark_entries(config)

    if key == "networks" and config.switches[name].kind == "linux":
        return []

    if key in ("network", "networks"):
        found = [one.name for one in config.of_kind("network", name)] + [one.name for one in there("network")]

        if key == "networks":
            found += [one["interface"] or one.parts[0] for one in config.of_kind("tunnel", name) if one.device == name]

        return once(found)

    if key == "on":
        return ["all  every OpenWrt device"] + [one.name for one in config.switches.values() if one.kind == "openwrt"]

    if key == "bands":
        return list(BANDS)

    if key == "via":
        return [one.device for one in config.of_kind("tunnel") if one.parts[0] == line.parts[0] and not one["key"]]

    if key == "channel":
        return channels(line, state)

    if key == "country":
        used = [f"{one['country']}  as {one.key}" for one in config.of_kind("radio") if one["country"]]
        return once(used + list(COMMON[key]))

    if key == "port":
        return ["51820  the usual one"] if line.kind == "tunnel" else list(SERVICES)

    if key in ("gateway", "dns"):
        # Servers that other lines have already
        used = [part for one in config.of_kind(line.kind) for part in one.list("dns")] if key == "dns" else []
        return once(router_addresses(config, name) + used)

    if key == "routes":
        return once(networks_of(config.of_kind("network", line.device) + (there("network") if line.device == name else [])))

    if key in ("src", "dst", "host") and line.kind in FIREWALL:
        return address_entries(config, name, there, key == "host")

    if key == "address" and line.kind == "nat":
        return own_addresses(config, name, state)

    # An address inside a tunnel is always one of its own
    if key == "address" and line.kind != "network":
        return []

    return list(COMMON.get(key, ()))
