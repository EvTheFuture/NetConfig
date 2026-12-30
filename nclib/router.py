"""What an OpenWrt device should be set to, from the files, as uci commands."""

import ipaddress
import re

from . import uci
from .config import number_list
from .model import TAGGED, UNTAGGED
from .plan import Plan, Step, check_management, describe, port_error, wanted_mark

# The store with the passwords is closed: it is not known if one changed
LOCKED = object()

# The files name the security, uci the encryption
ENCRYPTION = {"open": "none", "wpa2": "psk2", "wpa2+wpa3": "sae-mixed", "wpa3": "sae", "owe": "owe"}
SECURITY = {"": "open", "none": "open", "psk2": "wpa2", "sae": "wpa3", "psk3": "wpa3", "sae-mixed": "wpa2+wpa3", "psk3-mixed": "wpa2+wpa3", "owe": "owe"}

# netconfig writes down on the device which sections it made
OWN = "netconfig"

ANY = {"all", "any", "*", "0"}


def security_of(section):
    """Return the security of a WiFi network, None for one not known here."""
    kind, _, cipher = section.get("encryption").partition("+")
    return None if "tkip" in cipher else SECURITY.get(kind)


def nets(values):
    """Return addresses and networks in one way of writing, without order."""
    found = set()

    for value in values:
        try:
            found.add(("!" if value.startswith("!") else "") + str(ipaddress.ip_interface(value.lstrip("! ")).network))
        except ValueError:
            found.add(value)

    return found


def addresses(section):
    """Return the IPv4 addresses of a network, each with its size."""
    mask = section.get("netmask")
    found = []

    for address in section.words("ipaddr"):
        try:
            found.append(str(ipaddress.ip_interface(address if "/" in address else f"{address}/{mask or 32}")))
        except ValueError:
            found.append(address)

    return found


def protocols(values):
    """Return protocols in one way of writing; none are tcp and udp."""
    found = {value.lower() for value in values}

    if found & ANY:
        return {"all"}

    if not found or "tcpudp" in found:
        return found - {"tcpudp"} | {"tcp", "udp"}

    return found


def ports(values):
    """Return ports in one way of writing."""
    return {value.replace(":", "-") for value in values}


def radio_band(radio):
    """Return the band of a radio, an empty text when it is not known."""
    if radio.get("band"):
        return radio.get("band")

    mode = radio.get("hwmode")
    return "5g" if "a" in mode else "2g" if mode else ""


def vlan_devices(state):
    """Return the bridge and VLAN of every device that is one, by its name."""
    found = {}

    for section in uci.sections(state, "network", "device"):
        if section.get("type") == "8021q" and section.get("vid").isdigit():
            found[section.get("name")] = (section.get("ifname"), int(section.get("vid")))

    return found


def vlan_of(state, device):
    """Return the VLAN of the bridge that a device is, 0 for another one."""
    known = vlan_devices(state).get(device)

    if not known:
        base, _, vid = device.rpartition(".")
        known = (base, int(vid)) if vid.isdigit() else None

    return known[1] if known and known[0] == state.facts.get("bridge") else 0


def tunnel_interface(line):
    """Return the name of the interface of a member of a tunnel."""
    return line["interface"] or line.parts[0]


def host_nets(line):
    """Return the addresses of a member, each alone, and its networks."""
    alone = [str(ipaddress.ip_network(ipaddress.ip_interface(one).ip)) for one in line.list("address")]
    return alone + [str(ipaddress.ip_interface(one).network) for one in line.list("routes")]


def vias(line, members):
    """Return the devices that an outside member of a tunnel is a peer of."""
    managed = [other.device for other in members if not other["key"]]
    return [name for name in line.list("via") if name in managed] or managed


class Router:
    """The plan of one device."""

    def __init__(self, switch, config, state, states, secret):
        """STATES is of every device, SECRET gives a password by its name."""
        self.switch = switch
        self.config = config
        self.state = state
        self.states = states
        self.secret = secret
        self.plan = Plan()
        self.bridge = state.facts.get("bridge", "")
        self.owned = {name for section in uci.sections(state, OWN) for name in section.words("section")}
        self.kept = set()
        self.gone = set()
        self.names = {package: {entry[0] for entry in entries} for package, entries in state.uci.items()}
        self.vids = set(state.vlans)

        # The radios that were off, and get WiFi
        self.turned_on = set()

        # The networks that WiFi uses, by VLAN
        self.used = {}

    def lines(self, kind):
        """Return the lines of a kind that are for this device."""
        return self.config.of_kind(kind, self.switch.name)

    def sections(self, package, kind=None):
        """Return the sections on the device that nothing here removes."""
        return [one for one in uci.sections(self.state, package, kind) if f"{package}.{one.name}" not in self.gone]

    def note(self, line, package, section):
        """Remember that what a line is about is on the device."""
        if section:
            own = f"{package}.{section.name}" in self.owned
            self.plan.found[line.key] = "own" if own and self.plan.found.get(line.key) != "there" else "there"

    def wrong(self, line, text):
        """Add an error that is about a line of the files."""
        self.plan.errors.append(text)
        self.plan.wrong[line.key] = text

    def step(self, text, commands, about=""):
        """Add a change; ABOUT is the line of the files it comes from."""
        self.plan.steps.append(Step("uci", text, 0, commands=commands, about=about))

    def drop(self, package, section, text, about=""):
        """Remove a section."""
        where = f"{package}.{section.name}"

        if where in self.gone:
            return

        commands = [uci.drop(package, section.name)]

        if where in self.owned:
            commands += [f"u -q del_list {OWN}.owned.section={where} || true"]

        self.gone.add(where)
        self.step(f"{text}: removed", commands, about)

    def want(self, package, kind, section, name, options, label, about="", same=None):
        """Let a section have these options; a new one is made without SECTION.

        SAME has a function for options that are written in more than one way:
        it gets what is there and tells if that is as wanted. Returns the name
        of the section.
        """
        same = same or {}
        commands = []
        words = []
        fresh = section is None

        if fresh:
            name = uci.safe_name(name)

            # A name that is used for something else gets a number
            base, number = name, 2

            while name in self.names.setdefault(package, set()):
                name, number = f"{base}_{number}", number + 1

            self.names[package].add(name)
            section = uci.Section(name, kind)
            commands += [uci.make(package, name, kind), f"u -q get {OWN}.owned >/dev/null || u set {OWN}.owned=owned", f"u add_list {OWN}.owned.section={package}.{name}"]

        for option, value in options.items():
            if option in same and not fresh:
                equal = same[option](section)
            elif isinstance(value, list):
                equal = set(section.words(option)) == set(value)
            else:
                equal = section.get(option) == (value or "")

            if equal or (fresh and not value):
                continue

            commands += uci.put(package, section.name, option, value)
            text = " ".join(value) if isinstance(value, list) else value

            if option in uci.SECRETS:
                words.append(f"{option} {'set' if fresh else 'changed'}")
            elif fresh:
                words.append(f"{option} {text}")
            else:
                words.append(f"{option} {section.get(option) or '-'} to {text or '-'}")

        self.kept.add(f"{package}.{section.name}")

        if commands:
            self.step(f"{label}: " + ", ".join((["new"] if fresh else []) + words), commands, about)

        return section.name

    def make(self):
        """Return the plan."""
        if self.state.facts.get("pending"):
            self.plan.errors.append("it has changes in uci that are not committed (uci changes shows them): commit or revert them there first")

        self.vlans()
        self.networks()
        self.wifi()
        self.tunnels()
        self.firewall()
        self.leftovers()
        self.reachable()
        return self.plan

    # The bridge

    def vlans(self):
        """The VLANs of the bridge and its ports."""
        state, plan = self.state, self.plan
        groups = self.config.vlans_of(self.switch)
        lines = {port: line for (name, port), line in self.config.ports.items() if name == self.switch.name and line.use != "-"}

        if not lines and not (groups and self.bridge):
            return

        if not self.bridge:
            plan.errors.append("it has no bridge for the VLANs (bridge=NAME in switches.conf tells which one)")
            return

        if state.facts.get("switch"):
            missing = set(groups) - set(state.facts["switch"])

            if missing:
                plan.warnings.append(f"VLAN {number_list(missing)}: its built in switch (swconfig) does not pass it, that is set in LuCI")

        if not state.vlan_enabled:
            left = [port for port in state.facts["members"] if port not in lines]

            if not lines:
                plan.warnings.append(f"the bridge {self.bridge} has no VLANs yet: Enter, then choose the VLANs of every port")
                return

            virtual = [port for port in left if port in state.facts.get("virtual", ())]

            if virtual:
                plan.errors.append(f"the bridge {self.bridge} has VLAN devices in it ({number_list(virtual)}), so it cannot get VLANs of its own: take them out in LuCI first")
                return

            if left:
                plan.errors.append(f"the bridge {self.bridge} gets VLANs now, so every port needs its own: {number_list(left)} has none")
                return

        managed = {}

        for port, line in lines.items():
            wrong = port_error(port, line, state, groups)

            if wrong:
                plan.errors.append(wrong)
            else:
                managed[port] = line

        wanted = sorted(set(groups) | {line.vid for line in managed.values() if line.vid})
        self.vids |= set(wanted)
        self.add_ports(managed)
        sections = {vid: section for section in uci.sections(state, "network", "bridge-vlan") for vid in [section.get("vlan")] if section.get("device") == self.bridge}

        for vid in sorted(set(wanted) | ({1} & set(state.vlans))):
            self.vlan(vid, groups, managed, sections.get(str(vid)))

        extra = sorted(set(state.vlans) - set(wanted) - {1})

        if extra:
            plan.warnings.append(f"VLAN {number_list(extra)} is in no group of the switch and stays as it is")

        if not state.vlan_enabled:
            self.off_the_bridge()

    def add_ports(self, managed):
        """Put ports into the bridge that are not in it."""
        extra = [port for port in managed if port not in self.state.facts["members"]]

        if extra:
            section = next(one for one in uci.sections(self.state, "network", "device") if one.get("name") == self.bridge)
            commands = uci.put("network", section.name, "ports", [str(port) for port in self.state.facts["members"] + sorted(extra)])
            self.step(f"bridge {self.bridge}: port {number_list(extra)} joins it", commands)

    def vlan(self, vid, groups, managed, section):
        """One VLAN with its ports."""
        state = self.state
        now = state.vlans.get(vid)
        old = dict(now.ports) if now else {}
        new = {port: mark for port, mark in old.items() if port not in managed}
        entries = [entry for entry in (section.words("ports") if section else []) if entry.partition(":")[0] not in managed]
        same = True

        for port, line in sorted(managed.items(), key=lambda one: str(one[0])):
            mark = wanted_mark(line, vid)

            if mark:
                new[port] = mark
                entries.append(f"{port}:{'t' if mark == TAGGED else 'u*'}")

            # The untagged VLAN is the PVID too
            same = same and old.get(port) == mark and (mark != UNTAGGED or state.pvids.get(port) == vid)

        label = f"VLAN {vid} {groups[vid].name if vid in groups else ''}".rstrip()

        if section:
            self.kept.add(f"network.{section.name}")

        if not section:
            self.plan.missing += 1
            words = describe({}, new) or "no ports"
            name = self.want("network", "bridge-vlan", None, f"brvlan{vid}", {"device": self.bridge, "vlan": str(vid), "ports": entries}, label)
            self.plan.steps[-1].text = f"{label}: new, {words}"
            self.kept.add(f"network.{name}")
        elif not same:
            self.step(f"{label}: {describe(old, new) or 'PVID'}", uci.put("network", section.name, "ports", entries))

        if vid == state.management_vlan:
            check_management(self.plan, state, vid, old, new)

    def no_vlan(self, vid):
        """Return why a VLAN is not on the bridge."""
        if not self.state.vlan_enabled:
            return "the bridge has no VLANs yet, choose them for every port first (Ports and VLANs)"

        return f"VLAN {vid} is not on the bridge, it is in no group of the device"

    def off_the_bridge(self):
        """A network on the bridge itself is cut off when it gets VLANs."""
        moved = {line.name for line in self.lines("network") if line["vlan"]}
        stuck = [one.name for one in uci.sections(self.state, "network", "interface") if self.bridge in one.words("device") + one.words("ifname") and one.name not in moved]

        if stuck:
            self.plan.errors.append(f"the network {', '.join(stuck)} is on the bridge itself, and needs a VLAN when the bridge gets them: set it under Networks")

    # The networks

    def networks(self):
        """The networks and what DHCP gives there."""
        interfaces = {one.name: one for one in self.sections("network", "interface")}
        pools = {one.get("interface"): one for one in self.sections("dhcp", "dhcp")}

        for line in self.lines("network"):
            section = interfaces.get(line.name)
            pool = pools.get(line.name)
            self.note(line, "network", section)

            if line.removed:
                if section:
                    self.drop("network", section, f"network {line.name}", line.key)

                if pool:
                    self.drop("dhcp", pool, f"DHCP of {line.name}", line.key)

                continue

            if line["vlan"] and int(line["vlan"]) not in self.vids:
                self.wrong(line, f"network {line.name}: {self.no_vlan(line['vlan'])}")
                continue

            self.network(line, section)
            self.pool(line, pool)

    def network(self, line, section):
        """One network."""
        fixed = line.list("address") if line["address"] not in ("dhcp", "none") else []
        device = f"{self.bridge}.{line['vlan']}" if line["vlan"] else line["device"]
        options = {
            "proto": "static" if fixed else line["address"],
            "device": device,
            "ipaddr": fixed or None,
            "netmask": None,
            "gateway": line["gateway"] or None,
            "dns": line.list("dns") or None,
            "ip6assign": line["ip6"] or None,
        }

        def same_address(one):
            """Tell if the addresses are the wanted ones."""
            return set(addresses(one)) == {str(ipaddress.ip_interface(address)) for address in fixed}

        def same_device(one):
            """Tell if it is on the same VLAN, whatever the device is called."""
            return one.get("device") == device or bool(line["vlan"] and vlan_of(self.state, one.get("device")) == int(line["vlan"]))

        # The size of the network is part of the address when that is written
        same = {"ipaddr": same_address, "device": same_device, "netmask": lambda one: same_address(one) or not one.get("netmask")}
        self.want("network", "interface", section, line.name, options, f"network {line.name}", line.key, same)

    def pool(self, line, section):
        """What DHCP gives in a network."""
        if not line["dhcp"]:
            return

        options = {"interface": line.name, "ignore": "1"}

        if line["dhcp"] != "off":
            first, _, last = line["dhcp"].partition("-")
            options = {"interface": line.name, "start": first, "limit": str(int(last) - int(first) + 1), "leasetime": line["lease"] or None, "ignore": None}

        same = {"ignore": lambda one: one.on("ignore") == (line["dhcp"] == "off")}
        self.want("dhcp", "dhcp", section, line.name, options, f"DHCP of {line.name}", line.key, same)

        if line["dhcp"] != "off" and line["address"] in ("dhcp", "none"):
            self.wrong(line, f"network {line.name}: it needs an address of its own to give others")

    def network_of(self, vid, about):
        """Return the network that is in a VLAN, for WiFi; make it if needed."""
        if vid not in self.used:
            self.used[vid] = self.find_network(vid, about)

        return self.used[vid]

    def find_network(self, vid, about):
        """Look for the network of a VLAN."""
        for line in self.lines("network"):
            if line["vlan"] == str(vid) and not line.removed:
                return line.name

        mine = None

        for one in self.sections("network", "interface"):
            if vlan_of(self.state, one.get("device")) == vid:
                if f"network.{one.name}" not in self.owned:
                    return one.name

                mine = one

        options = {"proto": "none", "device": f"{self.bridge}.{vid}"}
        name = mine.name if mine else f"vlan{vid}"
        return self.want("network", "interface", mine, name, options, f"network {name}", about)

    # WiFi

    def wifi(self):
        """The radios and the WiFi networks."""
        lines = self.lines("ssid")
        radios = self.sections("wireless", "wifi-device")
        options = self.radios(radios)

        if lines and not radios:
            self.plan.warnings.append("wifi.conf has WiFi for it, but it has no radio")
            return

        # Without a line of its own an SSID that is wanted turns the radio on
        for line in lines:
            bands = line.list("bands")
            fits = [radio for radio in radios if not bands or radio_band(radio) in bands]

            for band in bands:
                if band not in [radio_band(radio) for radio in radios]:
                    self.plan.warnings.append(f"WiFi {line.name}: it has no radio for {band}")

            for radio in radios if line.removed else fits:
                self.ssid(line, radio, options.get(radio.name))

    def radios(self, radios):
        """The settings of the radios; returns the line of each one."""
        found = {}

        for line in self.lines("radio"):
            fits = [radio for radio in radios if line.name in (radio_band(radio), radio.name)]

            for radio in fits:
                self.note(line, "wireless", radio)

            if not fits and not line.removed:
                self.plan.warnings.append(f"radio {line.key}: there is none, it has {', '.join(radio_band(one) or one.name for one in radios) or 'no radio'}")

            for radio in fits if not line.removed else []:
                found[radio.name] = line
                options = {"disabled": "1" if line["off"] else None}
                options.update({option: line[key] for key, option in (("channel", "channel"), ("country", "country"), ("power", "txpower")) if line[key]})

                if line["width"]:
                    # The kind of WiFi stays, like HE of HE80
                    mode = radio.get("htmode").strip("0123456789+-") or "HT"
                    options["htmode"] = mode + line["width"]

                same = {"disabled": lambda one, off=bool(line["off"]): one.on("disabled") == off}
                self.want("wireless", "wifi-device", radio, radio.name, options, f"radio {radio.name}", line.key, same)

        return found

    def ssid(self, line, radio, radio_line):
        """One WiFi network on one radio."""
        there = [one for one in self.sections("wireless", "wifi-iface") if one.get("device") == radio.name and one.get("mode") in ("", "ap")]
        section = next((one for one in there if one.get("ssid") == line["ssid"]), None)
        label = f"WiFi {line.name} on {radio_band(radio) or radio.name}"
        self.note(line, "wireless", section)

        if line.removed:
            if section:
                self.drop("wireless", section, label, line.key)

            return

        if line["vlan"] and int(line["vlan"]) not in self.vids:
            self.wrong(line, f"WiFi {line.name}: {self.no_vlan(line['vlan'])}")
            return

        network = line["network"] or self.network_of(int(line["vlan"]), line.key)
        security = line["security"]

        if radio_band(radio) == "6g" and security != "owe":
            if security not in ("wpa3", "wpa2+wpa3"):
                self.wrong(line, f"WiFi {line.name}: {security} is not allowed on 6g, bands= can leave it out")
                return

            security = "wpa3"

        options = {
            "device": radio.name,
            "mode": "ap",
            "network": network,
            "ssid": line["ssid"],
            "encryption": ENCRYPTION[security],
            "key": self.password(line, section) if security.startswith("wpa") else None,
            "ieee80211r": "1" if line["roaming"] else None,
            "isolate": "1" if line["isolate"] else None,
            "hidden": "1" if line["hidden"] else None,
            "disabled": "1" if line["off"] else None,
        }
        same = {option: lambda one, option=option: one.on(option) == bool(options[option]) for option in ("ieee80211r", "isolate", "hidden", "disabled")}
        same["mode"] = lambda one: True
        same["encryption"] = lambda one: security_of(one) == security

        if options["key"] is LOCKED:
            del options["key"]

        self.want("wireless", "wifi-iface", section, f"{line.name}_{radio.name}", options, label, line.key, same)

        if radio.on("disabled") and radio_line and radio_line["off"]:
            self.plan.warnings.append(f"WiFi {line.name}: the {radio_band(radio) or radio.name} radio is switched off, under Radios")
        elif radio.on("disabled") and not line["off"]:
            self.radio_on(radio, line, radio_line is None)

        if radio_band(radio) in ("5g", "6g") and not radio.get("country") and not (radio_line and radio_line["country"]):
            text = f"the {radio_band(radio)} radio has no country, it may stay off without: set it under WiFi, Radios"

            if text not in self.plan.warnings:
                self.plan.warnings.append(text)

    def password(self, line, section):
        """Return the password of a WiFi network."""
        word = self.secret(f"wifi:{line.name}")

        if word is not None:
            return LOCKED if word is not LOCKED and section and section.get("key") == uci.HIDDEN else word

        # Without one here that of the device stays
        if section and section.get("key"):
            return LOCKED

        text = f"WiFi {line.name}: it has no password yet (P under WiFi sets it)"

        if text not in self.plan.errors:
            self.wrong(line, text)

        return LOCKED

    def radio_on(self, radio, line, alone):
        """Turn a radio on, but not an open network it came with.

        ALONE is for a radio without a line of its own, that would do it.
        """
        if radio.name in self.turned_on:
            return

        self.turned_on.add(radio.name)

        if alone:
            self.step(f"radio {radio.name}: on", uci.put("wireless", radio.name, "disabled", None), line.key)

        wanted = {one["ssid"] for one in self.lines("ssid") if not one.removed}

        for other in self.sections("wireless", "wifi-iface"):
            if other.get("device") != radio.name or other.on("disabled") or other.get("ssid") in wanted:
                continue

            if security_of(other) == "open":
                self.step(f"WiFi {other.get('ssid')} on {radio.name}, which is open: off", uci.put("wireless", other.name, "disabled", "1"), line.key)
            else:
                self.plan.warnings.append(f"WiFi {other.get('ssid')} comes on the air too, as {radio.name} is turned on")

    # WireGuard

    def tunnels(self):
        """The tunnels this device is a member of."""
        lines = self.lines("tunnel")

        for line in lines:
            if line.device != self.switch.name or line["key"]:
                continue

            members = [other for other in lines if other.parts[0] == line.parts[0]]
            self.tunnel(line, members)

    def tunnel(self, line, members):
        """One tunnel."""
        name = tunnel_interface(line)
        section = next((one for one in self.sections("network", "interface") if one.name == name), None)
        there = self.sections("network", f"wireguard_{name}")
        label = f"WireGuard {line.parts[0]}"
        self.note(line, "network", section)

        if line.removed:
            for peer in there if section else []:
                self.drop("network", peer, f"{label}: peer {peer.get('description') or peer.name}", line.key)

            if section:
                self.drop("network", section, label, line.key)

            return

        if section and section.get("proto") != "wireguard":
            self.wrong(line, f"{label}: there is a network {name} already that is no tunnel, interface= gives it another name")
            return

        if not self.state.facts.get("wg"):
            self.wrong(line, f"{label}: WireGuard is not installed there (apk add wireguard-tools)")
            return

        before = len(self.plan.steps)
        options = {"proto": "wireguard", "addresses": line.list("address"), "listen_port": line["port"] or None, "mtu": line["mtu"] or None}
        same = {"addresses": lambda one: {str(ipaddress.ip_interface(address)) for address in one.words("addresses") if "%" not in address} == {str(ipaddress.ip_interface(address)) for address in line.list("address")}}
        self.want("network", "interface", section, name, options, label, line.key, same)

        # The key is made on the device and never leaves it
        if not section:
            self.plan.steps[-1].commands.append(f'u set network.{name}.private_key="$(wg genkey)"')
        elif not section.get("private_key"):
            self.step(f"{label}: a new key", [f'u set network.{name}.private_key="$(wg genkey)"'], line.key)

        for other in members:
            if other is not line:
                self.peer(line, other, members, there, name)

        if section and len(self.plan.steps) > before:
            self.plan.restart.append(name)

        if line["endpoint"] and line["port"]:
            self.open_port(line)

    def peer(self, line, other, members, there, name):
        """One peer of a tunnel."""
        label = f"WireGuard {line.parts[0]}: peer {other.name}"
        gone = other.removed
        key = other["key"]

        if key:
            gone = gone or line.device not in vias(other, members)
        else:
            key = self.states[other.device].facts.get("keys", {}).get(tunnel_interface(other), "") if other.device in self.states else ""

        section = next((one for one in there if one.get("public_key") == key), None) if key else None

        if other["key"]:
            self.note(other, "network", section)

        if gone:
            if section and (other.removed or f"network.{section.name}" in self.owned):
                self.drop("network", section, label, other.key)

            return

        if not key:
            self.plan.warnings.append(f"{label}: its public key is not known yet. Deploy {other.device}, then this one again")
            return

        allowed = host_nets(other)

        # Those that are a peer of the other one only are reached through it
        for third in members:
            if third["key"] and not other["key"] and not third.removed and line.device not in vias(third, members) and vias(third, members)[0] == other.device:
                allowed += host_nets(third)

        options = {
            "description": other.name,
            "public_key": key,
            "endpoint_host": other["endpoint"] or None,
            "endpoint_port": (other["port"] or "51820") if other["endpoint"] else None,
            "persistent_keepalive": line["keepalive"] or (other["keepalive"] if other["key"] else "") or None,
            "allowed_ips": allowed,
            "route_allowed_ips": None if other["noroute"] else "1",
        }
        same = {
            "description": lambda one: bool(one.get("description")),
            "endpoint_port": lambda one: (one.get("endpoint_port") or "51820") == (options["endpoint_port"] or "51820"),
            "allowed_ips": lambda one: nets(one.words("allowed_ips")) == nets(allowed),
            "route_allowed_ips": lambda one: one.on("route_allowed_ips") == (not other["noroute"]),
        }
        self.want("network", f"wireguard_{name}", section, f"{name}_{other.name}", options, label, other.key, same)

    def open_port(self, line):
        """Tell when the firewall does not let the others in."""
        rules = [one for one in self.lines("rule") if not one.removed]
        done = any(one["do"] == "accept" and one["to"] == "router" and line["port"] in one.list("port") for one in rules)
        there = any(one.get("target").upper() == "ACCEPT" and not one.get("dest") and line["port"] in one.words("dest_port") for one in self.sections("firewall", "rule"))

        if self.sections("firewall", "zone") and not done and not there:
            self.plan.warnings.append(f"WireGuard {line.parts[0]}: no rule of the firewall opens UDP port {line['port']} for the others")

    # The firewall

    def firewall(self):
        """The zones, the ways between them, and the rules."""
        default = next(iter(self.sections("firewall", "defaults")), uci.Section("", ""))
        zones = {one.get("name") for one in self.sections("firewall", "zone")} | {line.name for line in self.lines("zone") if not line.removed}
        networks = {one.name for one in self.sections("network", "interface")} | {name.partition(".")[2] for name in self.kept if name.startswith("network.")}

        for line in self.lines("zone"):
            section = next((one for one in self.sections("firewall", "zone") if one.get("name") == line.name), None)

            if self.gone_or_wanted(line, section, f"zone {line.name}"):
                continue

            options = {"name": line.name, "network": line.list("networks") or None}
            options.update({way: line[way].upper() for way in ("input", "output", "forward")})
            options.update({"masq": "1" if line["masq"] else None, "mtu_fix": "1" if line["mss"] else None})
            same = {way: lambda one, way=way: (one.get(way) or default.get(way) or "DROP").upper() == line[way].upper() for way in ("input", "output", "forward")}
            same.update({"masq": lambda one, line=line: one.on("masq") == bool(line["masq"]), "mtu_fix": lambda one, line=line: one.on("mtu_fix") == bool(line["mss"])})
            self.want("firewall", "zone", section, f"zone_{line.name}", options, f"zone {line.name}", line.key, same)

            for name in set(line.list("networks")) - networks:
                self.plan.warnings.append(f"zone {line.name}: there is no network {name}")

        for line in self.lines("forward"):
            section = next((one for one in self.sections("firewall", "forwarding") if (one.get("src"), one.get("dest")) == (line["from"], line["to"])), None)

            if not self.gone_or_wanted(line, section, f"forward {line['from']} to {line['to']}") and self.zones_there(line, zones):
                self.want("firewall", "forwarding", section, f"forward_{line.name}", {"src": line["from"], "dest": line["to"]}, f"forward {line['from']} to {line['to']}", line.key)

        order = []

        for line in self.lines("rule"):
            section = self.labelled("rule", line)

            if not self.gone_or_wanted(line, section, f"rule {line.label}") and self.zones_there(line, zones):
                order.append(self.rule(line, section))

        for line in self.lines("redirect"):
            section = self.labelled("redirect", line)

            if not self.gone_or_wanted(line, section, f"port forward {line.label}") and self.zones_there(line, zones):
                self.redirect(line, section)

        self.order(order)

    def gone_or_wanted(self, line, section, label):
        """Remove what a line says to remove; tells if that was all."""
        self.note(line, "firewall", section)

        if line.removed and section:
            self.drop("firewall", section, label, line.key)

        return line.removed

    def labelled(self, kind, line):
        """Return the rule with the name of a line."""
        fits = [one for one in self.sections("firewall", kind) if one.get("name") == line.label]

        if len(fits) > 1:
            self.plan.warnings.append(f"{len(fits)} of the firewall are called {line.label}: the first one is taken")

        return fits[0] if fits else None

    def zones_there(self, line, zones):
        """Tell whether the zones of a line are there."""
        for way in ("from", "to"):
            if line[way] and line[way] not in zones | {"any", "router"}:
                self.wrong(line, f"{line.kind} {line.label}: there is no zone {line[way]}")
                return False

        return True

    @staticmethod
    def zone_option(name):
        """Return a zone of the files as the firewall names it."""
        return {"router": None, "any": "*", "": None}.get(name, name)

    def rule(self, line, section):
        """One rule."""
        options = {
            "name": line.label,
            "src": self.zone_option(line["from"]),
            "dest": self.zone_option(line["to"]),
            "family": line["family"] or None,
            "proto": ["all"] if line["proto"] == "any" else line.list("proto") or None,
            "src_ip": line.list("src") or None,
            "src_port": line.list("sport") or None,
            "dest_ip": line.list("dst") or None,
            "dest_port": line.list("port") or None,
            "icmp_type": line.list("icmp") or None,
            "limit": line["limit"] or None,
            "target": line["do"].upper(),
            "enabled": "0" if line["off"] else None,
        }
        same = self.same_rule(line)
        same["target"] = lambda one: one.get("target").upper() == line["do"].upper()
        same["src_ip"] = lambda one: nets(one.words("src_ip")) == nets(line.list("src"))
        same["src_port"] = lambda one: ports(one.words("src_port")) == set(line.list("sport"))
        same["dest_ip"] = lambda one: nets(one.words("dest_ip")) == nets(line.list("dst"))
        same["dest_port"] = lambda one: ports(one.words("dest_port")) == set(line.list("port"))
        return self.want("firewall", "rule", section, f"rule_{line.name}", options, f"rule {line.label}", line.key, same)

    @staticmethod
    def same_rule(line):
        """Return how to compare what rules and port forwards both have."""
        return {
            "proto": lambda one: protocols(one.words("proto")) == protocols(line.list("proto")),
            "enabled": lambda one: (one.get("enabled") != "0") == (not line["off"]),
            "family": lambda one: one.get("family").replace("any", "") == line["family"],
        }

    def redirect(self, line, section):
        """One port forward."""
        options = {
            "name": line.label,
            "target": "DNAT",
            "src": self.zone_option(line["from"]),
            "dest": self.zone_option(line["to"]),
            "proto": ["all"] if line["proto"] == "any" else line.list("proto") or None,
            "src_ip": line["src"] or None,
            "src_dip": line["dst"] or None,
            "src_dport": line["port"] or None,
            "dest_ip": line["host"],
            "dest_port": line["toport"] or None,
            "enabled": "0" if line["off"] else None,
        }
        same = self.same_rule(line)
        same["target"] = lambda one: one.get("target").upper() in ("", "DNAT")
        same["src_ip"] = lambda one: nets(one.words("src_ip")) == nets(line.list("src"))
        same["src_dip"] = lambda one: nets(one.words("src_dip")) == nets(line.list("dst"))
        same["dest_ip"] = lambda one: nets(one.words("dest_ip")) == nets(line.list("host"))
        same["src_dport"] = lambda one: ports(one.words("src_dport")) == set(line.list("port"))
        same["dest_port"] = lambda one: ports(one.words("dest_port")) == set(line.list("toport"))
        self.want("firewall", "redirect", section, f"redirect_{line.name}", options, f"port forward {line.label}", line.key, same)

    def order(self, wanted):
        """Let the rules have the order of the file, the others stay put."""
        # New sections come at the end, in the order they are made
        made = [match.group(1) for step in self.plan.steps for command in step.commands for match in [re.match(r"u set firewall\.([^.=]+)=", command)] if match]
        every = [one.name for one in self.sections("firewall")] + made
        places = [index for index, name in enumerate(every) if name in wanted]

        if [every[index] for index in places] == wanted:
            return

        for index, name in zip(places, wanted):
            every[index] = name

        self.step("the order of the rules of the firewall", [f"u reorder firewall.{name}={index}" for index, name in enumerate(every)])

    # The end

    def leftovers(self):
        """Remove what netconfig made and no file has any more."""
        for package in ("wireless", "dhcp", "firewall", "network"):
            for section in self.sections(package):
                where = f"{package}.{section.name}"

                if where in self.owned and where not in self.kept and section.kind != "bridge-vlan":
                    self.drop(package, section, f"{section.kind} {section.get('name') or section.get('ssid') or section.get('description') or section.name}")

    def reachable(self):
        """Refuse to remove the address that the device is reached at."""
        address = self.state.facts.get("reached", "")

        for line in self.lines("network"):
            section = next((one for one in uci.sections(self.state, "network", "interface") if one.name == line.name), None)
            before = [one.partition("/")[0] for one in addresses(section)] if section else []
            after = [one.partition("/")[0] for one in line.list("address")]

            if address in before and (line.removed or address not in after):
                self.wrong(line, f"network {line.name}: netconfig reaches the device at {address}. Give it both addresses first (with a comma), then change the one in switches.conf")
