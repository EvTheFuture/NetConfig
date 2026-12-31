"""Taking what an OpenWrt device has already into the files."""

import base64
import ipaddress
import re

from . import uci
from .config import split_unique
from .firewall import EVERY, nets, ports, protocols
from .fw_openwrt import base_label, for_every_zone, full_time, is_marking, weekdays
from .lines import ANY, KINDS, ROUTER, Line, check_line, is_section
from .model import ConfigError
from .router import OWN, addresses, radio_band, security_of, tunnel_interface, vlan_of
from .times import DAY, DAYS, WEEK, common, joined, text_of

# When a rule is for some time only
TIMED = {"start_time", "stop_time", "weekdays"}

# The options of a rule that the files know; a rule with others is left alone
RULE = {"name", "src", "dest", "family", "proto", "src_ip", "src_port", "dest_ip", "dest_port", "icmp_type", "limit", "target", "enabled", "mark", "log"} | TIMED
MARK = RULE - {"limit", "log", "icmp_type"} | {"set_mark"}
REDIRECT = {"name", "src", "dest", "proto", "src_ip", "src_dip", "src_dport", "dest_ip", "dest_port", "target", "enabled", "family", "mark"} | TIMED
NAT = {"name", "src", "proto", "src_ip", "dest_ip", "dest_port", "snat_ip", "snat_port", "target", "enabled", "family", "mark"}


def word(text, fallback):
    """Return a text as a name of the files."""
    text = "".join(letter if letter.isascii() and (letter.isalnum() or letter in "_.-") else "-" for letter in text).strip("-._")
    return text or fallback


def yes(value):
    """Return a switch as the files have it."""
    return "yes" if value else ""


def time_of(one):
    """Return when a rule holds, None when the files cannot say it.

    A time over midnight goes with both ends of each of its days there.
    """
    start, stop = (full_time(one.get(option)) or usual for option, usual in (("start_time", "00:00:00"), ("stop_time", "23:59:59")))
    days = weekdays(" ".join(one.words("weekdays")))

    if not all(re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d:00", text) or text == "23:59:59" for text in (start, stop)) or start == stop or start == "23:59:59" or days - set(DAYS):
        return None

    begin, end = (DAY if text == "23:59:59" else int(text[:2]) * 60 + int(text[3:5]) for text in (start, stop))
    hours = [(begin, end)] if begin < end else [(0, end), (begin, DAY)]
    spans = joined((day * DAY + first, day * DAY + last) for day in range(7) for first, last in hours if first < last)
    chosen = joined((DAYS.index(day) * DAY, (DAYS.index(day) + 1) * DAY) for day in days) or [(0, WEEK)]
    spans = common(spans, chosen)
    return None if not spans else "" if spans == [(0, WEEK)] else text_of(spans)


def hosts(values):
    """Return addresses and networks as the files have them."""
    return ",".join(re.sub(r"^([^:]*)/32$|/128$", r"\1", value) for value in sorted(nets(values)))


class Import:
    """The lines for one device. Nothing is written before all is known."""

    def __init__(self, switch, config, state, states):
        self.switch = switch
        self.config = config
        self.state = state
        self.states = states
        self.lines = []
        self.odd = []

        # What is good to know about what was taken
        self.notes = []

        # All of the device is taken, not only shown or one line of it
        self.whole = False
        self.secrets = {}

        # Lines that are in a file already and get other words, by their name
        self.changed = {}
        self.dropped = []

    def known(self, kind):
        """Return the lines of a kind that are there, or will be."""
        gone = [line.key for line in self.dropped]
        return [self.changed.get(line.key, line) for line in self.config.of_kind(kind) if line.key not in gone] + [line for line in self.lines if line.kind == kind]

    def add(self, kind, key, options, text=""):
        """Add a line, when nothing is wrong with it."""
        line = Line(kind, key, {name: value for name, value in options.items() if value}, text)

        try:
            check_line(line, key)
        except ConfigError as error:
            self.odd.append(str(error))
            return None

        self.lines.append(line)
        return line

    def free_key(self, kind, base):
        """Return a name that no line of the kind has yet."""
        names = {line.key for line in self.known(kind)}
        key, number = base, 2

        while key in names:
            key, number = f"{base}-{number}", number + 1

        return key

    def make(self):
        """Collect all lines."""
        self.networks()
        self.radios()
        self.wifi()
        self.tunnels()
        self.firewall()
        return self

    def networks(self):
        """The networks and what DHCP gives there."""
        there = {line.key for line in self.config.of_kind("network", self.switch.name)}
        pools = {one.get("interface"): one for one in uci.sections(self.state, "dhcp", "dhcp")}

        for one in uci.sections(self.state, "network", "interface"):
            proto = one.get("proto")
            device = one.get("device")
            key = f"{self.switch.name}/{one.name}"

            if key in there or one.name == "loopback" or proto == "wireguard":
                continue

            if proto not in ("static", "dhcp", "none") or not device or device.startswith("@") or is_section(one.name) or (proto == "static" and not addresses(one)):
                self.odd.append(f"network {one.name} ({proto or 'no protocol'})")
                continue

            vid = vlan_of(self.state, device)
            options = {
                "vlan": str(vid) if vid else "",
                "device": "" if vid else device,
                "address": ",".join(addresses(one)) if proto == "static" else proto,
                "gateway": one.get("gateway"),
                "dns": ",".join(one.words("dns")),
                "ip6": one.get("ip6assign"),
            }
            pool = pools.get(one.name)

            if pool and pool.on("ignore"):
                options["dhcp"] = "off"
            elif pool and proto == "static" and pool.get("start").isdigit() and pool.get("limit").isdigit():
                options["dhcp"] = f"{pool.get('start')}-{int(pool.get('start')) + int(pool.get('limit')) - 1}"
                options["lease"] = pool.get("leasetime")

            self.add("network", key, options)

    def radios(self):
        """The radios that have a channel, a width or a country."""
        there = {line.name for line in self.config.of_kind("radio", self.switch.name)}
        radios = uci.sections(self.state, "wireless", "wifi-device")
        bands = [radio_band(one) for one in radios]

        for one in radios:
            band = radio_band(one)

            # Two radios of one band need their own names
            name = band if band and bands.count(band) == 1 else one.name

            if name in there:
                continue

            width = one.get("htmode").lstrip("ABCDEFGHIJKLMNOPQRSTUVWXYZ").strip("+-")
            channel = one.get("channel")
            options = {"channel": channel, "width": width, "country": one.get("country"), "power": one.get("txpower"), "off": yes(one.on("disabled"))}
            self.add("radio", f"{self.switch.name}/{name}", options)

    def wifi(self):
        """The WiFi networks: one line for the same one on many radios."""
        devices = uci.sections(self.state, "wireless", "wifi-device")
        radios = {one.name: radio_band(one) for one in devices}
        silent = [one.name for one in devices if one.on("disabled")]
        interfaces = {one.name: one for one in uci.sections(self.state, "network", "interface")}
        found = {}

        for one in uci.sections(self.state, "wireless", "wifi-iface"):
            security = security_of(one)
            network = one.get("network")

            if (one.on("disabled") or one.get("device") in silent) and one.get("ssid") == "OpenWrt" and security == "open":
                # The one every device comes with, not on the air
                continue

            if one.get("mode") not in ("", "ap") or not security or network not in interfaces or one.get("device") not in radios:
                self.odd.append(f"WiFi {one.get('ssid') or one.name} ({one.get('mode') or 'ap'}, {one.get('encryption') or 'no encryption'})")
                continue

            if any(line["ssid"] == one.get("ssid") for line in self.config.of_kind("ssid", self.switch.name)):
                continue

            band = radios[one.get("device")]

            if band == "6g" and security == "wpa3":
                # On 6 GHz there is no other one, so it may be the same line
                security = next((key[3] for key in found if key[0] == one.get("ssid")), security)

            vid = vlan_of(self.state, interfaces[network].get("device"))
            same = (one.get("ssid"), str(vid) if vid else "", "" if vid else network, security, one.on("ieee80211r"), one.on("isolate"), one.on("hidden"), one.on("disabled"), one.get("key"))
            found.setdefault(same, []).append(band)

        for (ssid, vlan, network, security, roaming, isolate, hidden, off, key), bands in found.items():
            options = {
                "ssid": ssid, "vlan": vlan, "network": network, "security": security, "on": self.switch.name,
                "bands": "" if set(bands) == set(radios.values()) else ",".join(sorted(bands)),
                "roaming": yes(roaming), "isolate": yes(isolate), "hidden": yes(hidden), "off": yes(off),
            }
            other = next((line for line in self.known("ssid") if all(line[name] == value for name, value in options.items() if name != "on")), None)

            # The same as on other devices: this one is added to the line
            if other and (key == uci.HIDDEN or self.config_secret(other.key) in (None, key)):
                if self.switch.name not in other.list("on"):
                    self.changed[other.key] = Line("ssid", other.key, dict(other.options, on=f"{other['on']},{self.switch.name}"), other.text)

                name = other.key
            else:
                line = self.add("ssid", self.free_key("ssid", word(ssid, "wifi")), options)
                name = line.key if line else None

            if name and key and security.startswith("wpa"):
                self.secrets[f"wifi:{name}"] = key

    def config_secret(self, key):
        """Return the password of a WiFi network that is known already."""
        value = self.secrets.get(f"wifi:{key}") or self.secret(f"wifi:{key}")
        return value if isinstance(value, str) else None

    @staticmethod
    def secret(_):
        """Give a saved password; replaced by who has them."""
        return None

    def tunnels(self):
        """The tunnels of WireGuard and their peers."""
        for one in uci.sections(self.state, "network", "interface"):
            if one.get("proto") != "wireguard":
                continue

            mine = [line for line in self.config.of_kind("tunnel", self.switch.name) if line.device == self.switch.name and tunnel_interface(line) == one.name]

            if mine:
                continue

            own = self.state.facts.get("keys", {}).get(one.name, "")

            # Known as an outside member of the tunnel of another device
            before = next((line for line in self.known("tunnel") if own and line["key"] == own), None)
            tunnel = before.parts[0] if before else word(one.name, "wg")

            if not before and any(line.parts[0] == tunnel for line in self.known("tunnel")):
                tunnel = f"{self.switch.name}-{one.name}"

            peers = [peer for peer in uci.sections(self.state, "network", f"wireguard_{one.name}") if peer.get("public_key") and not peer.on("disabled")]
            keep = {peer.get("persistent_keepalive") for peer in peers}
            options = {
                "address": ",".join(address for address in one.words("addresses") if "%" not in address),
                "endpoint": before["endpoint"] if before else "",
                "port": one.get("listen_port"),
                "routes": before["routes"] if before else "",
                "keepalive": keep.pop() if len(keep) == 1 else "",
                "mtu": one.get("mtu"),
                "interface": one.name if one.name != tunnel else "",
            }

            if options["keepalive"] == "0":
                options["keepalive"] = ""

            if options["address"] and any("/" not in address for address in options["address"].split(",")):
                options["address"] = ",".join(address if "/" in address else str(ipaddress.ip_network(address)) for address in options["address"].split(","))

            line = self.add("tunnel", f"{tunnel}/{self.switch.name}", options)

            if not line:
                continue

            if before:
                self.dropped.append(before)

            for number, peer in enumerate(peers, 1):
                self.peer(line, tunnel, peer, number, len(keep) == 0 and bool(options["keepalive"]))

    def peer(self, line, tunnel, peer, number, same_keepalive):
        """One peer that is no device here."""
        key = peer.get("public_key")
        managed = [other for other in self.known("tunnel") if other.parts[0] == tunnel and not other["key"] and other is not line]

        if any(self.states[other.device].facts.get("keys", {}).get(tunnel_interface(other)) == key for other in managed if other.device in self.states):
            return

        there = next((other for other in self.known("tunnel") if other["key"] == key and other.parts[0] == tunnel), None)

        if there:
            # A peer of this device too
            if there["via"] and self.switch.name not in there.list("via"):
                changed = Line("tunnel", there.key, dict(there.options, via=f"{there['via']},{self.switch.name}"), there.text)

                if there in self.lines:
                    self.lines[self.lines.index(there)] = changed
                else:
                    self.changed[there.key] = changed

            return

        try:
            inside = [ipaddress.ip_interface(address).network for address in line.list("address")]
            allowed = [ipaddress.ip_network(value, strict=False) for value in peer.words("allowed_ips")]
        except ValueError:
            self.odd.append(f"WireGuard peer {peer.get('description') or peer.name}: its allowed IPs")
            return

        alone = [net for net in allowed if net.num_addresses == 1 and any(net.version == wide.version and net.subnet_of(wide) for wide in inside)]
        name = self.free_key("tunnel", f"{tunnel}/{word(peer.get('description'), f'peer{number}')}")
        options = {
            "address": ",".join(f"{net.network_address}/{next(wide.prefixlen for wide in inside if net.version == wide.version and net.subnet_of(wide))}" for net in alone),
            "endpoint": peer.get("endpoint_host"),
            "port": peer.get("endpoint_port") if peer.get("endpoint_host") else "",
            "routes": ",".join(str(net) for net in allowed if net not in alone),
            "keepalive": "" if same_keepalive or peer.get("persistent_keepalive") == "0" else peer.get("persistent_keepalive"),
            "key": key,
            "via": self.switch.name,
            "noroute": yes(not peer.on("route_allowed_ips")),
        }
        self.add("tunnel", name, options)

    def firewall(self):
        """The zones, forwards and rules."""
        device = self.switch.name
        default = next(iter(uci.sections(self.state, "firewall", "defaults")), uci.Section("", ""))
        there = {(line.kind, line.label) for kind in ("zone", "rule", "redirect", "nat", "mark") for line in self.config.of_kind(kind, device)}
        owned = {name for one in uci.sections(self.state, OWN) for name in one.words("section")}
        ways = {(line["from"], line["to"]) for line in self.config.of_kind("forward", device)}

        for one in uci.sections(self.state, "firewall", "zone"):
            if ("zone", one.get("name")) in there:
                continue

            options = {"networks": ",".join(one.words("network")), "interfaces": ",".join(re.sub(r"\+$", "*", name) for name in one.words("device"))}
            options.update({way: (one.get(way) or default.get(way) or "DROP").lower() for way in ("input", "output", "forward")})
            options.update({"masq": yes(one.on("masq")), "mss": yes(one.on("mtu_fix"))})
            self.add("zone", f"{device}/zone/{one.get('name')}", options)

        for one in uci.sections(self.state, "firewall", "forwarding"):
            way = (one.get("src"), one.get("dest"))

            if way in ways:
                continue

            if set(one.options) - {"src", "dest", "name"} or not all(way) or "*" in way:
                self.odd.append(f"forward {way[0]} to {way[1]}")
                continue

            ways.add(way)
            self.add("forward", self.free_key("forward", f"{device}/forward/{way[0]}-{way[1]}"), {"from": way[0], "to": way[1]})

        found = self.found_rules()
        labels = [(kind, one.get("name")) for one, kind in found]

        for one, kind in found:
            label = one.get("name")

            # One line may have been written as many rules
            known = {name for its, name in there if its == kind}
            mine = f"firewall.{one.name}" in owned and base_label(label, known) in known

            if (kind, label) in there or mine:
                continue

            # Without a name of its own it cannot be found again
            if not label or labels.count((kind, label)) > 1:
                self.odd.append(f"{kind} {label or one.name}" + (": more than one has this name" if label else ": it has no name"))
                continue

            options = getattr(self, kind)(one)

            if options is None:
                self.odd.append(f"{kind} {label}: it has more to it than the files can say")
                continue

            name = word(label, one.name)
            options.update({"name": label if name != label else "", "off": yes(one.get("enabled") == "0")})
            self.add(kind, self.free_key(kind, f"{device}/{kind}/{name}"), options)

    def found_rules(self):
        """Return the rules of all kinds, each with its kind."""
        found = [(one, "mark" if is_marking(one) else one.kind) for kind in ("rule", "redirect", "nat") for one in uci.sections(self.state, "firewall", kind)]

        # The rules for all zones first: that is how the device does it
        return sorted(found, key=lambda pair: pair[1] == "rule" and not for_every_zone(*self.ways(pair[0])))

    def labels(self, kind):
        """Return the names of the rules of a kind in their order there."""
        known = {line.label for line in self.config.of_kind(kind, self.switch.name)}
        return [base_label(one.get("name"), known) for one, its in self.found_rules() if its == kind]

    @staticmethod
    def ways(one):
        """Return the zones of a rule as the files name them."""
        return [{"": ROUTER, "*": ANY}.get(one.get(way), one.get(way)) for way in ("src", "dest")]

    @staticmethod
    def shared(one):
        """Return the protocol and the IP version of a rule."""
        proto = protocols(one.words("proto"))
        words = "any" if proto & EVERY else "" if proto == {"tcp", "udp"} else ",".join(sorted(proto))
        return {"proto": words, "family": one.get("family").replace("any", "")}

    def rule(self, one):
        """Return a rule, None when it does something else than the files."""
        target = one.get("target").lower()
        when = time_of(one)

        if when is None or set(one.options) - RULE or target not in ("accept", "reject", "drop") or not (one.get("src") or one.get("dest")):
            return None

        source, target_zone = self.ways(one)
        return {
            "do": target,
            "from": source,
            "to": target_zone,
            **self.shared(one),
            "mark": one.get("mark").replace(" ", ""),
            "log": "" if one.get("log") == "0" else "yes" if one.on("log") else one.get("log"),
            "port": ",".join(sorted(ports(one.words("dest_port")))),
            "src": hosts(one.words("src_ip")),
            "dst": hosts(one.words("dest_ip")),
            "sport": ",".join(sorted(ports(one.words("src_port")))),
            "icmp": ",".join(split_unique(one.words("icmp_type"))),
            "limit": one.get("limit"),
            "time": when,
        }

    def mark(self, one):
        """Return a mark, None when it is made at another moment."""
        source, target = self.ways(one)
        when = time_of(one)

        if when is None or set(one.options) - MARK or source == ANY or target == ROUTER and source != ROUTER or source == ROUTER and target == ANY:
            return None

        shared = self.shared(one)
        return {
            "set": one.get("set_mark"),
            "from": source,
            "to": "" if target in (ANY, ROUTER) else target,
            "proto": {"": "tcp,udp", "any": ""}.get(shared["proto"], shared["proto"]),
            "family": shared["family"],
            "port": ",".join(sorted(ports(one.words("dest_port")))),
            "src": hosts(one.words("src_ip")),
            "dst": hosts(one.words("dest_ip")),
            "sport": ",".join(sorted(ports(one.words("src_port")))),
            "mark": one.get("mark").replace(" ", ""),
            "time": when,
        }

    def nat(self, one):
        """Return a NAT rule, None when the files have no word for it."""
        done = {"": "masquerade", "MASQUERADE": "masquerade", "SNAT": "snat", "ACCEPT": "keep"}.get(one.get("target").upper())

        if set(one.options) - NAT or not done or one.get("src") in ("", "*") or one.get("family") == "any":
            return None

        proto = protocols(one.words("proto")) if one.words("proto") else EVERY
        return {
            "do": done,
            "to": one.get("src"),
            "address": one.get("snat_ip"),
            "toport": one.get("snat_port").replace(":", "-"),
            "proto": "" if proto & EVERY else ",".join(sorted(proto)),
            "port": ",".join(sorted(ports(one.words("dest_port")))),
            "src": hosts(one.words("src_ip")),
            "dst": hosts(one.words("dest_ip")),
            "mark": one.get("mark").replace(" ", ""),
            "family": one.get("family"),
        }

    def redirect(self, one):
        """Return a port forward, None when it is another kind."""
        when = time_of(one)

        if when is None or set(one.options) - REDIRECT or one.get("target").upper() not in ("", "DNAT") or not one.get("src") or not one.get("dest_ip") or one.get("family") not in ("", "ipv4", "any"):
            return None

        options = self.shared(one)
        del options["family"]
        return {
            "from": "any" if one.get("src") == "*" else one.get("src"),
            **options,
            "port": ",".join(sorted(ports(one.words("src_dport")))),
            "to": one.get("dest"),
            "host": one.get("dest_ip"),
            "toport": ",".join(sorted(ports(one.words("dest_port")))),
            "src": hosts(one.words("src_ip")),
            "dst": hosts(one.words("src_dip")),
            "mark": one.get("mark").replace(" ", ""),
            "time": when,
        }


def new_client():
    """Return a private and a public key of WireGuard for a phone."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError as error:
        raise ConfigError("making keys needs a package: apk add py3-cryptography") from error

    key = X25519PrivateKey.generate()
    raw = serialization.Encoding.Raw
    private = key.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public = key.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
    return base64.b64encode(private).decode("ascii"), base64.b64encode(public).decode("ascii")


def kinds_text(lines):
    """Return how many lines of each kind there are, in words."""
    counts = {}

    for line in lines:
        counts[line.kind] = counts.get(line.kind, 0) + 1

    return ", ".join(f"{count} {KINDS[kind].title.lower() if count > 1 and kind != 'ssid' else KINDS[kind].one}" for kind, count in counts.items())
