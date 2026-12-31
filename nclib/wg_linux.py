"""The tunnels of WireGuard on a Linux host, as wg-quick has them.

Each one has a file in /etc/wireguard. Only the rows that have to be others
are written anew, so PostUp, Table, DNS and preshared keys stay. A tunnel that
is up is changed with wg, without a stop. A new one is started with wg-quick,
the same way as when the host starts.

The secrets of a file never leave the host: netconfig gets ***1*** for the
first one, and the host puts the first one back when it writes the file.
"""

import base64
import dataclasses
import ipaddress
import re
import shlex

from .firewall import nets, parts
from .ifupdown import Block, with_size
from .lines import is_interface_name
from .plan import Step
from .router import host_nets, tunnel_interface, vias

SECRET = "***new***"

# These may be there more than once, or have more values with commas
LISTS = ("address", "allowedips", "dns")


def path_of(name):
    """Return the file of a tunnel."""
    return f"/etc/wireguard/{name}.conf"


def q(*words):
    """Return words for a shell."""
    return " ".join(shlex.quote(str(word)) for word in words)


def covered(net, wide):
    """Tell whether a network is inside one of some others."""
    net = ipaddress.ip_network(net)
    return any(net.version == one.version and net.subnet_of(one) for one in wide)


class Part:
    """The interface or a peer, with the comments that stand before it."""

    def __init__(self, kind, rows):
        self.kind = kind
        self.rows = rows

    @staticmethod
    def split(row):
        """Return the name and the value of a row, empty for others."""
        name, sign, value = row.partition("#")[0].partition("=")
        return (name.strip().lower(), value.strip()) if sign else ("", "")

    def values(self, name):
        """Return the values of an option."""
        found = [value for row in self.rows for its, value in [self.split(row)] if its == name.lower()]
        return [one.strip() for value in found for one in value.split(",") if one.strip()] if name.lower() in LISTS else found

    def get(self, name):
        """Return the value of an option, empty when it is not there."""
        return next(iter(self.values(name)), "")

    def put(self, name, value):
        """Set an option, or take it out for an empty value."""
        spots = [index for index, row in enumerate(self.rows) if self.split(row)[0] == name.lower()]
        new = [f"{name} = {value}"] if value else []

        if spots:
            for index in spots[:0:-1]:
                del self.rows[index]

            self.rows[spots[0]:spots[0] + 1] = new
            return

        # After the last one, before the empty lines at the end
        end = len(self.rows)

        while end and not self.rows[end - 1].strip():
            end -= 1

        self.rows[end:end] = new

    @property
    def comment(self):
        """The words of the comment before or in it, mostly its name."""
        return next((row.strip("# \t") for row in self.rows if row.lstrip().startswith("#") and "=" not in row and row.strip("# \t")), "")


class Conf:
    """One file."""

    def __init__(self, text=""):
        self.parts = [Part("", [])]

        for row in text.splitlines():
            head = re.fullmatch(r"\s*\[(\w+)\]\s*(#.*)?", row)

            if not head:
                self.parts[-1].rows.append(row)
                continue

            # A comment right before a peer is about that one
            before = []
            rows = self.parts[-1].rows

            while rows and rows[-1].lstrip().startswith("#") and "=" not in rows[-1]:
                before.insert(0, rows.pop())

            self.parts.append(Part(head.group(1).lower(), before + [row]))

    @property
    def interface(self):
        """The part about the host itself."""
        found = next((part for part in self.parts if part.kind == "interface"), None)

        if not found:
            found = Part("interface", ["[Interface]"])
            self.parts.insert(1, found)

        return found

    @property
    def peers(self):
        """The peers by their public key."""
        return {part.get("PublicKey"): part for part in self.parts if part.kind == "peer" and part.get("PublicKey")}

    def add_peer(self, key, name):
        """Add a peer and return it."""
        rows = self.parts[-1].rows

        if rows and rows[-1].strip():
            rows.append("")

        self.parts.append(Part("peer", [f"# {name}", "[Peer]", f"PublicKey = {key}"]))
        return self.parts[-1]

    def remove_peer(self, key):
        """Take a peer out."""
        self.parts.remove(self.peers[key])

    def text(self):
        """Return the file."""
        return "\n".join(row for part in self.parts for row in part.rows).rstrip("\n") + "\n"


def read_wireguard(parts_there, made):
    """Return what the answer of a host says about its tunnels."""
    live = {}

    # Like "port wg0 51820", "nets wg0 KEY NET NET" and "keep wg0 KEY 25"
    for row in parts_there["wglive"].splitlines():
        what, name, *rest = row.split()
        one = live.setdefault(name, {"port": "", "peers": {}})

        if what == "port" and rest:
            one["port"] = rest[0]
        elif what in ("nets", "keep") and rest:
            peer = one["peers"].setdefault(rest[0], {"nets": [], "keep": ""})
            peer[what] = [word for word in rest[1:] if word != "(none)"] if what == "nets" else rest[1].replace("off", "")

    def files(what):
        """Return the files of one sort, by the name of their tunnel."""
        return {name.removeprefix(what): base64.b64decode(text).decode("utf-8", "replace") for name, text in parts_there.items() if name.startswith(what)}

    waiting = files("wgwaiting ")
    waiting.update({name[7:]: None for name in parts_there if name.startswith("wggone ")})
    return {
        "tools": parts_there["wgtools"].strip() == "yes",
        "systemd": parts_there["wgsystemd"].strip() == "yes",
        "live": live,
        "conf": files("wgfile "),
        "waiting": waiting,
        "enabled": parts_there["wgenabled"].split(),
        "pending": {row.split()[0]: row.split()[1] == "on" for row in parts_there["wgpending"].splitlines()},
        "own": [word for word in made if "/" in word],
    }


def current(facts):
    """Return the files as they are after a save."""
    return {name: text for name, text in {**facts["conf"], **facts["waiting"]}.items() if text is not None}


@dataclasses.dataclass
class Peer:
    """How a peer shall be."""

    line: object
    name: str
    nets: list
    endpoint: str
    keepalive: str
    routes: bool


class Tunnels:
    """The tunnels of one host. It adds to the plan of its interfaces."""

    def __init__(self, net, config, states):
        """NET is the NetPlan, STATES are of every device."""
        self.net = net
        self.config = config
        self.states = states
        self.device = net.switch.name
        self.facts = net.net.get("wireguard") if net.net else None
        lines = config.of_kind("tunnel", self.device)
        self.members = lines
        mine = [line for line in lines if line.device == self.device and not line["key"]]
        self.mine = {tunnel_interface(line): line for line in mine if not line.ignored}

        # Those that are left alone
        self.left = {tunnel_interface(line) for line in mine if line.ignored}

        # What a change needs, see NetChange
        self.do = []
        self.back = []
        self.waiting = {}
        self.starts = {}
        self.own = []

        # Changes of the interfaces file, each a function of an Interfaces
        self.stanzas = []

        # The addresses after the change by interface, None for one that goes
        self.after = {}

    def label(self, name):
        """Return how a tunnel is called in the plan."""
        return f"WireGuard {self.mine[name].parts[0] if name in self.mine else name}"

    def step(self, name, text, about=""):
        """Add a change."""
        self.net.plan.steps.append(Step("net", f"{self.label(name)}: {text}", 0, about=about or (self.mine[name].key if name in self.mine else "")))

    def wrong(self, line, text):
        """Add an error."""
        self.net.wrong(line, f"WireGuard {line.parts[0]}: {text}")

    def warn(self, name, text):
        """Add a warning."""
        self.net.plan.warnings.append(f"{self.label(name)}: {text}")

    def make(self):
        """Look at every tunnel."""
        if not self.facts:
            if self.mine:
                self.net.plan.errors.append("its tunnels were not read yet: ask it again")

            return

        there = current(self.facts)
        own = set(self.facts["own"])

        for name, line in self.mine.items():
            conf = there.get(name)

            if conf is not None or name in self.net.now:
                self.net.plan.found[line.key] = "own" if f"{name}/" in own else "there"

            if line.removed:
                self.remove(name, conf)
            elif self.good(name, line, conf):
                self.tunnel(name, line, conf)

        # What netconfig made goes with its line
        for word in sorted(own):
            name, _, key = word.partition("/")

            if name in self.left:
                self.own.append(word)
            elif not key and name not in self.mine:
                self.remove(name, there.get(name))
            elif name not in self.mine and f"{name}/" not in own and key in Conf(there.get(name) or "").peers:
                self.own.append(word)

        # What waits for a save already, and is about no line here
        for name, text in self.facts["waiting"].items():
            if name not in self.mine and name not in self.after:
                self.waiting.setdefault(name, text)

        for name, on in self.facts["pending"].items():
            if self.after.get(name, True):
                self.starts.setdefault(name, on)

    @property
    def active(self):
        """Tell whether there is something about tunnels at all."""
        return bool(self.do or self.waiting or self.stanzas or self.after or self.starts)

    def good(self, name, line, conf):
        """Look whether netconfig can set a tunnel."""
        now = self.net.now.get(name)
        other = self.net.lines.get(name)

        if len(name) > 15 or is_interface_name(name):
            self.wrong(line, f"the interface {name}: {is_interface_name(name) or 'at most 15 letters'}")
        elif now and now.kind != "wireguard":
            self.wrong(line, f"there is an interface {name} already that is no tunnel, interface= gives it another name")
        elif other and other["address"] != "other":
            self.wrong(line, f"{name} has a line in interfaces.conf too. One is enough: remove that one (Only forget it here), its address is set by this one")
        elif not self.facts["tools"]:
            self.wrong(line, "WireGuard is not installed there (apk add wireguard-tools, or apt install wireguard-tools)")
        elif now and conf is None:
            self.wrong(line, f"{name} is up, but there is no {path_of(name)}: another program than wg-quick set it up, that is left alone")
        else:
            return True

        return False

    def group(self, line):
        """Return the members of the same tunnel."""
        return [one for one in self.members if one.parts[0] == line.parts[0]]

    # What is wanted

    def peers(self, line, conf):
        """Return the peers by their key, those that go, and if all are known."""
        members = self.group(line)
        wanted, gone, all_known = {}, [], True
        name = tunnel_interface(line)

        for other in members:
            if other is line:
                continue

            key = other["key"]

            if key:
                leaves = other.removed or self.device not in vias(other, members)

                if key in conf.peers:
                    self.net.plan.found[other.key] = "own" if f"{name}/{key}" in self.facts["own"] else "there"
            else:
                leaves = other.removed
                state = self.states.get(other.device)
                key = state.facts.get("keys", {}).get(tunnel_interface(other), "") if state else ""

            if leaves:
                if key in conf.peers and (other.removed or f"{name}/{key}" in self.facts["own"]):
                    gone.append(key)

                continue

            if not key:
                all_known = False
                self.warn(name, f"peer {other.name}: its public key is not known yet. Deploy {other.device}, then this one again")
                continue

            allowed = host_nets(other)

            # Those that are a peer of the other one only are reached through it
            for third in members:
                if third["key"] and not other["key"] and not third.removed and self.device not in vias(third, members) and vias(third, members)[0] == other.device:
                    allowed += host_nets(third)

            host = f"[{other['endpoint']}]" if ":" in other["endpoint"] else other["endpoint"]
            endpoint = f"{host}:{other['port'] or '51820'}" if host else ""
            wanted[key] = Peer(other, other.name, sorted(nets(allowed)), endpoint, line["keepalive"] or (other["keepalive"] if other["key"] else ""), not other["noroute"])

        # A line that went, or a device with another key
        if all_known:
            gone += [key for key in conf.peers if f"{name}/{key}" in self.facts["own"] and key not in wanted and key not in gone]

        return wanted, gone

    def tunnel(self, name, line, old):
        """One tunnel."""
        fresh = old is None
        conf = Conf(old or "")
        before = Conf(old or "")
        peers, gone = self.peers(line, conf)
        now = self.net.now.get(name)
        steps = len(self.net.plan.steps)

        if fresh:
            conf.interface.put("PrivateKey", SECRET)
            self.step(name, f"new, address {line['address']}" + (f", port {line['port']}" if line["port"] else ""))

        self.interface(name, line, conf, now, fresh)
        table = before.interface.get("Table").lower()

        # Where nothing makes a route, wg-quick has Table = off for all peers. One
        # inside the network of the tunnel needs no route
        own = [ipaddress.ip_interface(address).network for address in line.list("address")]
        outside = {peer.name: peer.routes for peer in peers.values() if any(not covered(net, own) for net in peer.nets)}

        if len(set(outside.values())) == 1 and all(outside.values()) == (table == "off"):
            conf.interface.put("Table", "" if table == "off" else "off")
        elif len(set(outside.values())) > 1:
            others = [other for other, routes in outside.items() if routes == (table == "off")]
            self.warn(name, f"{', '.join(others)}: routes are made for all of its peers or for none on a Linux host, here for {'none' if table == 'off' else 'all'}")

        for key in gone:
            self.step(name, f"peer {before.peers[key].comment or key}: removed")
            conf.remove_peer(key)

            if now:
                self.do.append(f"r wg set {q(name)} peer {q(key)} remove")

        for key, peer in peers.items():
            self.peer(name, conf, key, peer, now)

        if now:
            self.routes(name, before, conf)

        self.own += [f"{name}/"] * (fresh or f"{name}/" in self.facts["own"])
        self.own += [f"{name}/{key}" for key in conf.peers if key not in before.peers or f"{name}/{key}" in self.facts["own"]]
        started = self.start(name, line, fresh)
        self.write(name, conf.text())

        if fresh and started:
            self.do += [f"r wg-quick up /run/netconfig/try/wg/new/{name}.conf"]
            self.back += [f"wg-quick down /run/netconfig/try/wg/new/{name}.conf"]
        elif now and self.do:
            # All peers come back as they were, with their secrets
            self.do.insert(0, f"r wgkeep {q(name)}")
            self.back.insert(0, f"wg syncconf {q(name)} /run/netconfig/try/wg/{name}.old")

        if conf.text() != before.text() and len(self.net.plan.steps) == steps:
            self.step(name, f"it runs like that, but {path_of(name)} says something else: a save writes it there")

        if not now and not fresh and len(self.net.plan.steps) > steps:
            self.warn(name, f"it is not up now, so only {path_of(name)} is changed")

        self.look_at_port(line)

    def interface(self, name, line, conf, now, fresh):
        """Its addresses, port and MTU."""
        mine = conf.interface
        wanted = [with_size(address) for address in line.list("address")]
        text = self.net.text() if self.net.manager == "ifupdown" else None
        stanza = text.setup(name) if text else None
        outside = list(stanza.addresses) if stanza else []
        inside = [with_size(address) for address in mine.values("Address")]
        there = list(now.addresses) if now else [*inside, *(one for one in outside if one not in inside)]
        self.after[name] = wanted
        words = []

        if not fresh and set(there) != set(wanted):
            words.append(f"address {', '.join(there) or 'none'} to {', '.join(wanted)}")

        # If the setup has the address in the interfaces file, we need to change
        # it there: wg-quick only knows those of its own file
        more = [one for one in wanted if one not in inside and one not in outside]
        new_inside = [one for one in inside if one in wanted] + (more if not outside else [])
        new_outside = [one for one in outside if one in wanted] + (more if outside else [])

        if new_inside != inside:
            mine.put("Address", ", ".join(new_inside))

        if new_outside != outside:
            self.stanzas.append(lambda there: there.put(name, dataclasses.replace(there.setup(name), addresses=tuple(new_outside))))

        # Some programs that are WireGuard do not say their port, which is 0 then
        port = self.facts["live"].get(name, {}).get("port", "").removeprefix("0") if now else ""
        port = port or mine.get("ListenPort")

        if line["port"] != mine.get("ListenPort") or (line["port"] and now and port != line["port"]):
            mine.put("ListenPort", line["port"])
            words.append(f"port {port or 'any'} to {line['port'] or 'any'}")

            if now and line["port"] and port != line["port"]:
                self.do.append(f"r wg set {q(name)} listen-port {line['port']}")

        if line["mtu"] != mine.get("MTU") or (line["mtu"] and now and now.mtu != line["mtu"]):
            words.append(f"MTU {mine.get('MTU') or 'the usual one'} to {line['mtu'] or 'the usual one'}" + (", from its next start" if now and not line["mtu"] else ""))
            mine.put("MTU", line["mtu"])

            if now and line["mtu"] and now.mtu != line["mtu"]:
                self.do.append(f"r ip link set dev {q(name)} mtu {line['mtu']}")
                self.back.append(f"ip link set dev {q(name)} mtu {now.mtu}")

        if now:
            for address in [one for one in wanted if one not in there]:
                self.do.append(f"r ip addr add {q(address)} dev {q(name)}")
                self.back.append(f"ip addr del {q(address)} dev {q(name)}")

            for address in [one for one in there if one not in wanted]:
                self.do.append(f"r ip addr del {q(address)} dev {q(name)}")
                self.back.append(f"ip addr add {q(address)} dev {q(name)}")

        if words and not fresh:
            self.step(name, ", ".join(words))

    def peer(self, name, conf, key, peer, now):
        """One peer."""
        part = conf.peers.get(key)
        live = self.facts["live"].get(name, {}).get("peers", {}).get(key) if now else None
        words = []
        command = ""

        if not part:
            part = conf.add_peer(key, peer.name)
            words.append("new")

        if nets(part.values("AllowedIPs")) != set(peer.nets) or (live and nets(live["nets"]) != set(peer.nets)):
            words.append(f"networks {', '.join(sorted(nets(live['nets'] if live else part.values('AllowedIPs')))) or 'none'} to {', '.join(peer.nets)}" if "new" not in words else ", ".join(peer.nets))

            if nets(part.values("AllowedIPs")) != set(peer.nets):
                part.put("AllowedIPs", ", ".join(peer.nets))

        if part.get("Endpoint").lower() != peer.endpoint.lower():
            words.append(f"reached at {peer.endpoint or 'no address'}")
            part.put("Endpoint", peer.endpoint)
            command += f" endpoint {q(peer.endpoint)}" if peer.endpoint else ""

        keep = part.get("PersistentKeepalive").lower().replace("off", "")

        if (keep if keep != "0" else "") != peer.keepalive or (live and live["keep"] != peer.keepalive):
            words.append(f"keepalive {peer.keepalive or 'off'}")
            part.put("PersistentKeepalive", peer.keepalive)

        if now and not live and not words:
            words.append("is not there now, though the file has it")

        if words:
            self.step(name, f"peer {peer.name}: {', '.join(words)}", peer.line.key)

        if now and words:
            if not live and part.get("Endpoint") and not command:
                command = f" endpoint {q(part.get('Endpoint'))}"

            self.do.append(f"r wg set {q(name)} peer {q(key)}{command} persistent-keepalive {peer.keepalive or 0} allowed-ips {q(','.join(peer.nets))}")

    def routes(self, name, before, conf):
        """The routes to what is behind the peers, as wg-quick makes them."""
        def ways(its):
            """Return the networks that have a route, each with its table."""
            table = its.interface.get("Table").lower()
            return {(net, "" if table in ("", "auto") else table) for part in its.peers.values() for net in nets(part.values("AllowedIPs"))} if table != "off" else set()

        old, new = ways(before), ways(conf)

        for net, table in sorted(new - old) + sorted(old - new):
            if net.endswith("/0") and not table:
                self.warn(name, "whether everything goes through it changes when it is started again (wg-quick down and up)")
                continue

            added = [f"r wgroute {q(name)} {q(net)} {q(table)}"]
            removed = [f"wgunroute {q(name)} {q(net)} {q(table)}"]
            self.do += added if (net, table) in new else removed
            self.back += removed if (net, table) in new else [row.removeprefix("r ") for row in added]

    def start(self, name, line, fresh):
        """Say whether it comes up when the host starts; tell if it does."""
        wanted = line["start"] != "no"

        if self.net.manager == "ifupdown":
            text = self.net.text()
            there = text.setup(name)

            if not there and (fresh or line["start"] == "yes"):
                self.stanzas.append(lambda its: self.stanza(its, name))
                there = True

                if not fresh:
                    self.step(name, "comes up when the host starts")
            elif there and line["start"] and text.starts(name) != wanted:
                self.step(name, "comes up when the host starts" if wanted else "comes up by hand only, no more when the host starts")

            if there and (line["start"] or fresh):
                self.stanzas.append(lambda its: its.let_start(name, wanted))

            return wanted

        if not self.facts["systemd"]:
            if wanted and (fresh or line["start"]):
                self.warn(name, "nothing is known here that starts it with the host: start it with wg-quick up")

            return wanted

        enabled = name in self.facts["enabled"]

        if (fresh or line["start"]) and wanted != enabled:
            self.starts[name] = wanted

        if line["start"] and not fresh and wanted != self.facts["pending"].get(name, enabled):
            self.step(name, "comes up when the host starts" if wanted else "comes up by hand only, no more when the host starts")

        return wanted

    @staticmethod
    def stanza(there, name):
        """Add the stanza that starts a tunnel, for every ifupdown there is."""
        rows = [f"iface {name} inet manual", f"\tpre-up wg-quick up {name}", f"\tpost-down wg-quick down {name}"]
        there.append([Block([f"auto {name}"], ["auto", name]), Block(rows, rows[0].split())])

    def write(self, name, text):
        """Keep a file for a save, when it is another one."""
        if text != self.facts["conf"].get(name):
            self.waiting[name] = text

    def remove(self, name, conf):
        """Take a tunnel away."""
        there = self.net.text().setup(name) if self.net.manager == "ifupdown" else None

        if conf is None and name not in self.net.now and not there:
            # Nothing but the saved file may be left, which goes with a save
            if name in self.facts["conf"]:
                self.waiting[name] = None

            return

        if conf is None and name in self.net.now:
            if name in self.mine:
                self.wrong(self.mine[name], f"there is no {path_of(name)}, so another program set it up: that is left alone")

            return

        self.step(name, "removed")
        self.after[name] = None

        if name in self.facts["conf"]:
            self.waiting[name] = None

        if there:
            self.stanzas.append(lambda its: its.remove(name))

        if name in self.facts["enabled"]:
            self.starts[name] = False

        if name in self.net.now:
            self.do.append(f"r wgdown {q(name)}")
            self.back.append(f"wg-quick up /run/netconfig/try/wg/old/{name}.conf")
            self.back += [f"ip addr add {q(address)} dev {q(name)} 2>/dev/null" for address in self.net.now[name].addresses]

    def look_at_port(self, line):
        """Tell when the firewall does not let the others in."""
        if not line["endpoint"] or not line["port"] or not self.config.of_kind("zone", self.device):
            return

        rules = [one for one in self.config.of_kind("rule", self.device) if not one.removed and not one["off"]]

        if not any(one["do"] == "accept" and one["to"] == "router" and line["port"] in part.list("port") for one in rules for part in parts(self.config, one)):
            self.net.plan.warnings.append(f"WireGuard {line.parts[0]}: no rule of the firewall opens UDP port {line['port']} for the others")

    def files(self):
        """Return the commands that make the new files ready on the host.

        They come before the first change, so that nothing has to go back.
        """
        rows = []

        for name, text in self.waiting.items():
            if text is not None:
                data = base64.b64encode(text.encode("utf-8")).decode("ascii")
                rows.append(f"r wgfile {q(name)} {data}")

        return rows


def sections(state, only):
    """Return the tunnels of a host as the sections of an OpenWrt device.

    So the import is the same for both. ONLY are the names to take.
    """
    net = state.facts["net"]
    facts = net["wireguard"]
    found = []

    for name, text in current(facts).items():
        if name not in only:
            continue

        conf = Conf(text)
        mine = conf.interface
        inside = [with_size(address) for address in mine.values("Address")]
        addresses = net["addresses"].get(name) or inside + [one for one in only[name] if one not in inside]
        found.append([name, "interface", {"proto": "wireguard", "addresses": list(addresses), "listen_port": mine.get("ListenPort"), "mtu": mine.get("MTU")}])

        for number, (key, part) in enumerate(conf.peers.items()):
            host, _, port = part.get("Endpoint").rpartition(":")
            found.append([f"{name}_{number}", f"wireguard_{name}", {
                "public_key": key,
                "allowed_ips": part.values("AllowedIPs"),
                "endpoint_host": host.strip("[]"),
                "endpoint_port": port,
                "persistent_keepalive": part.get("PersistentKeepalive").lower().replace("off", ""),
                "description": part.comment,
                "route_allowed_ips": "0" if mine.get("Table").lower() == "off" else "1",
            }])

    return found


def to_take(state, text):
    """Return the tunnels an import takes, with the addresses of their stanza.

    TEXT is the interfaces file, None without one. The second value are those
    that nothing starts and that are not up, there may be hundreds of them.
    """
    net = state.facts["net"]
    facts = net["wireguard"]
    found, left = {}, []

    for name in current(facts):
        stanza = text.setup(name) if text else None

        if net["links"].get(name, {}).get("kind") == "wireguard" or stanza or name in facts["enabled"]:
            found[name] = list(stanza.addresses) if stanza else []
        else:
            left.append(name)

    return found, left


def by_hand(state, name, text):
    """Tell whether a tunnel does not come up when the host starts."""
    facts = state.facts["net"]["wireguard"]
    return not (facts["pending"].get(name, name in facts["enabled"]) or (text and text.starts(name)))
