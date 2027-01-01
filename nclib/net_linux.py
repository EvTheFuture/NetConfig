"""The interfaces of a Linux host: cards, VLANs and bridges.

What the host runs is changed at once. What it has after a restart is in files
of the program that sets its network, and those are only written by a save:

    ifupdown    /etc/network/interfaces, see ifupdown.py. Until then only the
                kernel knows a change, it is made with ip
    networkd    a .network and a .netdev file for each interface
    nm          NetworkManager: a connection for each interface
    none        not known here: a change holds until the next restart

The files for networkd and NetworkManager are first put into /run, where both
look too, and which is empty after a restart.
"""

import base64
import dataclasses
import ipaddress
import re
import shlex
import uuid

from .ifupdown import MAIN, Interfaces, Setup, with_size
from .lines import Line
from .model import ConfigError
from .plan import Step
from .routes import split_address
from .wg_linux import Tunnels, path_of, read_wireguard

LABELS = {"ifupdown": MAIN, "networkd": "systemd-networkd", "nm": "NetworkManager", "none": "not known"}
NETWORKD = "/etc/systemd/network/05-netconfig-"
NM = "/etc/NetworkManager/system-connections/netconfig-"

# Containers and virtual machines make these, they come and go with them
OTHERS = re.compile(r"docker\d*|br-[0-9a-f]{12}|vif\d+\.\d+\S*|(virbr|lxcbr|lxdbr|incusbr|cni|podman|vnet|vmnet|vboxnet|macvtap|tap|tun|veth|ve-|vb-|fwbr|fwpr|fwln)\S*")
KINDS = ("card", "vlan", "bridge", "dummy")

# Those that netconfig can make and remove
MADE = ("vlan", "bridge", "dummy")

# What a line says about one that came by an import
ABOUT = {"wireguard": "WireGuard", "wlan": "Wireless", "bond": "Bond"}


def run_path(path):
    """Return where a file is until it is saved.

    For networkd the first name counts, whatever the directory is.
    """
    return path.replace(NETWORKD, "/run/systemd/network/04-netconfig-").replace(NM, "/run/NetworkManager/system-connections/netconfig-")


def decoded(text):
    """Return a file that came as base64, with an end to its last line."""
    text = base64.b64decode(text).decode("utf-8", "surrogateescape")
    return text if not text or text.endswith("\n") else text + "\n"


def read_facts(parts):
    """Return what the parts of the answer of a host say about its network."""
    links, gateways, dhcp = {}, {}, set()
    seen = {}

    for row in parts["links"].splitlines():
        name, kind, parent, vid, master, mtu, flags, stp = row.split("|")
        links[name] = {"kind": kind or "other", "parent": parent, "vid": int(vid or 0), "master": master, "mtu": mtu, "up": bool(int(flags or "0", 16) & 1), "stp": stp not in ("", "0")}

    # Like "2: eth0    inet ADDRESS/LENGTH brd ... scope global dynamic eth0"
    for row in parts["addresses"].splitlines():
        words = row.replace("\\", " ").split()

        if len(words) < 4 or words[2] not in ("inet", "inet6") or "link" in words[4:]:
            continue

        name = words[1].partition("@")[0]

        if words[2] == "inet" and "dynamic" in words:
            dhcp.add(name)
        elif words[2] == "inet" or not {"dynamic", "temporary", "mngtmpaddr"} & set(words):
            address = with_size(words[3])
            seen.setdefault(name, []).extend([address] if address else [])

    for row in parts["clients"].splitlines():
        dhcp |= set(row.split()[1:]) & set(links)

    # Like "default via GATEWAY dev eth0 proto static"
    for row in parts["routes"].splitlines():
        words = row.split()

        if words[:2] == ["default", "via"] and "dev" in words and not {"ra", "dhcp"} & set(words) and words[2] not in gateways.get(words[words.index("dev") + 1], []):
            gateways.setdefault(words[words.index("dev") + 1], []).append(words[2])

    files = {name[5:]: decoded(text) for name, text in parts.items() if name.startswith("file ")}
    waiting = {name[8:]: decoded(text) for name, text in parts.items() if name.startswith("waiting ")}
    waiting.update({name[5:]: None for name in parts if name.startswith("gone ")})
    here = parts["here"].split()
    return {
        "manager": parts["manager"].strip() or "none",
        "links": links,
        "addresses": {name: [] if name in dhcp and name in links else its for name, its in seen.items()},
        "gateways": gateways,
        "dhcp": sorted(dhcp),
        "files": files,
        "waiting": waiting,
        "made": [word for word in parts["made"].split() if "/" not in word],
        "saved": [word for word in parts["savedmade"].split() if "/" not in word],
        "wireguard": read_wireguard(parts, parts["made"].split()),
        "connections": dict(row.split(" ", 1) for row in parts["connections"].splitlines() if " " in row),
        "tunnels": tunnels_of(parts["tunnels"]),
        "here": here[2] if len(here) > 2 else "",
        "sum": parts["netsum"].strip(),
    }


def tunnels_of(text):
    """Return the addresses that wg-quick gives its interfaces."""
    found = {}

    for row in text.splitlines():
        name, *words = row.split()

        for word in words:
            try:
                found.setdefault(name, []).append(with_size(word))
            except ValueError:
                # Then it is not taken by wg-quick either
                continue

    return found


def is_other(name):
    """Tell whether an interface belongs to containers or virtual machines."""
    return bool(OTHERS.fullmatch(name))


def is_guest(now, name):
    """Tell whether an interface comes and goes with a guest, by its name or kind.

    NOW are the Setups of the host. If the setup lets its guests have names of
    their own for their cards, we need to look at what the kernel says too.
    """
    return is_other(name) or (name in now and now[name].kind in ("guest", "veth") and any(name in one.ports for one in now.values()))


def live(net):
    """Return how the interfaces of a host are now."""
    found = {}
    files = {path: text for path, text in net["files"].items() if text}
    text = Interfaces(files) if net["manager"] == "ifupdown" else None

    for name, link in net["links"].items():
        dhcp = name in net["dhcp"]
        ports = tuple(other for other, its in net["links"].items() if its["master"] == name)
        kind = link["kind"]

        # The ip of BusyBox does not tell a dummy, but the file does
        if kind == "other" and text and text.setup(name) and text.setup(name).kind == "dummy":
            kind = "dummy"

        found[name] = Setup(kind, ports, link["parent"], link["vid"], tuple(net["addresses"].get(name, ())), dhcp, () if dhcp else tuple(net["gateways"].get(name, ())), (), link["mtu"], link["stp"])

    return found


def setup_of(line):
    """Return what a line of the files asks for."""
    fixed = line["address"] not in ("dhcp", "none", "")
    addresses = tuple(str(ipaddress.ip_interface(one)) for one in line.list("address")) if fixed else ()
    return Setup(line["type"] or "card", tuple(dict.fromkeys(line.list("ports"))), line["parent"], int(line["vlan"] or 0), addresses, line["address"] == "dhcp", tuple(line.list("gateway")), tuple(line.list("dns")), line["mtu"], bool(line["stp"]))


def listed(names):
    """Return names in one text, those with numbers that follow each other in short."""
    rows = []

    # 10 comes after 9
    for name in sorted(names, key=lambda name: [(part.isdigit(), int(part) if part.isdigit() else 0, part) for part in re.split(r"(\d+)", name)]):
        number = re.search(r"\d*$", name)[0]

        # One with a zero in front would not be seen in "a8 to a10"
        number = int(number) if number and str(int(number)) == number else None
        base = name[:len(name) - len(str(number))] if number is not None else name

        if rows and number is not None and rows[-1][0] == base and rows[-1][1] is not None and rows[-1][1] + len(rows[-1][2]) == number:
            rows[-1][2].append(name)
        else:
            rows.append((base, number, [name]))

    return ", ".join(f"{its[0]} to {its[-1]}" if len(its) > 2 else ", ".join(its) for _, _, its in rows)


def words_of(one):
    """Return how an interface is, in words."""
    words = []

    if one.kind == "bridge":
        words += [f"bridge of {', '.join(one.ports) or 'nothing yet'}"] + ["with STP"] * one.stp
    elif one.kind == "vlan":
        words.append(f"VLAN {one.vid} on {one.parent}")
    elif one.kind == "dummy":
        words.append("dummy")

    words.append("address by DHCP" if one.dhcp else f"address {', '.join(one.addresses)}" if one.addresses else "no address")
    words += [f"gateway {', '.join(one.gateways)}"] if one.gateways else []
    return words + ([f"MTU {one.mtu}"] if one.mtu else [])


def q(*words):
    """Return words for a shell."""
    return " ".join(shlex.quote(str(word)) for word in words)


class Live:
    """The commands that make an interface of the kernel another one."""

    def __init__(self, now, want):
        """NOW and WANT are Setups by name, None in WANT is for one that goes."""
        self.now = now
        self.want = want

        # One that has to be made of something else is made again
        self.fresh = [name for name, one in want.items() if one and (name not in now or (one.kind == "vlan" and (now[name].parent, now[name].vid) != (one.parent, one.vid)))]
        self.gone = [name for name, one in want.items() if one is None and name in now]

    def was(self, name):
        """Return how an interface is before its addresses are set."""
        return Setup() if name in self.fresh else self.now[name]

    def make(self):
        """Return the commands."""
        rows = [f"r ip link del dev {q(name)}" for name in self.fresh if name in self.now]

        for name in self.fresh:
            one = self.want[name]
            rows.append(f"r ip link add name {q(name)} type {one.kind}" if one.kind != "vlan" else f"r ip link add link {q(one.parent)} name {q(name)} type vlan id {one.vid}")

            if not one.addresses and not one.dhcp:
                # The host itself takes no address from what is on it
                rows.append(f"echo 0 2>/dev/null >/proc/sys/net/ipv6/conf/{q(name)}/accept_ra")

        wanted = {name: one for name, one in self.want.items() if one}

        for name, one in wanted.items():
            if one.kind == "bridge" and one.stp != self.was(name).stp:
                rows.append(f"r stp {q(name)} {int(one.stp)}")

            if one.mtu and one.mtu != self.was(name).mtu:
                rows.append(f"r ip link set dev {q(name)} mtu {one.mtu}")

            rows += self.away(name, one)

        for name, one in wanted.items():
            rows += self.members(name, one)

        rows += [f"r ip link set dev {q(name)} up" for name in wanted]

        for name, one in wanted.items():
            old = self.was(name)
            rows += [f"r ip addr add {q(address)} dev {q(name)}" for address in one.addresses if old.dhcp or address not in old.addresses]

        # The interface that gives up the way out must not take the new one
        for name, one in wanted.items():
            rows += [f"r ip {'-6 ' if ':' in gateway else ''}route replace default via {q(gateway)} dev {q(name)}" for gateway in one.gateways]
            rows += [f"dhcp_start {q(name)}"] if one.dhcp and not self.was(name).dhcp else []

        return rows + [f"r ip link del dev {q(name)}" for name in self.gone]

    def away(self, name, one):
        """Return the commands that take addresses and the gateway away."""
        old = self.was(name)
        rows = [f"ip {'-6 ' if ':' in gateway else ''}route del default via {q(gateway)} dev {q(name)} 2>/dev/null" for gateway in old.gateways if gateway not in one.gateways]

        if old.dhcp and not one.dhcp:
            return rows + [f"dhcp_stop {q(name)}"]

        return rows + [f"r ip addr del {q(address)} dev {q(name)}" for address in old.addresses if address not in one.addresses]

    def members(self, name, one):
        """Return the commands for the ports of a bridge."""
        if one.kind != "bridge":
            return []

        rows = []

        for port in one.ports:
            if port in self.fresh or self.now.get(name) is None or name in self.fresh or port not in self.now[name].ports:
                rows += [f"r ip link set dev {q(port)} master {q(name)}", f"r ip link set dev {q(port)} up"]

        for port in self.was(name).ports:
            taken = any(port in other.ports for its, other in self.want.items() if other and its != name)

            if port not in one.ports and not taken and port not in self.gone and port not in self.fresh and not is_guest(self.now, port):
                rows.append(f"r ip link set dev {q(port)} nomaster")

        return rows


# The files of networkd and NetworkManager


def networkd_files(name, one, all_of):
    """Return the files of one interface for systemd-networkd."""
    files = {}

    if one.kind == "bridge":
        files[f"{NETWORKD}{name}.netdev"] = f"[NetDev]\nName={name}\nKind=bridge\n\n[Bridge]\nSTP={'yes' if one.stp else 'no'}\n"
    elif one.kind == "vlan":
        files[f"{NETWORKD}{name}.netdev"] = f"[NetDev]\nName={name}\nKind=vlan\n\n[VLAN]\nId={one.vid}\n"
    elif one.kind == "dummy":
        files[f"{NETWORKD}{name}.netdev"] = f"[NetDev]\nName={name}\nKind=dummy\n"

    rows = ["[Match]", f"Name={name}", ""]

    if one.mtu:
        rows += ["[Link]", f"MTUBytes={one.mtu}", ""]

    rows.append("[Network]")
    master = next((other for other, its in all_of.items() if its and name in its.ports), "")
    rows += [f"VLAN={other}" for other, its in all_of.items() if its and its.kind == "vlan" and its.parent == name]

    if master:
        rows += [f"Bridge={master}"]
    elif one.dhcp:
        rows += ["DHCP=yes"]

    if one.addresses:
        rows += [f"Address={address}" for address in one.addresses] + [f"Gateway={gateway}" for gateway in one.gateways]
    elif not one.dhcp:
        rows += ["LinkLocalAddressing=no", "IPv6AcceptRA=no"]

    rows += [f"DNS={server}" for server in one.dns]

    if one.kind == "bridge":
        # A bridge without a port that is up keeps its address
        rows += ["ConfigureWithoutCarrier=yes"]

    files[f"{NETWORKD}{name}.network"] = "\n".join(rows) + "\n"
    return files


def nm_uuid(name):
    """Return the id of the connection of an interface, always the same."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{name}.netconfig.invalid"))


def nm_files(name, one, all_of):
    """Return the file of one interface for NetworkManager."""
    kind = {"card": "ethernet"}.get(one.kind, one.kind)
    rows = ["[connection]", f"id=netconfig-{name}", f"uuid={nm_uuid(name)}", f"type={kind}", f"interface-name={name}", "autoconnect-priority=100"]
    master = next((other for other, its in all_of.items() if its and name in its.ports), "")

    # The older words for controller and port, which every version knows
    rows += [f"master={master}", "slave-type=bridge"] if master else []
    rows += ["autoconnect-slaves=1"] if one.kind == "bridge" else []

    if one.mtu:
        rows += ["", "[ethernet]", f"mtu={one.mtu}"]

    if one.kind == "bridge":
        rows += ["", "[bridge]", f"stp={'true' if one.stp else 'false'}"]
    elif one.kind == "vlan":
        rows += ["", "[vlan]", "flags=1", f"id={one.vid}", f"parent={one.parent}"]

    if master:
        return {f"{NM}{name}.nmconnection": "\n".join(rows) + "\n"}

    for section, sign in (("ipv4", False), ("ipv6", True)):
        mine = [address for address in one.addresses if (":" in address) == sign]
        gateway = next((address for address in one.gateways if (":" in address) == sign), "")
        servers = [server for server in one.dns if (":" in server) == sign]
        method = "manual" if mine and not sign else "auto" if mine or one.dhcp or (sign and one.addresses) else "disabled"
        rows += ["", f"[{section}]", f"method={method}"]
        rows += [f"address{number}={address}{f',{gateway}' if number == 1 and gateway else ''}" for number, address in enumerate(mine, 1)]
        rows += [f"dns={';'.join(servers)};"] if servers and method != "disabled" else []

    return {f"{NM}{name}.nmconnection": "\n".join(rows) + "\n"}


WRITERS = {"networkd": networkd_files, "nm": nm_files}


@dataclasses.dataclass
class NetChange:
    """What the driver runs on the host: to change it, and to go back."""

    do: str = ""
    back: str = ""

    # What a save writes, by path; None is for a file that goes
    waiting: dict = dataclasses.field(default_factory=dict)

    # The interfaces that netconfig made there, and NAME/ and NAME/KEY for the
    # tunnels of WireGuard and their peers
    made: list = dataclasses.field(default_factory=list)

    # The tunnels among the waiting ones, and which come up with the host
    tunnels: list = dataclasses.field(default_factory=list)
    starts: dict = dataclasses.field(default_factory=dict)

    # Whether it is only about tunnels
    only_tunnels: bool = False


def put_file(path, text):
    """Return the command that writes a file, or removes it."""
    if text is None:
        return f"rm -f {q(path)}"

    # As base64 no letter of it means anything to a shell
    data = base64.b64encode(text.encode("utf-8", "surrogateescape")).decode("ascii")
    return f"( umask 022; mkdir -p {q(path.rpartition('/')[0])} ); echo {data} | base64 -d >{q(path)}; chmod {'600' if 'NetworkManager' in path else '644'} {q(path)}"


class NetPlan:
    """The interfaces of one host. It adds to the plan of the host."""

    def __init__(self, switch, config, state, plan, states=None):
        self.switch = switch
        self.plan = plan
        self.net = state.facts.get("net")
        mine = config.of_kind("interface", switch.name)
        self.lines = {line.name: line for line in mine if not line.ignored}

        # Those that are left alone
        self.left = {line.name for line in mine if line.ignored}
        self.change = None
        self.now = live(self.net) if self.net else {}
        self.manager = self.net["manager"] if self.net else "none"
        self.want = {}

        # Those that are set up for now only, a save leaves them out
        self.brief = {name for name, line in self.lines.items() if line["save"] == "no"}

        # Those that are not up, so only the file has them
        self.filed = {}

        # The lines of the files by interface, and ports that have none
        self.about = {}
        self.tunnels = Tunnels(self, config, states or {})

    def wrong(self, line, text):
        """Add an error that is about a line of the files."""
        self.plan.errors.append(text)
        self.plan.wrong[line.key] = text

    def make(self):
        """Add what is different to the plan."""
        if not self.net:
            if self.lines or self.tunnels.mine:
                self.plan.errors.append("its interfaces were not read yet: ask it again")

            return

        self.wanted()

        if self.plan.errors:
            return

        self.ports_without_a_line()
        steps = len(self.plan.steps)
        self.tunnels.make()
        later, self.plan.steps[steps:] = self.plan.steps[steps:], []

        if self.plan.errors or not (self.want or self.filed or self.net["made"] or self.net["saved"] or self.tunnels.active or (self.left and self.net["waiting"])):
            return

        self.want = self.in_order()

        if self.plan.errors:
            return

        differs = {name: self.differs(name, one) for name, one in self.want.items()}
        touched = {name: self.real(self.want[name]) for name, words in differs.items() if words}
        text = self.text()

        # One that is there for now only must not take a stanza along when it goes
        new = [name for name in touched if name not in self.now and not (name in self.brief and text.setup(name))] + [name for name in self.filed if not text.setup(name)]
        made = [name for name in dict.fromkeys(self.net["made"] + new) if (name in self.left and name in self.now) or (self.want.get(name) or self.filed.get(name)) and (self.want.get(name) or self.filed[name]).kind != "card"]
        target = self.target(touched, made)

        for name, words in differs.items():
            if words:
                self.step(name, words)

        self.plan.steps += later
        self.reachable()

        # A setting that only the files have, or that was not saved yet
        old = self.texts_now()
        self.in_the_file(Interfaces(old))
        extra = sorted(path for path in {*target, *old} if (target.get(path) or "") != (old.get(path) or ""))

        if extra and not touched:
            self.only_files(old, target)

        if not self.plan.steps and not extra:
            self.notes()
            return

        waiting = {path: target.get(path) for path in {*target, *self.net["files"]} if (target.get(path) or None) != (self.net["files"].get(path) or None)}
        waiting.update({path_of(name): text for name, text in self.tunnels.waiting.items()})
        do, back = self.commands(touched, target) if touched or extra else ("", "")

        # A tunnel may be on what is changed before it
        do = "\n".join(self.tunnels.files() + [do] * bool(do) + self.tunnels.do)
        back = "\n".join(self.tunnels.back + [back] * bool(back))
        self.change = NetChange(do, back, waiting, made + self.tunnels.own, [path_of(name) for name in self.tunnels.waiting], self.tunnels.starts, not touched)
        self.notes()

    # What is wanted

    def wanted(self):
        """Collect what the lines ask for, and look at each one."""
        for name, line in self.lines.items():
            now = self.now.get(name)
            kind = line["type"] or "card"
            there = self.text().setup(name) if self.manager == "ifupdown" else None
            self.about[name] = line.key

            if now:
                self.plan.found[line.key] = "card" if now.kind not in MADE else "own" if name in self.net["made"] else "there"
            elif there:
                self.plan.found[line.key] = "there"

            # Another program sets it, there is nothing to do
            if line["address"] == "other" and not line.removed:
                continue

            if line.removed:
                if now and now.kind not in MADE:
                    self.wrong(line, f"{name}: only a bridge, a VLAN or a dummy can be removed, address=none takes its addresses away")
                elif now or (there and name not in self.brief):
                    self.want[name] = None

                continue

            if (line["start"] or line["save"]) and self.manager != "ifupdown":
                self.wrong(line, f"{name}: {'start' if line['start'] else 'save'}= is only for hosts with {MAIN}")
            elif self.manager == "ifupdown" and name not in self.brief and self.text().odd(name):
                self.wrong(line, f"{name}: {MAIN} has {self.text().odd(name)} for it, that is not handled here")
            elif self.only_filed(name, line, there):
                self.filed[name] = self.shape(line, there)
            elif not now and kind == "card":
                self.wrong(line, f"{name}: there is no such interface (type= makes one, start=no is for one that is there at times)")
            elif now and kind == "card" and now.kind in MADE:
                self.wrong(line, f"{name}: it is a {now.kind} there, so its line needs type={now.kind}")
            elif now and kind == "card" and not there and (now.kind == "wireguard" or now.kind == "wlan" and self.manager in WRITERS):
                self.wrong(line, f"{name}: another program sets it, so its line can only have address=other")
            elif now and kind != "card" and now.kind != kind:
                self.wrong(line, f"{name}: there is another interface with this name already ({now.kind})")
            else:
                self.want[name] = self.shape(line, there)

        # What a line made goes with it
        for name in self.net["made"]:
            if name not in self.lines and name not in self.left and name in self.now and self.now[name].kind in MADE:
                self.want[name] = None

        self.together()

    def only_filed(self, name, line, there):
        """Tell whether a line is about the file alone, as it is not up now."""
        if self.manager != "ifupdown" or name in self.brief:
            return False

        by_hand = line["start"] == "no" or (not line["start"] and there and not self.text().starts(name))

        if name not in self.now:
            return bool(by_hand or (there and not line["type"]))

        return bool(by_hand and not self.net["links"][name]["up"] and not self.now[name].addresses)

    def text(self):
        """Return the interfaces file as it is after a save."""
        return Interfaces({path: text for path, text in self.texts_now().items() if text is not None})

    def texts_now(self):
        """Return the files with what waits for a save."""
        found = {**self.net["files"], **self.net["waiting"]}
        return {path: text for path, text in found.items() if text is not None}

    def together(self):
        """Look at how the lines fit together."""
        masters = {}
        ways = {}

        for name, one in self.want.items():
            if not one:
                continue

            line = self.lines[name]

            for other in (*one.ports, *([one.parent] if one.parent else [])):
                if other in self.want and self.want[other] is None or other not in self.want and other not in self.now and not is_other(other):
                    self.wrong(line, f"{name}: there is no interface {other}" + (" (if a virtual machine brought it, take it out of ports=: those are left alone)" if other in one.ports else ""))

            for port in one.ports:
                its = self.want.get(port) if port in self.want else self.now.get(port)

                if port in masters:
                    self.wrong(line, f"{name}: {port} is in {masters[port]} already")
                elif its and its.kind == "bridge":
                    self.wrong(line, f"{name}: {port} is a bridge, that cannot be a port of another one")
                elif its and (its.addresses or its.dhcp):
                    self.wrong(line, f"{name}: {port} has an address ({', '.join(its.addresses) or 'by DHCP'}), which does nothing in a bridge. Give {port} address=none, and {name} the address and the gateway")

                masters[port] = name

            for gateway in one.gateways:
                version = ":" in gateway

                if version in ways:
                    self.wrong(line, f"{name}: {ways[version]} has a gateway already, a host has one")

                ways[version] = name

        # The way out can be on an interface that has no line
        for name, one in self.now.items():
            for gateway in one.gateways:
                if name not in self.lines and name not in self.left and name not in self.want and ways.get(":" in gateway) and not is_guest(self.now, name):
                    self.wrong(self.lines[ways[":" in gateway]], f"{ways[':' in gateway]}: {name} has the gateway {gateway} already, and is not in the files. Take it into them first")

    def ports_without_a_line(self):
        """Take care of ports that are in no line, and of those set free."""
        ports = {port for one in self.want.values() if one for port in one.ports}
        ports |= {port for name in self.want for port in (self.now[name].ports if name in self.now and self.now[name].kind == "bridge" else ())}

        for port in sorted(ports - set(self.want)):
            now = self.now.get(port)

            if now and now.kind == "card" and not now.addresses and not now.dhcp and not is_guest(self.now, port):
                self.want[port] = Setup()
            elif now and now.kind in KINDS and self.manager in WRITERS and not is_guest(self.now, port) and self.moved(port):
                self.plan.errors.append(f"{port} goes into another bridge or out of one, so it needs a line of its own: take it into the files first")

        # The file of the interface under a VLAN names the VLAN too
        if self.manager == "networkd":
            for name, one in self.want.items():
                if one and one.kind == "vlan" and one.parent not in self.want and self.differs(name, one):
                    self.plan.errors.append(f"{name}: {one.parent} needs a line of its own, as its file names the VLANs on it: take it into the files first")

    def moved(self, port):
        """Tell whether a port gets into another bridge than it is in."""
        after = next((name for name, one in self.want.items() if one and port in one.ports), "")
        return after != next((name for name, one in self.now.items() if port in one.ports), "")

    def in_order(self):
        """Return what is wanted, each one after what it is made of."""
        found = {}

        def add(name, inside=()):
            """Add an interface, after those under it."""
            if name in inside:
                raise ConfigError(f"{' on '.join((*inside, name))}: they go in a circle")

            one = self.want.get(name)

            for other in (*one.ports, *([one.parent] if one.parent else [])) if one else ():
                if other in self.want and other not in found:
                    add(other, (*inside, name))

            found[name] = one

        try:
            for name in self.want:
                if name not in found:
                    add(name)
        except ConfigError as error:
            self.plan.errors.append(str(error))

        return found

    # What is different

    def runs(self, name):
        """Return the text of the file of networkd or NetworkManager for it."""
        end = f"netconfig-{name}." + ("network" if self.manager == "networkd" else "nmconnection")
        return next((text for path, text in self.texts_now().items() if path.endswith(end)), "")

    def shape(self, line, there):
        """Return what a line asks for, THERE is how the file has it.

        The ports of guests come and go with them, so a line cannot ask for
        one. Only the file can, for one that is always the same.
        """
        one = setup_of(line)
        return dataclasses.replace(one, ports=tuple(port for port in one.ports if not is_guest(self.now, port) or (there and port in there.ports)))

    def real(self, one):
        """Return a wanted setup without the ports of guests that are not there."""
        return one and dataclasses.replace(one, ports=tuple(port for port in one.ports if port in self.now or not is_other(port)))

    def differs(self, name, one, now=None):
        """Return what of a running interface has to change, in words.

        NOW is given when it is about another place than the kernel.
        """
        one = one if now else self.real(one)
        now = now or self.now.get(name)

        if one is None:
            return ["removed"]

        if not now:
            return ["new", *words_of(one)]

        words = []
        ports = [port for port in now.ports if port in one.ports or not is_guest(self.now, port)]

        if one.kind == "vlan" and (now.parent, now.vid) != (one.parent, one.vid):
            words.append(f"VLAN {now.vid} on {now.parent} to {one.vid} on {one.parent}")

        if one.kind == "bridge" and set(ports) != set(one.ports):
            words.append(f"ports {', '.join(ports) or '-'} to {', '.join(one.ports) or '-'}")

        if one.kind == "bridge" and now.stp != one.stp:
            words.append(f"STP {'on' if one.stp else 'off'}")

        # Without a DHCP server there is no address yet, but it asks for one
        asks = now.dhcp or one.dhcp and re.search(r"^(DHCP=yes|method=auto)$", self.runs(name), re.MULTILINE)

        if bool(asks) != one.dhcp or (not one.dhcp and set(now.addresses) != set(one.addresses)):
            words.append(f"address {'by DHCP' if asks else ', '.join(now.addresses) or 'none'} to {'by DHCP' if one.dhcp else ', '.join(one.addresses) or 'none'}")

        if not one.dhcp and set(now.gateways) != set(one.gateways):
            words.append(f"gateway {', '.join(now.gateways) or 'none'} to {', '.join(one.gateways) or 'none'}")

        return words + ([f"MTU {now.mtu} to {one.mtu}"] if one.mtu and one.mtu != now.mtu else [])

    def step(self, name, words):
        """Add a change."""
        self.plan.steps.append(Step("net", f"{name}: {', '.join(words)}", 0, about=self.about.get(name, "")))

    def in_the_file(self, old):
        """Add what changes for those that are not up, and at the start."""
        for name, one in self.filed.items():
            there = old.setup(name)

            if not there:
                self.step(name, [f"new in {MAIN}", *words_of(one)])
            elif not old.same(name, self.of_file(name, one, there)):
                self.step(name, [f"not up now, in {MAIN}: " + (", ".join(self.differs(name, one, there)) or "other settings")])

        for name, line in self.lines.items():
            if line["start"] and old.setup(name) and (self.want.get(name) or name in self.filed) and old.starts(name) != (line["start"] == "yes"):
                self.step(name, ["comes up when the host starts" if line["start"] == "yes" else "comes up by hand only, no more when the host starts"])

    def of_file(self, name, one, there):
        """Return what the file has to say of an interface.

        An address that wg-quick sets is in the file of that one.
        """
        tunnel = self.net.get("tunnels", {}).get(name, ())
        mine = tuple(address for address in one.addresses if address not in tunnel or there and address in there.addresses)
        return dataclasses.replace(one, addresses=mine) if tunnel else one

    def only_files(self, old, target):
        """Say what a save would write, where the host runs as it should."""
        if self.manager == "ifupdown":
            there = Interfaces(old)

            for name in sorted(self.brief | self.left):
                if there.setup(name) != Interfaces(target).setup(name):
                    self.step(name, [f"a save does not write it into {MAIN} any more"])

            for name, one in self.want.items():
                if one and name not in self.brief and name in self.about and not there.same(name, self.of_file(name, one, there.setup(name))):
                    self.step(name, [f"it runs like that, but {MAIN} says something else: a save writes it there (save=no leaves the file as it is)" if there.setup(name) else f"it runs like that, but is not in {MAIN}: a save writes it there (save=no leaves the file as it is)"])

            for name in there.names:
                if name not in Interfaces(target).names and name not in self.tunnels.after and name not in self.brief | self.left:
                    self.step(name, [f"is still in {MAIN}: a save removes it there"])

            if not self.plan.steps:
                self.step("the interfaces", [f"their order in {MAIN}: a save writes it there"])
        else:
            for name in dict.fromkeys(re.sub(r"^.*/(05-)?netconfig-|\.[a-z]+$", "", path) for path in sorted({*old, *target}) if old.get(path) != target.get(path)):
                self.step(name, [f"other settings in {LABELS[self.manager]}"])

    # The files

    def target(self, touched, made):
        """Return the files as they are after a save, by path."""
        texts = self.texts_now()
        gone = [name for name in dict.fromkeys([*self.net["made"], *self.net["saved"], *self.want]) if name not in made and name not in self.filed and name not in self.left and self.want.get(name) is None and (name in self.want or name not in self.now)]

        if self.manager == "ifupdown":
            text = Interfaces(texts)
            saved = Interfaces({path: one for path, one in self.net["files"].items() if one})

            for name in gone:
                if name not in self.brief:
                    text.remove(name)

            for name in self.brief | self.left:
                # What waits for a save from before that was said
                its = saved.setup(name)

                if text.setup(name) != its:
                    if its:
                        text.put(name, its)
                    else:
                        text.remove(name)

            for name, one in {**self.want, **self.filed}.items():
                if name in self.brief:
                    continue

                # A port without a line needs none in the file: its bridge does it
                if one and (name in self.about or text.setup(name)):
                    text.put(name, self.of_file(name, one, text.setup(name)))

                    if name in self.lines and self.lines[name]["start"]:
                        text.let_start(name, self.lines[name]["start"] == "yes")

            for change in self.tunnels.stanzas:
                change(text)

            return text.texts()

        if self.manager not in WRITERS:
            return {}

        found = {path: text for path, text in texts.items() if not any(re.search(rf"netconfig-{re.escape(name)}\.[a-z]+$", path) for name in gone)}

        for name, one in self.want.items():
            # What another file sets as it shall be stays with that one
            under = any(other in touched and its and (name in its.ports or its.parent == name) for other, its in self.want.items())

            if one and (name in touched or under or self.runs(name)):
                found.update(WRITERS[self.manager](name, one, self.want))

        return found

    # The commands

    def commands(self, touched, target):
        """Return the commands that change the host, and those that go back."""
        before = {name: self.now.get(name) for name in touched}

        if self.manager not in WRITERS:
            after = {**self.now, **{name: one for name, one in touched.items() if one}}
            after = {name: one for name, one in after.items() if touched.get(name, True)}
            return "\n".join(Live(self.now, touched).make()), "\n".join(self.lenient(Live(after, before).make()))

        old = self.texts_now()
        changed = sorted(path for path in {*old, *target} if old.get(path) != target.get(path))
        fresh = [name for name, one in touched.items() if one and name not in self.now]
        gone = [name for name, one in touched.items() if one is None]
        names = [name for name in self.want if any(path.rpartition("netconfig-")[2].rpartition(".")[0] == name for path in changed)]
        make = self.networkd if self.manager == "networkd" else self.nm
        do = [self.run_file(path, target.get(path)) for path in changed] + make(changed, names, fresh, gone)

        # What waits in /run already is put back, else only the file of /etc holds
        back = [put_file(run_path(path), self.net["waiting"].get(path) if path in self.net["waiting"] else None) for path in changed]
        return "\n".join(do), "\n".join(back + make(changed, names, gone, fresh, True))

    @staticmethod
    def lenient(rows):
        """Return commands of which one that fails does not matter."""
        return [row[2:] if row.startswith("r ") else row for row in rows]

    def run_file(self, path, text):
        """Return the command that puts a file into /run, for one that goes too."""
        if text is None and self.manager == "nm" and path in self.net["files"]:
            # The saved one must not start by itself again
            text = self.net["files"][path].replace("[connection]\n", "[connection]\nautoconnect=false\n", 1)

        return put_file(run_path(path), text)

    @staticmethod
    def networkd(_, names, fresh, gone, __=False):
        """Return the commands that let systemd-networkd take its files."""
        rows = ["r networkctl reload"] + [f"there {q(name)}" for name in fresh]
        rows += [f"ip link del dev {q(name)} 2>/dev/null" for name in gone]
        return rows + [f"limited networkctl reconfigure {q(name)}" for name in names if name not in gone]

    def nm(self, changed, names, _, gone, back=False):
        """Return the commands that let NetworkManager take its files."""
        rows = ["r nmcli connection reload"]
        rows += [f"limited nmcli connection load {q(run_path(path))}" for path in changed if not back]
        rows += [f"limited nmcli connection down {nm_uuid(name)}; ip link del dev {q(name)} 2>/dev/null" for name in gone]

        # A bridge is there before its ports go into it
        for name in sorted(names, key=lambda name: not (self.want[name] and self.want[name].kind == "bridge")):
            if name in gone:
                continue

            known = self.net["connections"].get(name) if back else nm_uuid(name)
            rows.append(f"limited nmcli -w 20 connection up uuid {q(known)}" if known else f"limited nmcli -w 20 device connect {q(name)}")

        return rows

    # What to tell

    def after(self):
        """Return the addresses of the host after the change, by interface."""
        found = {name: one for name, one in self.now.items() if name not in self.want}
        found.update({name: one for name, one in self.want.items() if one})
        found.update({name: dataclasses.replace(self.now.get(name, Setup("wireguard")), addresses=tuple(its)) for name, its in self.tunnels.after.items() if its is not None})
        return {name: one for name, one in found.items() if self.tunnels.after.get(name, ()) is not None}

    def reachable(self):
        """Look if netconfig still gets there."""
        # If the setup uses sudo, we need to go by the address in switches.conf:
        # sudo does not pass on where the connection came in
        address = self.net["here"] or split_address(self.switch.address)[0]
        after = self.after()

        def on(setups):
            """Return the interface that has the address."""
            return next((name for name, one in setups.items() if any(its.partition("/")[0] == address for its in one.addresses)), "")

        before = on(self.now)

        if address and before and not on(after):
            if any(one.dhcp and not self.now.get(name, Setup()).dhcp for name, one in after.items()):
                self.plan.warnings.append(f"netconfig reaches it at {address}, which goes. If DHCP gives another one, the host takes the change back")
            else:
                self.plan.errors.append(f"netconfig reaches it at {address}, and no interface would have that any more. Add the new address first, let netconfig use that one, then remove the old one")
        elif address and before and on(after) != before:
            self.plan.warnings.append(f"netconfig reaches it at {address}, which moves from {before} to {on(after)}: the connection stops for a moment")

        if any(one.gateways or one.dhcp for one in self.now.values()) and not any(one.gateways or one.dhcp for one in after.values()):
            self.plan.warnings.append("it would have no gateway any more")

    def old_addresses(self):
        """Name the commands in the file that have an address which goes."""
        text = Interfaces({path: text for path, text in {**self.texts_now(), **(self.change.waiting if self.change else {})}.items() if text is not None})

        for name, one in {**self.want, **self.filed}.items():
            if name in self.brief:
                continue

            its = text.setup(name)
            before = [*(self.now[name].addresses if name in self.now else ()), *(self.text().setup(name) or Setup()).addresses]
            gone = {address.partition("/")[0] for address in before} - {address.partition("/")[0] for address in (one.addresses if one else ())}

            if its and any(address in re.split(r"[^0-9A-Fa-f.:]+", value) for block in text.stanzas(name) for _, value, _ in block.options() for address in gone):
                self.plan.warnings.append(f"{name}: commands of it in {MAIN} still have the old address, change them there")

    def notes(self):
        """Warn about what a save does or does not do."""
        warnings = self.plan.warnings

        if self.manager == "none" and self.want:
            warnings.append("what sets its network when it starts is not known here: a change of an interface is gone after a restart")

        if self.manager == "ifupdown":
            text = self.text()
            off = [name for name, line in self.lines.items() if not line["start"] and name not in self.brief and name in self.want and text.setup(name) and not text.starts(name)]

            if off:
                warnings.append(f"{', '.join(off)}: {MAIN} has no auto line for it, so it does not come up by itself when the host starts (start=yes does that, start=no says it is right)")

            self.old_addresses()

            for name, one in self.want.items():
                under = [other for other in (*one.ports, *([one.parent] if one.parent else [])) if other in self.brief and self.want.get(other) and self.want[other].kind in MADE and not text.setup(other)] if one and name not in self.brief else []

                if under:
                    warnings.append(f"{name}: a save writes it into {MAIN}, but {', '.join(under)} has save=no, so that is missing when the host starts")

            if any(one and one.dns for one in self.want.values()):
                warnings.append(f"dns= is written into {MAIN} only: the host uses it from its next start, and when it has resolvconf or ifupdown-ng")

        if self.manager in WRITERS and self.change:
            taken = [name for name, one in self.want.items() if one and name in self.now and name not in self.net["made"] and not self.runs(name) and any(path.endswith((f"-{name}.network", f"-{name}.nmconnection")) for path in self.change.waiting)]

            if taken:
                warnings.append(f"{', '.join(taken)}: from now on set by a file of netconfig in {LABELS[self.manager]}. Of the one it had, only what its line here says still holds")


def line_of(key, one, filed, starts):
    """Return the line for an interface, FILED is what the file has of it."""
    options = {
        "type": one.kind if one.kind in MADE else "",
        "ports": ",".join(one.ports),
        "parent": one.parent,
        "vlan": str(one.vid) if one.kind == "vlan" else "",
        "address": "dhcp" if one.dhcp else ",".join(one.addresses) or "none",
        "gateway": "" if one.dhcp else ",".join(one.gateways),
        "dns": ",".join(filed.dns) if filed else "",
        "mtu": filed.mtu if filed else "",
        "stp": "yes" if one.stp else "",
        "start": "no" if filed and not starts else "",
    }
    return Line("interface", key, {name: value for name, value in options.items() if value}, ABOUT.get(one.kind, ""))


def in_file(line, net, text):
    """Return what the interfaces file has to say for a line.

    An address that wg-quick sets is in the file of that one.
    """
    want = setup_of(line)
    filed = text.setup(line.name)
    tunnel = net.get("tunnels", {}).get(line.name, ())
    want.addresses = tuple(address for address in want.addresses if address not in tunnel or (filed and address in filed.addresses))
    return want


def unlike(lines, net):
    """Say how the host runs other things than its file has, for lines with save=no."""
    text = Interfaces({path: one for path, one in {**net["files"], **net["waiting"]}.items() if one is not None})
    new, notes = [], []

    for line in lines:
        filed = text.setup(line.name) or text.implied(line.name)

        if not filed:
            new.append(line.name)
            continue

        want = in_file(line, net, text)
        runs, has = (words_of(one) + ["nothing that makes it"] * (one.kind == "card" != other.kind) for one, other in ((want, filed), (filed, want)))
        runs, has = [word for word in runs if word not in has], [word for word in has if word not in runs]
        notes.append(f"{line.name}: {', '.join(runs) or 'nothing more'} now, {', '.join(has) or 'nothing of that'} in the file")

    return ([f"{listed(new)}: not in the file"] if new else []) + notes


def refreshed(line, net):
    """Return a line of the files as an import would have it now.

    Ports of guests go, and so does save=no when the file agrees.
    """
    if line.ignored or line.removed or net["manager"] != "ifupdown":
        return line

    now = live(net)
    text = Interfaces({path: one for path, one in {**net["files"], **net["waiting"]}.items() if one is not None})
    filed = text.setup(line.name)
    ports = [port for port in line.list("ports") if not is_guest(now, port) or (filed and port in filed.ports)]
    options = {key: value for key, value in {**line.options, "ports": ",".join(ports)}.items() if value}
    found = Line("interface", line.key, options, line.text)

    if line["save"] and text.same(line.name, in_file(found, net, text)):
        del options["save"]

    return found


def for_now(line, net, text):
    """Return a line, with save=no when the host runs something else than it saved.

    It may be set up for a moment only, and a save must not write that down
    without being told to.
    """
    if text.same(line.name, in_file(line, net, text)):
        return line

    options = {key: value for key, value in line.options.items() if key not in ("start", "dns")}
    return Line("interface", line.key, {**options, "save": "no"}, line.text)


def import_lines(name, state, known):
    """Return the lines for the interfaces of a host that have none."""
    net = state.facts.get("net")
    lines, odd = [], []

    if not net:
        return lines, odd

    now = live(net)
    files = {path: text for path, text in {**net["files"], **net["waiting"]}.items() if text is not None}
    text = Interfaces(files) if net["manager"] == "ifupdown" else None

    for its, one in now.items():
        if its == "lo" or its in known or (is_guest(now, its) and not (text and text.setup(its))):
            continue

        if text and text.odd(its):
            odd.append(f"interface {its} ({text.odd(its)})")
            continue

        filed = text.setup(its) if text else None

        # Set by another program: the line is there for its name, and the firewall
        if one.kind not in KINDS and not filed:
            lines.append(Line("interface", f"{name}/{its}", {"address": "other"}, ABOUT.get(one.kind, "")))
            continue

        # A card that is only a port of a bridge, or not in use, needs no line
        if one.kind == "card" and not (one.addresses or one.dhcp or filed):
            continue

        # Not connected now, or it did not come up: the file knows what it should be
        if filed and not (one.addresses or one.dhcp):
            one = dataclasses.replace(one, addresses=filed.addresses, dhcp=filed.dhcp, gateways=filed.gateways)

        # Those of guests only when the file has them, there or not
        ports = [port for port in one.ports if not is_guest(now, port)] + [port for port in (filed.ports if filed else ()) if is_guest(now, port)]
        line = line_of(f"{name}/{its}", dataclasses.replace(one, ports=tuple(ports)), filed, text and text.starts(its))
        lines.append(for_now(line, net, text) if text else line)

    # Those that come up by hand, or whose card is not there now
    for its in text.names if text else ():
        if its in now or its in known:
            continue

        filed = text.setup(its)

        if text.odd(its) or (filed.kind != "card" and text.starts(its)):
            odd.append(f"interface {its} ({text.odd(its) or f'in {MAIN}, but not up there'})")
        else:
            lines.append(line_of(f"{name}/{its}", filed, filed, text.starts(its)))

    return lines, odd
