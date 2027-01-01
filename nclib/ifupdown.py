"""The file /etc/network/interfaces, of Alpine, Debian, Proxmox and others.

There are several programs that read it: ifupdown of Debian, ifupdown-ng,
ifupdown2 and that of BusyBox. What is written here is good for all of them
and needs no further package: bridges and VLANs are made by pre-up lines.

Only the stanzas of an interface that has to be another one are written anew.
Everything else stays as it is, letter by letter, also the lines in those
stanzas that netconfig knows nothing of, like up /etc/firewall.
"""

import dataclasses
import ipaddress
import re

MAIN = "/etc/network/interfaces"

# The words that start a stanza
STARTS = re.compile(r"^(iface|auto|allow-\S+|no-auto-down|no-scripts|mapping|template|rename|source|source-directory|include)$")

# What is written anew with the address. The same words with a _ are known too
OURS = {"address", "netmask", "broadcast", "network", "gateway", "mtu", "dns-nameservers", "dns-nameserver", "use"}
UPS = {"up", "post-up"}

# The words of the packages for bridges and VLANs
NATIVE = {"bridge-ports", "bridge-stp", "vlan-raw-device", "vlan-id"}
WORDS = {"on": True, "yes": True, "1": True, "off": False, "no": False, "0": False}

# What is not kept on the computer of the user. Both sides of a comparison are
# without it, so nothing looks changed by that
SECRET_ROW = re.compile(r"^(\s*\S*(?:psk|passw|passphrase|private|secret|wep|key)\S*[\s=]+)\S.*$", re.IGNORECASE | re.MULTILINE)
SECRET_KEY = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=")


def without_secrets(text):
    """Return a file of a host without its passwords and keys."""
    return SECRET_KEY.sub("***", SECRET_ROW.sub(r"\1***", text)) if text else text


def without_keys(text):
    """Return a file of WireGuard without keys, but for those of the peers."""
    return "\n".join(row if re.match(r"\s*PublicKey", row, re.IGNORECASE) else SECRET_KEY.sub("***", row) for row in text.split("\n")) if text else text


@dataclasses.dataclass
class Block:
    """A stanza, or the comments and empty lines between two of them."""

    rows: list
    words: list = dataclasses.field(default_factory=list)

    @property
    def name(self):
        """The interface that an iface stanza is about."""
        return self.words[1] if self.words[:1] == ["iface"] and len(self.words) > 1 else ""

    @property
    def family(self):
        """Its inet or inet6; ifupdown-ng needs none."""
        return self.words[2] if len(self.words) > 2 and self.words[2] in ("inet", "inet6") else ""

    @property
    def method(self):
        """Its static, dhcp, manual or another word."""
        return self.words[3] if self.family and len(self.words) > 3 else ""

    def options(self):
        """Return (option, value, row) of each row under the first one."""
        found = []

        for row in self.rows[1:]:
            words = row.replace("\\\n", " ").split(None, 1)

            if words and not words[0].startswith("#"):
                found.append((words[0].replace("_", "-"), words[1].strip() if len(words) > 1 else "", row))

        return found


@dataclasses.dataclass
class Setup:
    """How an interface is, or shall be. The same for every kind of host."""

    # card, bridge, vlan, dummy, or what else the kernel calls it
    kind: str = "card"
    ports: tuple = ()
    parent: str = ""
    vid: int = 0
    addresses: tuple = ()
    dhcp: bool = False
    gateways: tuple = ()
    dns: tuple = ()
    mtu: str = ""
    stp: bool = False


def with_size(address, netmask=""):
    """Return an address with the size of its network, empty for one of all zeros."""
    if "/" not in address:
        address = f"{address}/{netmask or (128 if ':' in address else 32)}"

    one = ipaddress.ip_interface(address)
    return "" if one.ip.is_unspecified else str(one)


def split_rows(text):
    """Return the lines of a file; one that goes on is one with the next."""
    rows = []
    more = False

    for row in text.split("\n"):
        if more:
            rows[-1] += "\n" + row
        else:
            rows.append(row)

        more = row.endswith("\\")

    return rows


def read_blocks(text):
    """Return the stanzas of a file."""
    blocks = [Block([])]
    rows = split_rows(text)

    if rows and not rows[-1]:
        rows.pop()

    for row in rows:
        words = row.replace("\\\n", " ").split()

        if words and STARTS.match(words[0]):
            blocks.append(Block([row], words))
        else:
            blocks[-1].rows.append(row)

    found = []

    for block in blocks:
        end = len(block.rows)

        # Comments before the next stanza belong to that one
        while block.words and end > 1 and (not block.rows[end - 1].strip() or block.rows[end - 1].startswith("#")):
            end -= 1

        found.append(Block(block.rows[:end], block.words))

        if block.rows[end:]:
            found.append(Block(block.rows[end:]))

    return [block for block in found if block.rows]


def made_by_us(option, value, name):
    """Return what a command does that netconfig writes, None for others."""
    spot = rf"(?:{re.escape(name)}|\$IFACE|\$\{{IFACE\}}|\"\$IFACE\")"
    command = re.sub(r"(\s*2>\s*/dev/null)?\s*\|\|\s*(true|:|exit 0)$", "", value).strip()
    command = re.sub(r"^(/usr)?/s?bin/", "", command)
    made = re.fullmatch(rf"(?:\[ -e /sys/class/net/{spot} \] \|\| )?ip link add (?:link (\S+) )?(?:(?:name|dev) )?{spot} type (bridge|vlan|dummy)(?: id (\d+))?", command)

    if option == "pre-up" and made:
        return ("kind", made.group(2), made.group(1) or "", int(made.group(3) or 0))

    patterns = {
        "pre-up": ((rf"ip link set dev (\S+) up master {spot}", "port"), (rf"ip link set dev {spot} mtu (\d+)", "mtu"), (rf"echo ([01]) >/sys/class/net/{spot}/bridge/stp_state", "stp"), (rf"echo (0) >/proc/sys/net/ipv6/conf/{spot}/accept_ra", "")),
        "up": ((rf"echo (0) >/proc/sys/net/ipv6/conf/{spot}/accept_ra", ""), (rf"ip (?:-6 )?(?:addr|address|a) add (\S+) dev {spot}", "address"), (rf"ip link set dev ({spot}) up", "")),
        "post-down": ((rf"ip link del(?:ete)? (?:dev )?({spot})", ""),),
    }

    for pattern, what in patterns.get("up" if option in UPS else option, ()):
        match = re.fullmatch(pattern, command)

        if match:
            return (what, match.group(1))

    return None


class Interfaces:
    """The file, and those that it takes in."""

    def __init__(self, files):
        """FILES is what each of them has, by its path."""
        self.files = {path: read_blocks(text) for path, text in files.items()}
        self.files.setdefault(MAIN, [])

    def texts(self):
        """Return what each file has now."""
        return {path: "".join(f"{row}\n" for block in blocks for row in block.rows) for path, blocks in self.files.items()}

    def stanzas(self, name):
        """Return the iface stanzas of an interface."""
        return [block for blocks in self.files.values() for block in blocks if block.name == name]

    @property
    def names(self):
        """The interfaces that have one, in their order."""
        return list(dict.fromkeys(block.name for blocks in self.files.values() for block in blocks if block.name))

    def starts(self, name):
        """Tell whether it comes up when the host starts."""
        return any(name in block.words[1:] for blocks in self.files.values() for block in blocks if block.words and (block.words[0] == "auto" or block.words[0].startswith("allow-")))

    def odd(self, name):
        """Return what of an interface is in no way that is known here."""
        for block in self.stanzas(name):
            if block.method not in ("", "static", "manual", "dhcp") and not (block.family == "inet6" and block.method == "auto"):
                return f"{block.family} {block.method}"

            for option, value, _ in block.options():
                if option == "bridge-ports" and ("regex" in value or value == "all"):
                    return f"bridge_ports {value}"

        return ""

    def setup(self, name):
        """Return how the file sets an interface, None when it does not."""
        stanzas = self.stanzas(name)

        if not stanzas:
            return None

        found = Setup()
        addresses, gateways, ports, dns = [], [], [], []
        base, _, vid = name.rpartition(".")

        if base and vid.isdigit():
            found.kind, found.parent, found.vid = "vlan", base, int(vid)

        for block in stanzas:
            options = block.options()
            netmask = next((value for option, value, _ in options if option == "netmask"), "")
            found.dhcp = found.dhcp or block.method == "dhcp" and block.family == "inet" or not block.family and ("use", "dhcp") in [entry[:2] for entry in options]

            for option, value, _ in options:
                ours = made_by_us(option, value, name)

                if option == "address" and block.method in ("", "static"):
                    addresses.append(with_size(value, netmask))
                elif option == "gateway":
                    gateways.append(value)
                elif option == "mtu":
                    found.mtu = value
                elif option in ("dns-nameservers", "dns-nameserver"):
                    dns += value.split()
                elif option == "bridge-ports":
                    found.kind = "bridge"
                    ports += [port for port in value.split() if port != "none"]
                elif option == "bridge-stp":
                    found.stp = WORDS.get(value, False)
                elif option == "vlan-raw-device":
                    found.kind, found.parent = "vlan", value
                    found.vid = found.vid or int("".join(re.findall(r"\d+$", name)) or 0)
                elif option == "vlan-id" and value.isdigit():
                    found.vid = int(value)
                elif ours and ours[0] == "kind":
                    _, found.kind, found.parent, found.vid = ours
                elif ours and ours[0] == "port":
                    ports.append(ours[1])
                elif ours and ours[0] == "address":
                    addresses.append(with_size(ours[1]))
                elif ours and ours[0] == "mtu":
                    found.mtu = ours[1]
                elif ours and ours[0] == "stp":
                    found.stp = ours[1] == "1"

        found.addresses = tuple(dict.fromkeys(address for address in addresses if address))

        made = self.implied(name) if found.kind == "card" else None

        if made:
            found.kind, found.parent, found.vid = made.kind, made.parent, made.vid

        found.gateways, found.ports, found.dns = tuple(gateways), tuple(dict.fromkeys(ports)), tuple(dns)
        return found

    def implied(self, name):
        """Return how another stanza makes an interface, None when none does.

        If the setup loads a module for its dummies, or names a VLAN only as a
        port of a bridge, we need to know that it is in the file all the same.
        """
        base, _, vid = name.rpartition(".")

        for block in [block for blocks in self.files.values() for block in blocks if block.name not in ("", name)]:
            for option, value, _ in block.options():
                if option == "bridge-ports" and name in value.split() and base and vid.isdigit():
                    return Setup("vlan", parent=base, vid=int(vid))

                if option != "pre-up" and option not in UPS:
                    continue

                made = re.search(rf"\bip link add (?:link (\S+) )?(?:(?:name|dev) )?{re.escape(name)} type (bridge|vlan|dummy)\b(?:.*?\bid (\d+))?", value)
                loaded = re.search(r"\bmodprobe (?:-\S+ )*dummy\b(?:.*\bnumdummies=(\d+))?", value)

                if made:
                    return Setup(made.group(2), parent=made.group(1) or "", vid=int(made.group(3) or 0))

                if base and vid.isdigit() and re.search(rf"\bvconfig add {re.escape(base)} {vid}\b", value):
                    return Setup("vlan", parent=base, vid=int(vid))

                if re.search(rf"\bbrctl addbr {re.escape(name)}(?!\S)", value):
                    return Setup("bridge")

                if loaded and re.fullmatch(r"dummy\d+", name) and int(name[5:]) < int(loaded.group(1) or 1):
                    return Setup("dummy")

        return None

    def same(self, name, want):
        """Tell whether the file sets an interface as it shall be."""
        now = self.setup(name) or self.implied(name)

        if not now or want.kind != "card" and now.kind != want.kind or want.kind == "vlan" and (now.parent, now.vid) != (want.parent, want.vid):
            return False

        if want.kind == "bridge" and (set(now.ports), now.stp) != (set(want.ports), want.stp):
            return False

        if want.mtu != now.mtu or set(want.dns) != set(now.dns) and (want.dns or not want.dhcp):
            return False

        return now.dhcp == want.dhcp and set(now.addresses) == set(want.addresses) and (want.dhcp or set(now.gateways) == set(want.gateways))

    def put(self, name, want):
        """Write an interface as it shall be, when it is not like that."""
        if not self.same(name, want) and not self.ports_only(name, want):
            self.write(name, want)

        self.after(name, (*want.ports, *([want.parent] if want.parent else [])))

    def ports_only(self, name, want):
        """Change nothing but the ports, when that is all; tell if so."""
        now = self.setup(name)
        rows = [(block, row) for block in self.stanzas(name) for option, _, row in block.options() if option == "bridge-ports"]

        if len(rows) != 1 or not self.same(name, dataclasses.replace(want, ports=now.ports)):
            return False

        block, row = rows[0]
        front = re.match(r"\s*\S+", row).group(0)
        block.rows[block.rows.index(row)] = f"{front} {' '.join(want.ports) or 'none'}"
        return True

    def write(self, name, want):
        """Write the stanzas of an interface."""
        old = self.stanzas(name)
        native = [entry for block in old for entry in block.options() if entry[0].startswith(("bridge-", "vlan-"))]
        kept = {"inet": [], "inet6": []}

        # If the setup has rows of its own that make a dummy interface, we need
        # to keep them in their order: one before them may load the module
        ready = want.kind == "dummy" and any((made_by_us(option, value, name) or ("",))[:2] == ("kind", "dummy") for block in old for option, value, _ in block.options())

        # What is written anew below is not kept a second time
        for block in old:
            for row in block.rows[1:]:
                option, value, _ = next(iter(Block(["", row]).options()), ("", "", ""))

                known = made_by_us(option, value, name)
                making = ready and known and (known[0] == "kind" or option == "post-down")

                if not option or making or not (option in OURS or option in NATIVE or known):
                    kept[block.family or "inet"] += [row] if row.strip() else []

        four = [address for address in want.addresses if ":" not in address]
        six = [address for address in want.addresses if ":" in address]
        method = "dhcp" if want.dhcp else "static" if four else "manual"
        rows = [f"iface {name} inet {method}"] + self.making(name, want, native, ready)
        rows += self.address_rows(four[:1] if method == "static" else [], [one for one in want.gateways if ":" not in one], want.dns)

        if method == "manual":
            rows.append(f"\tup ip link set dev {name} up")

        rows += [f"\tup ip addr add {address} dev {name}" for address in (four[1:] if method == "static" else four) + six[1:]]
        rows += kept["inet"]

        if want.kind != "card" and not native and not ready:
            rows.append(f"\tpost-down ip link del dev {name}")

        blocks = [Block(rows, rows[0].split())]
        automatic = next((block for block in old if block.family == "inet6" and block.method == "auto"), None)

        if six:
            more = [f"iface {name} inet6 static"] + self.address_rows(six[:1], [one for one in want.gateways if ":" in one], ()) + kept["inet6"]
            blocks += [Block([""]), Block(more, more[0].split())]
        elif automatic:
            blocks += [Block([""]), automatic]
        elif kept["inet6"]:
            more = [f"iface {name} inet6 manual"] + kept["inet6"]
            blocks += [Block([""]), Block(more, more[0].split())]

        if old:
            self.replace(name, blocks)
        else:
            self.append([Block([f"auto {name}"], ["auto", name])] * (not self.starts(name)) + blocks)

    @staticmethod
    def making(name, want, native, ready):
        """Return the rows that make an interface, and set what it is."""
        # If the setup uses the options of bridge-utils or of the vlan package,
        # we need to stay with those: both ways together would clash
        words = {option: row.split()[0] for option, _, row in native}
        rows = []

        if want.kind == "bridge" and "bridge-ports" in words:
            rows = [f"\t{words['bridge-ports']} {' '.join(want.ports) or 'none'}", f"\t{words.get('bridge-stp', words['bridge-ports'].replace('ports', 'stp'))} {'on' if want.stp else 'off'}"]
        elif want.kind == "bridge":
            rows = [f"\tpre-up [ -e /sys/class/net/{name} ] || ip link add name {name} type bridge"]
            rows += [f"\tpre-up echo 1 >/sys/class/net/{name}/bridge/stp_state"] * want.stp

            # A card that is broken does not keep the others out
            rows += [f"\tpre-up ip link set dev {port} up master {name} || true" for port in want.ports]
        elif want.kind == "vlan" and "vlan-raw-device" in words:
            rows = [f"\t{words['vlan-raw-device']} {want.parent}"] + [f"\t{words['vlan-id']} {want.vid}"] * ("vlan-id" in words)
        elif want.kind == "vlan":
            rows = [f"\tpre-up [ -e /sys/class/net/{name} ] || ip link add link {want.parent} name {name} type vlan id {want.vid}"]
        elif want.kind == "dummy" and not ready:
            rows = [f"\tpre-up [ -e /sys/class/net/{name} ] || ip link add name {name} type dummy"]

        if want.kind != "card" and not want.addresses and not want.dhcp:
            # The host itself takes no address from what is on it
            rows.append(f"\t{'up' if native else 'pre-up'} echo 0 >/proc/sys/net/ipv6/conf/{name}/accept_ra || true")

        return rows + [f"\tpre-up ip link set dev {name} mtu {want.mtu}"] * bool(want.mtu)

    @staticmethod
    def address_rows(addresses, gateways, dns):
        """Return the rows with an address, its gateway and DNS."""
        rows = []

        for address in addresses:
            one = ipaddress.ip_interface(address)
            rows += [f"\taddress {one.ip}", f"\tnetmask {one.netmask if one.version == 4 else one.network.prefixlen}"]
            rows += [f"\tgateway {gateway}" for gateway in gateways]

        return rows + [f"\tdns-nameservers {' '.join(dns)}"] * bool(dns)

    def replace(self, name, blocks):
        """Put stanzas where the first one of an interface is."""
        for path, there in self.files.items():
            index = next((index for index, block in enumerate(there) if block.name == name), None)

            if index is not None:
                self.cut(name)
                self.files[path][index:index] = blocks
                return

    def cut(self, name):
        """Take the stanzas of an interface out."""
        for path, blocks in self.files.items():
            self.files[path] = [block for block in blocks if block.name != name]

    def append(self, blocks):
        """Put stanzas at the end of the file."""
        there = self.files[MAIN]

        if there and there[-1].rows[-1].strip():
            there.append(Block([""]))

        there += blocks

    def order(self):
        """Return the stanzas in the order they are read."""
        found = []

        for block in self.files[MAIN]:
            found += [other for path, blocks in self.files.items() if path != MAIN for other in blocks if other not in found] if block.words and block.words[0].startswith(("source", "include")) else [block]

        return found

    def after(self, name, others):
        """Let an interface come after those that it is made of."""
        names = [block.name for block in self.order() if block.name]

        if name not in names or not any(other in names and names.index(other) > names.index(name) for other in others):
            return

        mine = self.stanzas(name)
        starts = self.starts(name)
        self.remove(name)
        self.append([Block([f"auto {name}"], ["auto", name])] * starts + mine)

    def let_start(self, name, wanted):
        """Let an interface come up with the host, or only by hand.

        Its auto line becomes a comment, and is an auto line again after that.
        """
        if self.starts(name) == wanted or not self.stanzas(name):
            return

        if not wanted:
            for blocks in self.files.values():
                for block in blocks:
                    if block.words and (block.words[0] == "auto" or block.words[0].startswith("allow-")) and name in block.words[1:]:
                        left = [word for word in block.words if word != name]
                        front = [" ".join(left)] if len(left) > 1 else []
                        block.rows[0:1] = front + ([] if front else [f"#{block.words[0]} {name}"])
                        block.words = left if front else []

            return

        for blocks in self.files.values():
            for index, block in enumerate(blocks):
                spot = next((at for at, row in enumerate(block.rows) if re.fullmatch(rf"#+\s*auto\s+{re.escape(name)}\s*", row)), None) if not block.words else None

                if spot is not None:
                    parts = [Block(block.rows[:spot]), Block([f"auto {name}"], ["auto", name]), Block(block.rows[spot + 1:])]
                    blocks[index:index + 1] = [part for part in parts if part.rows]
                    return

        for blocks in self.files.values():
            index = next((index for index, block in enumerate(blocks) if block.name == name), None)

            if index is not None:
                blocks.insert(index, Block([f"auto {name}"], ["auto", name]))
                return

    def remove(self, name):
        """Take an interface out of the file."""
        self.cut(name)

        # An auto line that is only a comment goes with it
        for block in [block for blocks in self.files.values() for block in blocks if not block.words]:
            block.rows = [row for row in block.rows if not re.fullmatch(rf"#+\s*auto\s+{re.escape(name)}\s*", row)]

        for path, blocks in self.files.items():
            left = []

            for block in [block for block in blocks if block.rows]:
                if block.words and (block.words[0] == "auto" or block.words[0].startswith("allow-")) and name in block.words[1:]:
                    words = [word for word in block.words if word != name]

                    if len(words) > 1:
                        left.append(Block([" ".join(words)] + block.rows[1:], words))
                else:
                    left.append(block)

            # The empty line before the last one goes with it
            while left and not any(row.strip() for row in left[-1].rows):
                left.pop()

            self.files[path] = left
