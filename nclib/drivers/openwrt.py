"""OpenWrt, over ssh as root. Nothing is installed there.

A change is made to a copy of /etc/config in memory (/tmp), and that copy is
then mounted over /etc/config. So the flash keeps what was saved, a restart
goes back to it, and saving is writing the copy to the flash.

When netconfig does not come back after a change, to say that it still
reaches the device, the device takes the change back by itself.
"""

import hashlib
import json
import re
import shlex
import time

from .. import detect, uci
from ..config import natural
from ..files import File, without_secrets
from ..firewall import clock_facts
from ..fw_openwrt import full_time
from ..model import TAGGED, UNTAGGED, LoginError, State, SwitchError, Vlan
from ..router import Router, addresses, vlan_of
from ..ssh import HostKeyError, SshDevice, running

PACKAGES = ("network", "wireless", "dhcp", "firewall", "netconfig")

# What every script starts with. The paths are written out everywhere, so that
# nothing that is removed depends on a variable:
#   /tmp/netconfig/run     what is mounted over /etc/config, when not saved
#   /tmp/netconfig/flash   the flash, without what is mounted over it
#   /tmp/netconfig/try     a change: old, new, and how it goes
#   /tmp/netconfig/look    a copy of the settings, to see what a change does
COMMON = r"""
set -u
LC_ALL=C
export LC_ALL
umask 077
mounted() { grep -q ' /etc/config ' /proc/mounts; }
sum() { for f in /etc/config/*; do [ -f "$f" ] && { echo "${f##*/}"; cat "$f"; }; done | md5sum | cut -d ' ' -f 1; }
part() { printf '\n@@nc %s\n' "$1"; }
fail() { part "failed $*"; exit 0; }
flash() { mkdir -p /tmp/netconfig/flash && mount --bind / /tmp/netconfig/flash; }
noflash() { umount /tmp/netconfig/flash 2>/dev/null; rmdir /tmp/netconfig/flash 2>/dev/null; }
"""

READ = COMMON + r"""
part board; ubus call system board
for p in network wireless dhcp firewall netconfig; do
    part "uci $p"
    [ -f "/etc/config/$p" ] && uci -c /etc/config -q -X show "$p"
done
part uptime; cut -d . -f 1 /proc/uptime
part clock; date '+%s %z'
part hours; command -v nft >/dev/null && nft -s list table inet fw4 2>/dev/null | grep "meta hour"
part macs; for d in /sys/class/net/*; do [ -e "$d/address" ] && echo "${d##*/} $(cat "$d/address")"; done
part addresses; ip -o addr show scope global 2>/dev/null
part sum; sum
part pending; uci -c /etc/config changes
part ports
for d in /sys/class/net/*; do
    [ -e "$d/ifindex" ] || continue
    kind=other
    [ -e "$d/device" ] && kind=port
    { [ -e "$d/phy80211" ] || [ -e "$d/wireless" ]; } && kind=wifi
    # The side of the processor of a built in switch is no port
    [ -d "$d/dsa" ] && kind=conduit
    # A VLAN on top of a port, like lan1.20
    grep -q "^DEVTYPE=vlan" "$d/uevent" 2>/dev/null && kind=vlan
    echo "${d##*/} $kind $(cat "$d/carrier" 2>/dev/null || echo 0) $(cat "$d/speed" 2>/dev/null || echo 0)"
done
part switchboard; cat /etc/board.json 2>/dev/null
if command -v swconfig >/dev/null; then
    for s in $(swconfig list 2>/dev/null | sed -n 's/^Found: \([^ ]*\) .*/\1/p'); do
        part "swconfig $s"; swconfig dev "$s" show 2>/dev/null | grep "link: *port:"
    done
fi
part ssh; echo "${SSH_CONNECTION:-}"
part keys
if command -v wg >/dev/null; then
    echo "wg installed"
    for i in $(uci -c /etc/config -q -X show network | sed -n "s/^network\.\([A-Za-z0-9_]*\)\.proto='wireguard'$/\1/p"); do
        k=$(uci -c /etc/config -q get "network.$i.private_key") && k=$(echo "$k" | wg pubkey 2>/dev/null) && echo "$i $k"
    done
fi
part saved
if mounted; then
    if flash; then
        for f in /etc/config/* /tmp/netconfig/flash/etc/config/*; do
            n=${f##*/}
            cmp -s "/etc/config/$n" "/tmp/netconfig/flash/etc/config/$n" || echo "$n"
        done | sort -u
    fi
    noflash
    echo "@mounted"
fi
part end
"""

# Runs on the device by itself: the connection may end with the change. The
# directory "decided" is made by the first of the two that says how it ends
RUN = r"""
trap '' HUP
put_new() {
    for f in /tmp/netconfig/try/new/*; do
        n=${f##*/}
        [ -f "$f" ] || continue
        cmp -s "$f" "/etc/config/$n" || { cp -p "$f" "/etc/config/.$n.nc" && mv "/etc/config/.$n.nc" "/etc/config/$n"; } || return 1
    done
}
put_old() {
    for f in /tmp/netconfig/try/old/*; do
        n=${f##*/}
        [ -f "$f" ] || continue
        cmp -s "$f" "/etc/config/$n" || { cp -p "$f" "/etc/config/.$n.nc" && mv "/etc/config/.$n.nc" "/etc/config/$n"; }
    done
}
load() {
    reload_config
    for i in $RESTART; do ifup "$i"; done
}
back() {
    if [ -e /tmp/netconfig/try/first ]; then umount -l /etc/config; else put_old; fi
    load
    touch /tmp/netconfig/try/undone
}
stop() {
    echo "$1" >/tmp/netconfig/try/why
    mkdir /tmp/netconfig/try/decided
    [ -z "${2:-}" ] || back
    touch /tmp/netconfig/try/undone
    exit 0
}
fw=0
command -v fw4 >/dev/null && fw4 check >/dev/null 2>&1 && fw=1
if ! mounted; then
    rm -rf /tmp/netconfig/run
    cp -a /etc/config /tmp/netconfig/run && mount --bind /tmp/netconfig/run /etc/config || stop "the copy of the settings could not be mounted"
    touch /tmp/netconfig/try/first
fi
put_new || stop "the settings could not be written to /tmp" back
if [ $fw = 1 ] && ! fw4 check >/tmp/netconfig/try/fw4 2>&1; then
    stop "the firewall does not take it: $(tail -n 3 /tmp/netconfig/try/fw4 | tr '\n' ' ')" back
fi
load
sleep "$SETTLE"
touch /tmp/netconfig/try/applied
n=0
while [ "$n" -lt "$UNDO" ]; do
    [ -d /tmp/netconfig/try/decided ] && exit 0
    [ -e /tmp/netconfig/try/giveup ] && break
    sleep 1
    n=$((n + 1))
done
mkdir /tmp/netconfig/try/decided 2>/dev/null || exit 0
back
"""

START = COMMON + r"""
[ -d /tmp/netconfig/try ] && [ ! -d /tmp/netconfig/try/decided ] && fail "another change is being tried there, wait two minutes"
[ "$(sum)" = "$SUM" ] || fail "the settings changed since they were read, nothing was done"
rm -rf /tmp/netconfig/try
mkdir -p /tmp/netconfig/try/delta && cp -a /etc/config /tmp/netconfig/try/old && cp -a /etc/config /tmp/netconfig/try/new || fail "no room in /tmp"
u() { uci -c /tmp/netconfig/try/new -t /tmp/netconfig/try/delta "$@"; }
for p in $PACKAGES; do
    # In the old ones too: undoing empties what was new
    [ -e "/tmp/netconfig/try/old/$p" ] || touch "/tmp/netconfig/try/old/$p" "/tmp/netconfig/try/new/$p"
done
# A change that does not get as far as being started is over
fail() { mkdir -p /tmp/netconfig/try/decided; part "failed $*"; exit 0; }
"""

# What the files would be: the changes go to a copy that nothing uses. Both are
# shown as uci writes them, else a file that it never wrote before, which has
# other quotes and comments, would be another one in every line
FILES = COMMON + r"""
fail() { rm -rf /tmp/netconfig/look; part "failed $*"; exit 0; }
rm -rf /tmp/netconfig/look
mkdir -p /tmp/netconfig/look/delta /tmp/netconfig/look/none && cp -a /etc/config /tmp/netconfig/look/new || fail "no room in /tmp"
if mounted; then
    # What is saved is under the copy that it runs
    flash || fail "the flash could not be opened"
    cp -a /tmp/netconfig/flash/etc/config /tmp/netconfig/look/old || { noflash; fail "no room in /tmp"; }
    noflash
else
    cp -a /etc/config /tmp/netconfig/look/old || fail "no room in /tmp"
fi
u() { uci -c /tmp/netconfig/look/new -t /tmp/netconfig/look/delta "$@"; }
for p in $PACKAGES; do
    [ -e "/tmp/netconfig/look/new/$p" ] || touch "/tmp/netconfig/look/new/$p"
done
"""

SHOW = r"""
u commit || fail "uci commit"
for p in $PACKAGES; do
    part "new $p"; u export "$p" || fail "uci does not read $p any more"
    part "old $p"; [ ! -e "/tmp/netconfig/look/old/$p" ] || uci -c /tmp/netconfig/look/old -t /tmp/netconfig/look/none export "$p"
    grep -q '^[[:space:]]*#' "/tmp/netconfig/look/old/$p" 2>/dev/null && part "comments $p"
done
rm -rf /tmp/netconfig/look
part end
"""

LAUNCH = r"""
u commit || fail "uci commit"
for p in $PACKAGES; do u -q show "$p" >/dev/null || fail "uci does not read $p any more"; done
export UNDO SETTLE RESTART
printf '%s\n%s\n' "$COMMON_TEXT" "$RUN_TEXT" >/tmp/netconfig/try/run.sh || fail "no room in /tmp"
( sh /tmp/netconfig/try/run.sh >/dev/null 2>&1 </dev/null & )
part started
"""

LOOK = COMMON + r"""
[ -e /tmp/netconfig/try/why ] && part "why $(cat /tmp/netconfig/try/why)"
[ -e /tmp/netconfig/try/undone ] && { part undone; exit 0; }
[ -e /tmp/netconfig/try/applied ] && part applied
part looked
"""

KEEP = COMMON + r"""
mkdir /tmp/netconfig/try/decided 2>/dev/null || fail "it took the change back already"
# The passwords in them do not have to stay
rm -rf /tmp/netconfig/try/old /tmp/netconfig/try/new /tmp/netconfig/try/delta
part kept
"""

GIVE_UP = COMMON + r"""
touch /tmp/netconfig/try/giveup
part noted
"""

SAVE = COMMON + r"""
mounted || { part kept; exit 0; }
[ -d /tmp/netconfig/try ] && [ ! -d /tmp/netconfig/try/decided ] && fail "a change is being tried there, wait two minutes"
flash || fail "the flash could not be opened"
good=1
for f in /etc/config/*; do
    n=${f##*/}
    to=/tmp/netconfig/flash/etc/config
    cmp -s "$f" "$to/$n" && continue
    cp -p "$f" "$to/.$n.nc" && cmp -s "$f" "$to/.$n.nc" && mv "$to/.$n.nc" "$to/$n" || good=0
done
sync
noflash
[ $good = 1 ] || fail "not all could be written, is the flash full? It runs on as it was, NOT saved"
umount -l /etc/config || fail "it is on the flash, but the copy in memory is still in use"
rm -rf /tmp/netconfig/run
part kept
"""

# The way of LuCI: unpack it over the settings, then restart
RESTORE = COMMON + r"""
file=/tmp/netconfig/restore.tgz
[ -d /tmp/netconfig/try ] && [ ! -d /tmp/netconfig/try/decided ] && fail "a change is being tried there, wait two minutes"
[ "$(md5sum <"$file" | cut -d ' ' -f 1)" = "$SUM" ] || fail "the backup did not arrive as a whole, nothing was changed"
names=$(tar -tzf "$file") || fail "it cannot read the backup, nothing was changed"
boot=$(cat /proc/sys/kernel/random/boot_id)
if mounted; then
    # Else it would go to the copy in memory, and be gone with the restart
    umount -l /etc/config || fail "the copy of the settings in memory is still in use, nothing was changed"
    rm -rf /tmp/netconfig/run
fi
sysupgrade -r "$file" >/dev/null || fail "not all of the backup could be written, is the flash full? It was not restarted"
# The list of what netconfig made has to fit to the settings
echo "$names" | grep -q '^/*etc/config/netconfig$' || rm -f /etc/config/netconfig
rm -f "$file"
sync
( sleep 2; reboot ) >/dev/null 2>&1 </dev/null &
part "boot $boot"
part restored
"""


def mark_vlans(ports, state):
    """Give VLAN devices their kind, also when the device does not tell it."""
    named = {one.get("name") for one in uci.sections(state, "network", "device") if one.get("type") in ("8021q", "8021ad")}

    for name, (_, carrier, speed) in list(ports.items()):
        under, _, vid = name.rpartition(".")

        if name in named or (under in ports and vid.isdigit()):
            ports[name] = ("vlan", carrier, speed)


def sockets(ports, parts):
    """Return the links of the ports that a cable fits in, by port.

    A built in switch of the older kind (swconfig) shows Linux only its side
    of the processor, so its ports are taken from the switch itself.
    """
    found = {name: OpenWrt.link(port) for name, port in ports.items() if port[0] == "port"}

    try:
        switches = json.loads(parts.get("switchboard") or "{}").get("switch", {})
    except ValueError:
        switches = {}

    for name, about in switches.items():
        text = parts.get(f"swconfig {name}", "")

        # A port with a device is the one to the processor
        inside = {int(port["num"]): port["device"] for port in about.get("ports", []) if port.get("device")}

        if not text or not inside:
            continue

        outside = {int(port["num"]) for port in about["ports"]} - set(inside)

        for device in inside.values():
            found.pop(device, None)

        for number, link, speed in re.findall(r"port:(\d+) link:(\w+)(?: speed:(\d+))?", text):
            if int(number) in outside:
                found[f"{name} port {number}"] = (f"{speed}Mbps" if speed else "up") if link == "up" else ""

    return found


class OpenWrt(SshDevice):
    """One device. Every script is a connection of its own."""

    TYPE = "openwrt"
    LABEL = "OpenWrt router or access point, over ssh"
    MAX_VLANS = 4094
    USER = "root"
    # The changes are made all at once, by deploy
    AT_ONCE = True

    # How long the device gets to load the settings, and waits to be reached
    settle_s = 6
    undo_s = 120

    LOOK, KEEP, GIVE_UP = LOOK, KEEP, GIVE_UP

    # How long a restart may take, and how often to look
    restart_s = 300
    look_s = 5

    def __init__(self, switch):
        super().__init__(switch)
        self.sum = ""

    @staticmethod
    def recognise(seen):
        """Tell if it is one, by its system, or by the way to LuCI."""
        if detect.is_openwrt(seen) or b"cgi-bin/luci" in seen.page():
            return detect.SURE

        # Few others have this ssh server, but it can be installed elsewhere
        return detect.MAYBE if not seen.system and "dropbear" in seen.banner.lower() else 0

    @staticmethod
    def check_name(_):
        """The names of VLANs are not on the device, so all of them fit."""
        return ""

    @staticmethod
    def make_plan(switch, config, state, states, secret):
        """Return the plan of a device."""
        return Router(switch, config, state, states, secret).make()

    # Reading

    def read(self):
        """Return how the device is configured."""
        parts = self.parts(READ)

        if "end" not in parts:
            raise SwitchError("the answer is not complete")

        try:
            return self.state(parts)
        except (IndexError, KeyError, TypeError, ValueError) as error:
            raise SwitchError(f"the answer is not as expected, is this OpenWrt? {error!r}") from error

    def state(self, parts):
        """Make the state from the parts of the answer."""
        self.sum = parts["sum"].strip()
        board = json.loads(parts["board"])
        state = State(model=board.get("model", ""), firmware=board["release"].get("version", ""), hostname=board.get("hostname", ""))
        state.uci = {package: uci.parse(parts[f"uci {package}"]) for package in PACKAGES}
        ports = {}

        for line in parts["ports"].splitlines():
            name, kind, carrier, speed = line.split()
            ports[name] = (kind, carrier == "1", int(speed))

        mark_vlans(ports, state)

        keys = [line.split() for line in parts["keys"].splitlines() if line.strip()]
        saved = parts["saved"].split()
        reached = parts["ssh"].split()
        bridge = self.bridge(state)
        members = bridge.words("ports") if bridge else []
        used = {device for one in uci.sections(state, "network", "interface") for device in one.words("device") + one.words("ifname")}
        free = [name for name, (kind, _, _) in ports.items() if kind == "port" and name not in used and name not in members]
        state.facts = {
            "bridge": bridge.get("name") if bridge else "",
            "members": members,
            "sockets": sockets(ports, parts),
            "pending": bool(parts["pending"].strip()),
            "wg": ["wg", "installed"] in keys,
            "keys": {name: key for name, key in keys if key != "installed"},
            "reached": reached[2] if len(reached) == 4 else "",
            "clock": clock_facts(parts.get("clock", ""), time.time()),
            "hours": self.hours(parts.get("hours", "")),
            "switch": sorted({int(vid) for one in uci.sections(state, "network", "switch_vlan") for vid in [one.get("vid") or one.get("vlan")] if vid.isdigit()}),
        }
        state.unsaved = [name for name in saved if name != "@mounted"]
        state.saved = not state.unsaved
        state.info = self.about(state, board, parts)
        self.read_vlans(state)

        # VLAN devices in the bridge are no ports to choose VLANs for, unless
        # the bridge has VLANs on them already
        in_use = {port for vlan in state.vlans.values() for port in vlan.ports}
        state.facts["virtual"] = sorted((name for name, (kind, _, _) in ports.items() if kind == "vlan" and name not in in_use), key=natural)
        chosen = set(members) - set(state.facts["virtual"])
        state.ports = sorted(chosen | (set(free) if bridge else set()), key=natural)
        state.links = {port: self.link(ports.get(port)) for port in state.ports}
        state.management_vlan = self.management(state)
        return state

    @staticmethod
    def hours(text):
        """Return the hours that are loaded in the firewall, by the rule."""
        found = {}

        for line in text.splitlines():
            match = re.search(r'meta hour "([0-9:]+)"-"([0-9:]+)".* comment "!fw4: (.*)"', line)

            if match:
                found.setdefault(match.group(3), []).append(f"{full_time(match.group(1))}-{full_time(match.group(2))}")

        return found

    @staticmethod
    def about(state, board, parts):
        """Return what the device tells about itself, to be shown."""
        macs = dict(line.split() for line in parts["macs"].splitlines() if len(line.split()) == 2)
        found = {}

        # Like "7: br-lan    inet ADDRESS/LENGTH brd ..."
        for line in parts["addresses"].splitlines():
            words = line.split()

            if len(words) > 3 and words[2] in ("inet", "inet6"):
                found.setdefault(words[1], []).append(words[3])

        info = {
            "Processor": board.get("system", ""),
            "Kernel": board.get("kernel", ""),
            "MAC address": macs.get(state.facts["bridge"]) or macs.get("eth0", ""),
            "Addresses": "; ".join(f"{name} {', '.join(values)}" for name, values in found.items()),
            "Running for": running(int(parts["uptime"])) if parts["uptime"].isdigit() else "",
        }
        return {label: text for label, text in info.items() if text}

    @staticmethod
    def link(port):
        """Return the speed of a port with a link."""
        if not port or not port[1]:
            return ""

        return f"{port[2]}Mbps" if port[2] > 0 else "up"

    def bridge(self, state):
        """Return the bridge that has the VLANs, None when there is none."""
        bridges = {one.get("name"): one for one in uci.sections(state, "network", "device") if one.get("type") == "bridge"}
        named = self.switch.options.get("bridge")

        if named:
            return bridges.get(named)

        filtered = [one.get("device") for one in uci.sections(state, "network", "bridge-vlan")]

        for name in filtered + ["br-lan"] + list(bridges):
            if name in bridges:
                return bridges[name]

        return None

    @staticmethod
    def read_vlans(state):
        """Fill in the VLANs of the bridge."""
        entries = [one for one in uci.sections(state, "network", "bridge-vlan") if one.get("device") == state.facts["bridge"]]
        state.vlan_enabled = bool(entries)
        first = {}
        marked = {}

        for one in sorted(entries, key=lambda one: int(one.get("vlan"))):
            vlan = Vlan(int(one.get("vlan")))

            for entry in one.words("ports"):
                port, _, flags = entry.partition(":")
                vlan.ports[port] = TAGGED if "t" in flags else UNTAGGED

                if "*" in flags:
                    marked[port] = vlan.vid
                elif "t" not in flags:
                    first.setdefault(port, vlan.vid)

            state.vlans[vlan.vid] = vlan

        # The one with a * is the PVID, without any the first untagged one is
        state.pvids = {**first, **marked}

    @staticmethod
    def management(state):
        """Return the VLAN that the device is reached in, 0 when not known."""
        reached = state.facts["reached"]

        for one in uci.sections(state, "network", "interface"):
            if reached and reached in [address.partition("/")[0] for address in addresses(one)]:
                return vlan_of(state, one.get("device"))

        return 0

    def backup(self):
        """Return the backup that the web page would download."""
        data = self.run("", "sysupgrade -b -")

        if data[:2] != b"\x1f\x8b":
            raise SwitchError("the device gave no backup file")

        return data

    def restore(self, data, say):
        """Unpack a backup there and restart, as the web page does it."""
        say("giving it the backup, do not switch it off")
        self.run("", "umask 077; mkdir -p /tmp/netconfig && cat >/tmp/netconfig/restore.tgz", data=data)
        parts = self.parts(f"SUM={hashlib.md5(data).hexdigest()}\n" + RESTORE)

        if "restored" not in parts:
            raise SwitchError("it did not say if it took the backup")

        boot = next(name[5:] for name in parts if name.startswith("boot "))
        say(f"waiting for its restart, {self.restart_s // 60} minutes at most")
        self.wait_restart(boot)

    def wait_restart(self, boot):
        """Wait until the device runs since another start than BOOT."""
        end = time.monotonic() + self.restart_s
        why = "no answer"

        while time.monotonic() < end:
            time.sleep(self.look_s)

            try:
                now = self.run("cat /proc/sys/kernel/random/boot_id\n", timeout=20).decode("ascii", "replace").strip()
            except (LoginError, HostKeyError):
                # It answers, with the logins or keys of the backup
                return
            except SwitchError as error:
                why = str(error)
                continue

            if now and now != boot:
                return

            why = "it did not restart"

        raise SwitchError(f"not reached after the restore ({why}). It has the address of the time of the backup now")

    # Changing

    @staticmethod
    def commands(plan):
        """Return the script with the commands of a plan, for the copy of u()."""
        return "".join(f"{command} || fail {shlex.quote('uci did not take: ' + step.text)}\n" for step in plan.steps for command in step.commands)

    def files(self, plan, _):
        """Return the files that a deploy of the plan and a save change.

        What it runs stays as it is, a copy in its memory gets the changes.
        """
        parts = self.parts(f"PACKAGES={shlex.quote(' '.join(PACKAGES))}\n" + FILES + self.commands(plan) + SHOW)

        if "end" not in parts:
            raise SwitchError("the answer is not complete")

        seen = {}
        texts = {}

        for name, text in parts.items():
            # The first line of an export has the name of the package
            text = text.partition("\n")[2].strip("\n")
            texts[name] = without_secrets(text, seen) + "\n" if text else None

        return [
            File(f"/etc/config/{package}", texts[f"old {package}"], texts[f"new {package}"], "it has comments, which go: uci keeps none" if f"comments {package}" in parts else "")
            for package in PACKAGES
        ]

    def deploy(self, plan, say):
        """Make all changes of a plan, and come back to look at them.

        Until keep is called the device takes them back by itself.
        """
        values = {"SUM": self.sum, "UNDO": str(self.undo_s), "SETTLE": str(self.settle_s), "RESTART": " ".join(plan.restart), "PACKAGES": " ".join(PACKAGES), "COMMON_TEXT": COMMON, "RUN_TEXT": RUN}
        script = "".join(f"{name}={shlex.quote(value)}\n" for name, value in values.items()) + START + self.commands(plan)

        if "started" not in self.parts(script + LAUNCH):
            raise SwitchError("the changes were not started")

        self.trying = True
        say(f"made, looking if it is still reached (if not, it undoes them after {self.undo_s} seconds)")
        self.wait(self.settle_s + self.undo_s)

    def save(self):
        """Write what it runs to the flash."""
        self.parts(SAVE)


DRIVER = OpenWrt
