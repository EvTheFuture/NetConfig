"""The firewall of a Linux host with nftables, over ssh as root.

All of it is one table, inet netconfig. nft takes a whole file or nothing, so
there is no moment without a firewall. What others have in nftables, like
Docker, stays as it is.

What is loaded is gone with a restart. Saving puts the file into
/etc/netconfig, with a small service that loads it when the host starts.

When netconfig does not come back after a change, to say that it still
reaches the host, the host takes the change back by itself.
"""

import shlex
import time

from .. import detect
from ..firewall import clock_facts
from ..fw_linux import LinuxImport, LinuxPlan
from ..model import State, SwitchError
from ..ssh import SshDevice, running

# What every script starts with:
#   /run/netconfig/firewall.nft   the file that is loaded
#   /run/netconfig/sum            of the table as it looked after that
#   /run/netconfig/try            a change: old, new, and how it goes
COMMON = r"""
set -u
LC_ALL=C
PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin
export LC_ALL PATH
umask 077
have() { command -v "$1" >/dev/null 2>&1; }
part() { printf '\n@@nc %s\n' "$1"; }
fail() { part "failed $*"; exit 0; }
listing() { nft -s list table inet netconfig 2>/dev/null; }
# Without a time zone, else the hours in it look changed in summer
sum() { ( TZ=UTC0; export TZ; listing ) | md5sum | cut -d ' ' -f 1; }
busy() { [ -d /run/netconfig/try ] && [ ! -d /run/netconfig/try/decided ]; }
"""

READ = COMMON + r"""
[ "$(id -u)" = 0 ] || fail "netconfig has to be root there, or a user who may use sudo or doas without a password"
part os; cat /etc/os-release 2>/dev/null
part kernel; uname -sr
part name; cat /proc/sys/kernel/hostname
part model; cat /sys/class/dmi/id/product_name 2>/dev/null || tr -d '\0' </proc/device-tree/model 2>/dev/null
part uptime; cut -d . -f 1 /proc/uptime
part clock; date '+%s %z'
# The days of nftables are those of the kernel, which has a time zone of its
# own: with systemd mostly UTC, else what hwclock set. Only perl can ask for it
part kernelzone
perl -e '
    $call = {x86_64 => 96, aarch64 => 169, riscv64 => 169, i686 => 78, armv6l => 78, armv7l => 78}->{$ARGV[0]} or exit;
    $zone = pack("l2", 0, 0);
    syscall($call, 0, $zone) == 0 and print "is ", -(unpack("l2", $zone))[0];
' "$(uname -m)" 2>/dev/null
[ -e /run/openrc/started/hwclock ] && echo " hwclock"
part nft; have nft && nft --version
part sum; have nft && sum
part loaded; have nft && listing >/dev/null && cat /run/netconfig/firewall.nft 2>/dev/null
part loadedsum; cat /run/netconfig/sum 2>/dev/null
part saved; cat /etc/netconfig/firewall.nft 2>/dev/null
part boot
if [ -d /run/systemd/system ]; then
    [ "$(systemctl is-enabled netconfig-fw 2>/dev/null)" = enabled ] && echo yes
else
    [ -e /etc/runlevels/boot/netconfig-fw ] && echo yes
fi
part interfaces
for d in /sys/class/net/*; do
    [ -e "$d/ifindex" ] && echo "${d##*/}"
done
part addresses; have ip && ip -o addr show 2>/dev/null
part forwarding; echo "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0) $(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo 0)"
part legacy; cat /proc/net/ip_tables_names /proc/net/ip6_tables_names 2>/dev/null | sort -u
part others; have nft && nft -s list ruleset 2>/dev/null
part end
"""

START = COMMON + r"""
busy && fail "another change is being tried there, wait two minutes"
[ "$(sum)" = "$SUM" ] || fail "the firewall changed since it was read, nothing was done"
rm -rf /run/netconfig/try
mkdir -p /run/netconfig/try || fail "no room in /run"
if [ -n "$TEXT" ]; then
    printf '%s' "$TEXT" >/run/netconfig/try/new.nft || fail "no room in /run"
else
    printf 'table inet netconfig\ndelete table inet netconfig\n' >/run/netconfig/try/new.nft
fi
wrong=$(nft -c -f /run/netconfig/try/new.nft 2>&1) || {
    mkdir -p /run/netconfig/try/decided
    fail "nftables does not take it: $(echo "$wrong" | head -n 3 | tr '\n' ' ')"
}
{ printf 'table inet netconfig\ndelete table inet netconfig\n'; listing; } >/run/netconfig/try/old.nft
for f in firewall.nft sum; do
    [ -e "/run/netconfig/$f" ] && cp -p "/run/netconfig/$f" "/run/netconfig/try/old-$f"
done
export UNDO SETTLE TEXT
printf '%s\n%s\n' "$COMMON_TEXT" "$RUN_TEXT" >/run/netconfig/try/run.sh || fail "no room in /run"
( sh /run/netconfig/try/run.sh >/dev/null 2>&1 </dev/null & )
part started
"""

# Runs on the host by itself: the connection may end with the change. The
# directory "decided" is made by the first of the two that says how it ends
RUN = r"""
trap '' HUP
back() {
    nft -f /run/netconfig/try/old.nft
    for f in firewall.nft sum; do
        rm -f "/run/netconfig/$f"
        [ -e "/run/netconfig/try/old-$f" ] && cp -p "/run/netconfig/try/old-$f" "/run/netconfig/$f"
    done
    touch /run/netconfig/try/undone
}
if ! nft -f /run/netconfig/try/new.nft 2>/run/netconfig/try/nft; then
    echo "nftables does not take it: $(head -n 3 /run/netconfig/try/nft | tr '\n' ' ')" >/run/netconfig/try/why
    mkdir /run/netconfig/try/decided
    touch /run/netconfig/try/undone
    exit 0
fi
if [ -n "$TEXT" ]; then
    cp /run/netconfig/try/new.nft /run/netconfig/firewall.nft
    sum >/run/netconfig/sum
else
    rm -f /run/netconfig/firewall.nft /run/netconfig/sum
fi
sleep "$SETTLE"
touch /run/netconfig/try/applied
n=0
while [ "$n" -lt "$UNDO" ]; do
    [ -d /run/netconfig/try/decided ] && exit 0
    [ -e /run/netconfig/try/giveup ] && break
    sleep 1
    n=$((n + 1))
done
mkdir /run/netconfig/try/decided 2>/dev/null || exit 0
back
"""

LOOK = COMMON + r"""
[ -e /run/netconfig/try/why ] && part "why $(cat /run/netconfig/try/why)"
[ -e /run/netconfig/try/undone ] && { part undone; exit 0; }
[ -e /run/netconfig/try/applied ] && part applied
part looked
"""

KEEP = COMMON + r"""
mkdir /run/netconfig/try/decided 2>/dev/null || fail "it took the change back already"
part kept
"""

GIVE_UP = COMMON + r"""
touch /run/netconfig/try/giveup
part noted
"""

# Loads the saved file when the host starts. A cgroup may not be there yet,
# then all but the marks for it is better than nothing
BOOT = r"""#!/bin/sh
# Load the firewall that netconfig saved

PATH=$PATH:/usr/sbin:/sbin
umask 077
mkdir -p /run/netconfig

if ! nft -f /etc/netconfig/firewall.nft; then
    grep -v "socket cgroupv2" /etc/netconfig/firewall.nft | nft -f - || exit 1
fi

cp /etc/netconfig/firewall.nft /run/netconfig/firewall.nft
TZ=UTC0 nft -s list table inet netconfig | md5sum | cut -d ' ' -f 1 >/run/netconfig/sum
"""

OPENRC = r"""#!/sbin/openrc-run
# The firewall that netconfig saved

description="Load the firewall of netconfig"

depend() {
    need localmount
    after bootmisc modules sysctl iptables ip6tables nftables
    before net
}

start() {
    ebegin "Loading the firewall of netconfig"
    /bin/sh /etc/netconfig/load
    eend $?
}

stop() {
    # It stays while the host goes down
    yesno "$RC_GOINGDOWN" && return 0
    ebegin "Removing the firewall of netconfig"
    nft delete table inet netconfig
    eend $?
}
"""

SYSTEMD = r"""# The firewall that netconfig saved
[Unit]
Description=Load the firewall of netconfig
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target systemd-sysctl.service nftables.service
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh /etc/netconfig/load
ExecStop=-/bin/sh -c "nft delete table inet netconfig"

[Install]
WantedBy=sysinit.target
"""

SAVE = COMMON + r"""
busy && fail "a change is being tried there, wait two minutes"
[ -e /run/netconfig/sum ] && [ "$(sum)" != "$(cat /run/netconfig/sum)" ] && fail "the table was changed there by somebody else, deploy first"
if [ -d /run/systemd/system ]; then init=systemd; elif [ -x /sbin/openrc-run ]; then init=openrc; else init=none; fi
if [ ! -e /run/netconfig/firewall.nft ]; then
    # Nothing is left of it, so nothing has to be loaded
    if [ $init = systemd ]; then systemctl disable netconfig-fw >/dev/null 2>&1; rm -f /etc/systemd/system/netconfig-fw.service; systemctl daemon-reload; fi
    [ $init = openrc ] && { rc-update del netconfig-fw boot >/dev/null 2>&1; rm -f /etc/init.d/netconfig-fw; }
    rm -f /etc/netconfig/firewall.nft /etc/netconfig/load
    part kept
    exit 0
fi
[ $init = none ] && fail "it has neither OpenRC nor systemd, so nothing would load the firewall when it starts. It is NOT saved"
mkdir -p /etc/netconfig &&
cp /run/netconfig/firewall.nft /etc/netconfig/.firewall.nft.new &&
cmp -s /run/netconfig/firewall.nft /etc/netconfig/.firewall.nft.new &&
mv /etc/netconfig/.firewall.nft.new /etc/netconfig/firewall.nft &&
printf '%s' "$BOOT" >/etc/netconfig/load || fail "/etc/netconfig could not be written, is the disk full? It is NOT saved"
if [ $init = openrc ]; then
    printf '%s' "$OPENRC" >/etc/init.d/netconfig-fw && chmod 755 /etc/init.d/netconfig-fw || fail "the service could not be written"
    [ -e /etc/runlevels/boot/netconfig-fw ] || rc-update add netconfig-fw boot >/dev/null || fail "the service could not be switched on"
else
    printf '%s' "$SYSTEMD" >/etc/systemd/system/netconfig-fw.service && chmod 644 /etc/systemd/system/netconfig-fw.service || fail "the service could not be written"
    systemctl daemon-reload
    systemctl enable netconfig-fw >/dev/null 2>&1 || fail "the service could not be switched on"
fi
sync
part kept
"""

BACKUP = COMMON + r"""
have nft || fail "nftables is not installed there, there is nothing to back up"
part ruleset; nft -s list ruleset
part end
"""

# A user who is not root needs help, and the scripts want to know from where
# they are reached
AS_ROOT = 'if [ "$(id -u)" = 0 ]; then exec sh -s; elif command -v sudo >/dev/null 2>&1; then exec sudo -n sh -s; else exec doas -n sh -s; fi'


def without(text, table):
    """Return a rule set without one of its tables."""
    rows = []
    inside = False

    for row in text.splitlines():
        inside = inside or row.startswith(f"table {table} ")

        if not inside:
            rows.append(row)

        inside = inside and row != "}"

    return "\n".join(rows)


class Linux(SshDevice):
    """One host. Every script is a connection of its own."""

    TYPE = "linux"
    LABEL = "Linux host with nftables, its firewall only, over ssh"

    # It has no VLANs that netconfig sets
    MAX_VLANS = 4094

    # The changes are made all at once, by deploy
    AT_ONCE = True
    IMPORT = LinuxImport
    LOOK, KEEP, GIVE_UP = LOOK, KEEP, GIVE_UP
    settle_s = 1

    def __init__(self, switch):
        super().__init__(switch)
        self.sum = ""

        if self.user != "root":
            self.shell = f"sh -c {shlex.quote(AS_ROOT)}"

    @staticmethod
    def recognise(seen):
        """Tell if it is one. OpenWrt is Linux too, but has its own driver."""
        if seen.system == "Linux":
            return 0 if detect.is_openwrt(seen) else detect.SURE

        return detect.MAYBE if not seen.system and "openssh" in seen.banner.lower() else 0

    @staticmethod
    def check_name(_):
        """The names of VLANs are not on the host, so all of them fit."""
        return ""

    @staticmethod
    def make_plan(switch, config, state, _states, _secret):
        """Return the plan of a host."""
        return LinuxPlan(switch, config, state).make()

    def read(self):
        """Return how the host is configured."""
        parts = self.parts(READ)

        if "end" not in parts:
            raise SwitchError("the answer is not complete")

        try:
            return self.state(parts)
        except (IndexError, KeyError, TypeError, ValueError) as error:
            raise SwitchError(f"the answer is not as expected, is this Linux? {error!r}") from error

    def state(self, parts):
        """Make the state from the parts of the answer."""
        self.sum = parts["sum"].strip()
        release = dict(row.split("=", 1) for row in parts["os"].splitlines() if "=" in row)
        about = {name: value.strip("\"'") for name, value in release.items()}
        state = State(model=parts["model"].strip() or "Linux host", firmware=about.get("PRETTY_NAME", ""), hostname=parts["name"].strip(), management_vlan=0)
        interfaces = {name: [] for name in parts["interfaces"].split()}

        # Like "2: eth0    inet ADDRESS/LENGTH brd ..."
        for line in parts["addresses"].splitlines():
            words = line.split()

            if len(words) > 3 and words[2] in ("inet", "inet6") and not words[3].startswith("fe80:"):
                interfaces.setdefault(words[1].partition("@")[0], []).append(words[3])

        four, six = parts["forwarding"].split()
        state.facts = {
            "nft": parts["nft"].strip(),
            "text": parts["loaded"] + "\n" if parts["loaded"] else "",
            "same": bool(parts["loadedsum"].strip()) and parts["loadedsum"].strip() == self.sum,
            "interfaces": interfaces,
            "forwarding": {"ipv4": four != "0", "ipv6": six != "0"},
            "legacy": parts["legacy"].split(),
            "clock": self.clock(parts),
            "others": without(parts["others"], "inet netconfig"),
        }
        saved = parts["saved"] + "\n" if parts["saved"] else ""
        state.saved = saved == state.facts["text"] and (not saved or parts["boot"].strip() == "yes")
        state.unsaved = [] if state.saved else ["firewall"]
        info = {
            "Kernel": parts["kernel"].strip(),
            "nftables": parts["nft"].strip().removeprefix("nftables ") or "not installed",
            "Addresses": "; ".join(f"{name} {', '.join(values)}" for name, values in interfaces.items() if values and name != "lo"),
            "Running for": running(int(parts["uptime"])) if parts["uptime"].strip().isdigit() else "",
        }
        state.info = {label: text for label, text in info.items() if text}
        return state

    @staticmethod
    def clock(parts):
        """Return what is known about the clock, and the zone of the kernel."""
        clock = clock_facts(parts["clock"], time.time())
        words = parts["kernelzone"].split()

        if words[:1] == ["is"]:
            clock["kernel"] = int(words[1])
        elif clock and "hwclock" in words:
            clock["kernel"] = clock["zone"]

        return clock

    def deploy(self, plan, say):
        """Load the new table, and come back to look at it.

        Until keep is called the host takes it back by itself.
        """
        values = {"SUM": self.sum, "UNDO": str(self.undo_s), "SETTLE": str(self.settle_s), "TEXT": plan.text, "COMMON_TEXT": COMMON, "RUN_TEXT": RUN}

        if "started" not in self.parts("".join(f"{name}={shlex.quote(value)}\n" for name, value in values.items()) + START):
            raise SwitchError("the changes were not started")

        self.trying = True
        say(f"made, looking if it is still reached (if not, it undoes them after {self.undo_s} seconds)")
        self.wait(self.settle_s + self.undo_s)

    def save(self):
        """Keep the firewall over a restart."""
        values = {"BOOT": BOOT, "OPENRC": OPENRC, "SYSTEMD": SYSTEMD}
        self.parts("".join(f"{name}={shlex.quote(value)}\n" for name, value in values.items()) + SAVE)

    def backup(self):
        """Return all of nftables, also what others made there."""
        parts = self.parts(BACKUP)

        if "end" not in parts:
            raise SwitchError("the answer is not complete")

        return f"# nftables of {self.switch.name}, load it with nft -f after a flush ruleset\n{parts['ruleset']}\n".encode("utf-8")


DRIVER = Linux
