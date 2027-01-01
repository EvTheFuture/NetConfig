"""The interfaces and the firewall of a Linux host, over ssh as root.

The interfaces are in net_linux.py: what is done there is made of commands, and
of files that a save puts where the host reads them when it starts.

All of the firewall is one table, inet netconfig. nft takes a whole file or nothing, so
there is no moment without a firewall. What others have in nftables, like
Docker, stays as it is.

What is loaded is gone with a restart. Saving puts the file into
/etc/netconfig.d, with a small service that loads it when the host starts.

When netconfig does not come back after a change, to say that it still
reaches the host, the host takes the change back by itself.
"""

import re
import shlex
import time

from .. import detect
from ..files import File
from ..firewall import clock_facts
from ..fw_iptables import texts_of
from ..fw_linux import LinuxImport, LinuxPlan
from ..ifupdown import without_keys, without_secrets
from ..model import State, SwitchError
from ..net_linux import LABELS, put_file, read_facts
from ..ssh import SshDevice, running
from ..wg_linux import SECRET, path_of

# What every script starts with:
#   /run/netconfig/firewall.nft   the file that is loaded
#   /run/netconfig/sum            of the table as it looked after that
#   /run/netconfig/net/wait       the files with the interfaces for a save:
#                                 1.path, 1.sum of the file it replaces, 1.new
#   /run/netconfig/net/made       the interfaces that netconfig made, when
#                                 they are others than in /etc/netconfig.d/made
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
sum() { have nft && ( TZ=UTC0; export TZ; listing ) | md5sum | cut -d ' ' -f 1; }

# Each interface, like eth0|card|PARENT|VID|MASTER|MTU|FLAGS|STP
links() {
    dummies=" $(ip link show type dummy 2>/dev/null | sed -nE 's/^[0-9]+: ([^:@]+)[:@].*/\1/p' | tr '\n' ' ')"
    tunnels=" $(wg show interfaces 2>/dev/null) "
    for d in /sys/class/net/*; do
        [ -e "$d/ifindex" ] || continue
        n=${d##*/}
        kind=$(sed -n 's/^DEVTYPE=//p' "$d/uevent" 2>/dev/null)
        up= vid= master= stp=
        [ -z "$kind" ] && [ -e "$d/device" ] && kind=card
        # If the setup uses containers, their card is one end of a veth
        # pair, we need to tell it from the ends on their host by its name
        case "$kind:$n" in :eth*|:en*) kind=card ;; esac
        # If the setup uses WireGuard as a program, we need to ask wg: the kernel
        # only knows a tun device then
        case "$tunnels" in *" $n "*) kind=wireguard ;; esac
        [ -z "$kind" ] && case "$dummies" in *" $n "*) kind=dummy ;; esac
        # If the setup has virtual machines, we need to tell the ports that come
        # and go with them: the back end of Xen, a tap device, one end of a veth
        # pair. They can have any name
        case "$(cat "$d/device/modalias" 2>/dev/null)" in xen-backend:*) kind=guest ;; esac
        [ -z "$kind" ] && [ -e "$d/tun_flags" ] && [ $(($(cat "$d/tun_flags") & 2)) != 0 ] && kind=guest
        if [ -z "$kind" ] && [ -e "$d/iflink" ] && [ "$(cat "$d/iflink")" != "$(cat "$d/ifindex")" ] && [ "$(cat "$d/iflink")" != 0 ]; then
            kind=veth
            for l in "$d"/lower_*; do [ -e "$l" ] && kind=; done
        fi
        if [ "$kind" = vlan ]; then
            for l in "$d"/lower_*; do [ -e "$l" ] && up=${l##*/lower_}; done
            vid=$(sed -n 's/.*VID: *\([0-9]*\).*/\1/p' "/proc/net/vlan/$n" 2>/dev/null)
        fi
        [ -e "$d/master" ] && master=$(readlink "$d/master") && master=${master##*/}
        [ -e "$d/bridge/stp_state" ] && stp=$(cat "$d/bridge/stp_state")
        echo "$n|$kind|$up|$vid|$master|$(cat "$d/mtu" 2>/dev/null)|$(cat "$d/flags" 2>/dev/null)|$stp"
    done
}
routes() { ip route show 2>/dev/null; ip -6 route show 2>/dev/null; }

# The files that say how the network is when the host starts
netfiles() {
    main=/etc/network/interfaces
    if [ -e "$main" ]; then
        echo "$main"
        for f in $(sed -nE 's/^[[:space:]]*source[[:space:]]+//p' "$main"); do [ -f "$f" ] && echo "$f"; done
        for f in $(sed -nE 's/^[[:space:]]*source-directory[[:space:]]+//p' "$main"); do
            for g in "$f"/*; do [ -f "$g" ] && echo "$g"; done
        done
    fi
    for f in /etc/systemd/network/05-netconfig-* /etc/NetworkManager/system-connections/netconfig-*; do [ -f "$f" ] && echo "$f"; done
}
runs() { grep -qx "$1" /proc/[0-9]*/comm 2>/dev/null; }
manager() {
    if have ifup && netfiles | grep '^/etc/network/' | while read -r f; do cat "$f"; done | grep '^[[:space:]]*iface[[:space:]]' | grep -qvE '^[[:space:]]*iface[[:space:]]+lo([[:space:]]|$)'; then echo ifupdown
    elif runs systemd-network && have networkctl; then echo networkd
    elif runs NetworkManager && have nmcli; then echo nm
    elif have ifup; then echo ifupdown
    else echo none; fi
}
# What must be the same when a change begins. Virtual machines may come and go
netsum() {
    { links | grep -vE '^(veth|vnet|tap|tun|vif)|^[^|]*\|(guest|veth)\|'; ip -o addr show 2>/dev/null | grep -vE 'dynamic|temporary|tentative|scope link| (veth|vnet|tap|tun|vif)' | sed 's/valid_lft.*//'; netfiles | while read -r f; do cat "$f"; done; cat /etc/wireguard/*.conf /run/netconfig/net/wait/* 2>/dev/null; } | md5sum | cut -d ' ' -f 1
}
# The secrets of a file of WireGuard get a number, and stay here
wgclean() {
    awk 'tolower($0) ~ /^[ \t#]*(privatekey|presharedkey)[ \t]*=/ { n++; sub(/=.*/, "= ***" n "***") } { print }' "$1"
}
filesum() { if [ -e "$1" ]; then md5sum <"$1" | cut -d ' ' -f 1; else echo none; fi; }
busy() { [ -d /run/netconfig/try ] && [ ! -d /run/netconfig/try/decided ]; }
"""

READ = COMMON + r"""
[ "$(id -u)" = 0 ] || fail "netconfig has to be root there, or a user who may use sudo or doas without a password"
part os; cat /etc/os-release 2>/dev/null
part kernel; uname -sr
part name; cat /proc/sys/kernel/hostname
part model; cat /sys/class/dmi/id/product_name /sys/class/dmi/id/board_name 2>/dev/null; tr -d '\0' </proc/device-tree/model 2>/dev/null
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
part saved; cat /etc/netconfig.d/firewall.nft 2>/dev/null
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
part manager; manager
part links; links
part routes; routes | grep '^default'
part clients
for f in $(grep -lE 'udhcpc|dhclient|dhcpcd' /proc/[0-9]*/cmdline 2>/dev/null); do
    tr '\0' ' ' <"$f" 2>/dev/null | grep -E '^([^ ]*/)?(busybox )?(udhcpc|dhclient|dhcpcd)6?:? '
done
netfiles | while read -r f; do part "file $f"; base64 "$f"; done
for f in /etc/wireguard/*.conf; do
    [ -e "$f" ] || continue
    n=${f##*/}
    part "wgfile ${n%.conf}"; wgclean "$f" | base64
done
for f in /run/netconfig/net/wait/*.path; do
    [ -e "$f" ] || continue
    case "$(cat "$f")" in /etc/wireguard/*)
        n=$(cat "$f"); n=${n##*/}
        if [ -e "${f%path}new" ]; then part "wgwaiting ${n%.conf}"; wgclean "${f%path}new" | base64; else part "wggone ${n%.conf}"; fi
        continue ;;
    esac
    if [ -e "${f%path}new" ]; then part "waiting $(cat "$f")"; base64 "${f%path}new"; else part "gone $(cat "$f")"; fi
done
# If the setup starts WireGuard with wg-quick, we need to know the addresses
# that come from its own file. Nothing else of that file is read
part tunnels
for f in /etc/wireguard/*.conf; do
    n=${f##*/}
    [ -e "$f" ] && sed -nE "s/^[[:space:]]*[Aa]ddress[[:space:]]*=[[:space:]]*([^#]*).*/${n%.conf} \1/p" "$f" | tr ',' ' '
done
part wgtools; have wg && have wg-quick && echo yes
part wgsystemd; [ -d /run/systemd/system ] && echo yes
part wglive
if have wg; then
    wg show all listen-port 2>/dev/null | sed 's/^/port /'
    wg show all allowed-ips 2>/dev/null | sed 's/^/nets /'
    wg show all persistent-keepalive 2>/dev/null | sed 's/^/keep /'
fi
# Only the public keys, for the others in the tunnel
part wgkeys
if have wg; then
    for f in /etc/wireguard/*.conf /run/netconfig/net/wait/*.path; do
        [ -e "$f" ] || continue
        case "$f" in *.path) n=$(cat "$f"); f=${f%path}new ;; *) n=$f ;; esac
        case "$n" in /etc/wireguard/*) ;; *) continue ;; esac
        [ -e "$f" ] || continue
        n=${n##*/}
        k=$(sed -nE 's/^[[:space:]]*[Pp][Rr][Ii][Vv][Aa][Tt][Ee][Kk][Ee][Yy][[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' "$f" | head -n 1)
        [ -n "$k" ] && k=$(echo "$k" | wg pubkey 2>/dev/null) && echo "${n%.conf} $k"
    done
    wg show all public-key 2>/dev/null | grep -v '(none)'
fi
part wgenabled
for f in /etc/systemd/system/*.wants/wg-quick@*.service; do
    [ -L "$f" ] || [ -e "$f" ] || continue
    n=${f##*/wg-quick@}; echo "${n%.service}"
done
part wgpending; cat /run/netconfig/net/wgstarts 2>/dev/null
part unknown; [ -e /run/netconfig/net/unknown ] && echo yes
part made; cat /run/netconfig/net/made 2>/dev/null || cat /etc/netconfig.d/made 2>/dev/null
part savedmade; cat /etc/netconfig.d/made 2>/dev/null
part connections; runs NetworkManager && have nmcli && nmcli -t -f DEVICE,UUID connection show --active 2>/dev/null | sed 's/:/ /'
part here; echo "${SSH_CONNECTION:-}"
part netsum; netsum
part legacy; cat /proc/net/ip_tables_names /proc/net/ip6_tables_names 2>/dev/null | sort -u
# What iptables has, of both kinds. Each answer ends with whether it could be
# read: no answer must never look like a host without rules
saved() {
    if answer=$("$1" 2>/dev/null); then
        printf '%s\n# netconfig: read\n' "$answer"
    else
        printf '%s\n# netconfig: failed %s\n' "$answer" "$("$1" 2>&1 >/dev/null | head -n 1)"
    fi
}
# The command without a kind in its name may be either of them
plain() { have "$1-save" && { case "$("$1" --version 2>/dev/null)" in *nf_tables*) echo nft ;; *) echo legacy ;; esac; }; }
for v in 4 6; do
    if [ $v = 4 ]; then t=iptables; names=/proc/net/ip_tables_names; else t=ip6tables; names=/proc/net/ip6_tables_names; fi
    p=$(plain $t)
    part "iptables nft $v"
    if have $t-nft-save; then saved $t-nft-save; elif [ "$p" = nft ]; then saved $t-save; fi
    # The older kind is only asked when it has tables: asking loads its modules
    part "iptables legacy $v"
    if [ -n "$(cat $names 2>/dev/null)" ]; then
        if have $t-legacy-save; then saved $t-legacy-save; elif [ "$p" = legacy ]; then saved $t-save; else echo "# netconfig: failed there is no $t-legacy-save"; fi
    fi
done
part others; have nft && nft -s list ruleset 2>/dev/null
part end
"""

START = COMMON + r"""
busy && fail "another change is being tried there, wait two minutes"
[ "$(sum)" = "$SUM" ] || fail "the firewall changed since it was read, nothing was done"
[ -z "$NETDO" ] || [ "$(netsum)" = "$NETSUM" ] || fail "its interfaces changed since they were read, nothing was done"
rm -rf /run/netconfig/try
mkdir -p /run/netconfig/try || fail "no room in /run"
if [ -n "$TEXT" ]; then
    printf '%s' "$TEXT" >/run/netconfig/try/new.nft || fail "no room in /run"
else
    printf 'table inet netconfig\ndelete table inet netconfig\n' >/run/netconfig/try/new.nft
fi
if have nft; then
wrong=$(nft -c -f /run/netconfig/try/new.nft 2>&1) || {
    mkdir -p /run/netconfig/try/decided
    fail "nftables does not take it: $(echo "$wrong" | head -n 3 | tr '\n' ' ')"
}
{ printf 'table inet netconfig\ndelete table inet netconfig\n'; listing; } >/run/netconfig/try/old.nft
fi
for f in firewall.nft sum; do
    [ -e "/run/netconfig/$f" ] && cp -p "/run/netconfig/$f" "/run/netconfig/try/old-$f"
done
printf '%s\n' "$NETDO" >/run/netconfig/try/netdo.sh && printf '%s\n' "$NETBACK" >/run/netconfig/try/netback.sh && printf '%s\n' "$NETWAIT" >/run/netconfig/try/netwait.sh || fail "no room in /run"
[ -d /run/netconfig/net ] && cp -pR /run/netconfig/net /run/netconfig/try/old-net
routes | grep -vE 'linkdown|proto kernel|proto ra|dead' >/run/netconfig/try/routes
export UNDO SETTLE TEXT
printf '%s\n%s\n' "$COMMON_TEXT" "$RUN_TEXT" >/run/netconfig/try/run.sh || fail "no room in /run"
( sh /run/netconfig/try/run.sh >/dev/null 2>&1 </dev/null & )
part started
"""

# Runs on the host by itself: the connection may end with the change. The
# directory "decided" is made by the first of the two that says how it ends
RUN = r"""
trap '' HUP
# Nothing may end this before it is decided: without it nobody goes back
set +u
over=
trap '[ -n "$over" ] || { mkdir /run/netconfig/try/decided 2>/dev/null && back; }' EXIT
# One step of a change of the interfaces. After one that fails all goes back
r() {
    limited "$@" 2>/run/netconfig/try/step && return 0
    # wg-quick writes each of its commands there too, what went wrong is last
    [ -e /run/netconfig/try/netwhy ] || echo "$*: $(grep -v '^\[#\]' /run/netconfig/try/step | tail -n 2 | tr '\n' ' ')" >/run/netconfig/try/netwhy
    return 1
}
# A program that waits for an answer must not keep the way back waiting
limited() {
    case "$1" in networkctl|nmcli|wg|wg-quick) if have timeout; then timeout 30 "$@"; return; fi ;; esac
    "$@"
}
# For a name that is not known wg would ask for minutes
export WG_ENDPOINT_RESOLUTION_RETRIES=2
# The file of a tunnel as it is now, saved or not
wgold() {
    for f in /run/netconfig/try/old-net/wait/*.path; do
        [ -e "${f%path}new" ] && [ "$(cat "$f")" = "/etc/wireguard/$1.conf" ] && { echo "${f%path}new"; return; }
    done
    echo "/etc/wireguard/$1.conf"
}
# Put the secrets back where their numbers are, or make a new key
wgfile() {
    mkdir -p /run/netconfig/try/wg/new
    old=$(wgold "$1")
    [ -e "$old" ] || old=/dev/null
    wg genkey >/run/netconfig/try/wg/key || return 1
    echo "$2" | base64 -d | awk -v old="$old" -v new=/run/netconfig/try/wg/key '
        function secret(row) { return tolower(row) ~ /^[ \t#]*(privatekey|presharedkey)[ \t]*=/ }
        BEGIN { while ((getline row <old) > 0) if (secret(row)) kept[++n] = row }
        secret($0) && /= \*\*\*new\*\*\*$/ { getline key <new; print "PrivateKey = " key; next }
        secret($0) && match($0, /\*\*\*[0-9]+\*\*\*$/) {
            spot = substr($0, RSTART + 3, RLENGTH - 6) + 0
            if (!(spot in kept)) { print "the secrets of the file are others now" >"/dev/stderr"; exit 1 }
            print kept[spot]; next
        }
        { print }
    ' >"/run/netconfig/try/wg/new/$1.conf"
}
wgkeep() { mkdir -p /run/netconfig/try/wg && wg showconf "$1" >"/run/netconfig/try/wg/$1.old"; }
wgdown() {
    mkdir -p /run/netconfig/try/wg/old
    cp "$(wgold "$1")" "/run/netconfig/try/wg/old/$1.conf" && limited wg-quick down "/run/netconfig/try/wg/old/$1.conf"
}
# The route to a network behind a peer, when nothing leads there yet
wgroute() {
    case "$2" in *:*) six=-6 ;; *) six= ;; esac
    # shellcheck disable=SC2086
    [ -n "$(ip $six route show dev "$1" ${3:+table "$3"} match "$2" 2>/dev/null)" ] || ip $six route add "$2" dev "$1" ${3:+table "$3"}
}
# A route that goes with its peer, and must not be made again by routes_again
wgunroute() {
    case "$2" in *:*) six=-6 net=${2%/128} ;; *) six= net=${2%/32} ;; esac
    # shellcheck disable=SC2086
    ip $six route del "$2" dev "$1" ${3:+table "$3"} 2>/dev/null
    [ -n "$3" ] || echo "$net dev $1 " >>/run/netconfig/try/unrouted
}
stp() { echo "$2" >"/sys/class/net/$1/bridge/stp_state"; }
there() {
    i=0
    while [ ! -e "/sys/class/net/$1" ] && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
    [ -e "/sys/class/net/$1" ] || r sh -c "echo it was not made >&2; exit 1"
}
dhcp_start() {
    if have udhcpc; then udhcpc -b -R -p "/run/udhcpc.$1.pid" -i "$1" >/dev/null 2>&1 &
    elif have dhcpcd; then dhcpcd "$1" >/dev/null 2>&1 &
    elif have dhclient; then dhclient -nw "$1" >/dev/null 2>&1 &
    else r sh -c "echo there is no DHCP client >&2; exit 1"; fi
}
dhcp_stop() {
    for f in $(grep -lE 'udhcpc|dhclient|dhcpcd' /proc/[0-9]*/cmdline 2>/dev/null); do
        words=" $(tr '\0' ' ' <"$f" 2>/dev/null) "
        case "$words" in *udhcpc*" $1 "*|*dhclient*" $1 "*|*dhcpcd*" $1 "*) f=${f#/proc/}; kill "${f%/cmdline}" 2>/dev/null ;; esac
    done
    # Its last act is to take the address away, that is not left to chance
    sleep 1
    ip -4 addr flush dev "$1"
}
# With an address the kernel drops the routes that lead through its network
routes_again() {
    while read -r words; do
        case "$words" in *:*) six=-6 ;; *) six= ;; esac
        # shellcheck disable=SC2086
        case "$words" in "default "*) [ "$1" = all ] || continue ;; esac
        [ "$1" != all ] && [ -e /run/netconfig/try/unrouted ] && echo "$words " | grep -qFf /run/netconfig/try/unrouted && continue
        ip $six route add $words 2>/dev/null && continue
        # The gateway may be reached by another interface now
        # shellcheck disable=SC2046,SC2086
        case "$words" in *" via "*) ip $six route add $(echo "$words" | sed 's/ dev [^ ]*//') 2>/dev/null ;; esac
    done </run/netconfig/try/routes
}
back() {
    have nft && nft -f /run/netconfig/try/old.nft
    if [ -s /run/netconfig/try/netdo.sh ] && grep -q . /run/netconfig/try/netdo.sh; then
        . /run/netconfig/try/netback.sh
        routes_again all
        rm -rf /run/netconfig/net
        [ -d /run/netconfig/try/old-net ] && cp -pR /run/netconfig/try/old-net /run/netconfig/net
    fi
    for f in firewall.nft sum; do
        rm -f "/run/netconfig/$f"
        [ -e "/run/netconfig/try/old-$f" ] && cp -p "/run/netconfig/try/old-$f" "/run/netconfig/$f"
    done
    rm -rf /run/netconfig/try/wg
    touch /run/netconfig/try/undone
}
if [ -n "$(cat /run/netconfig/try/netwait.sh)" ]; then
    . /run/netconfig/try/netdo.sh
    if [ -e /run/netconfig/try/netwhy ]; then
        mv /run/netconfig/try/netwhy /run/netconfig/try/why
        mkdir /run/netconfig/try/decided
        back
        over=1
        exit 0
    fi
    routes_again
    . /run/netconfig/try/netwait.sh
fi
if have nft && ! nft -f /run/netconfig/try/new.nft 2>/run/netconfig/try/nft; then
    echo "nftables does not take it: $(head -n 3 /run/netconfig/try/nft | tr '\n' ' ')" >/run/netconfig/try/why
    mkdir /run/netconfig/try/decided
    back
    over=1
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
    [ -d /run/netconfig/try/decided ] && { over=1; exit 0; }
    [ -e /run/netconfig/try/giveup ] && break
    sleep 1
    n=$((n + 1))
done
mkdir /run/netconfig/try/decided 2>/dev/null || { over=1; exit 0; }
over=1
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
rm -rf /run/netconfig/try/wg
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

if ! nft -f /etc/netconfig.d/firewall.nft; then
    grep -v "socket cgroupv2" /etc/netconfig.d/firewall.nft | nft -f - || exit 1
fi

cp /etc/netconfig.d/firewall.nft /run/netconfig/firewall.nft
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
    /bin/sh /etc/netconfig.d/load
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
ExecStart=/bin/sh /etc/netconfig.d/load
ExecStop=-/bin/sh -c "nft delete table inet netconfig"

[Install]
WantedBy=sysinit.target
"""

SAVE = COMMON + r"""
busy && fail "a change is being tried there, wait two minutes"
[ -e /run/netconfig/sum ] && [ "$(sum)" != "$(cat /run/netconfig/sum)" ] && fail "the table was changed there by somebody else, deploy first"

# The files with the interfaces: all are looked at before the first is written
if [ -e /run/netconfig/net/unknown ]; then fail "what sets its network when it starts is not known here, so its interfaces are NOT saved"; fi
for f in /run/netconfig/net/wait/*.path; do
    [ -e "$f" ] || continue
    [ "$(filesum "$(cat "$f")")" = "$(cat "${f%path}sum")" ] || fail "$(cat "$f") was changed there since the deploy, deploy again. It is NOT saved"
done
for f in /run/netconfig/net/wait/*.path; do
    [ -e "$f" ] || continue
    p=$(cat "$f")
    if [ -e "$p" ] && [ ! -e "/etc/netconfig.d/before$p" ]; then
        # How it was before netconfig wrote it the first time
        mkdir -p "/etc/netconfig.d/before${p%/*}" && cp -p "$p" "/etc/netconfig.d/before$p" || fail "/etc/netconfig.d could not be written, is the disk full? It is NOT saved"
    fi
    if [ -e "${f%path}new" ]; then
        # The old file gives its owner and mode, and stays until all is written
        { ( umask 022; mkdir -p "${p%/*}" ) && { [ ! -e "$p" ] || cp -p "$p" "$p.netconfig-new"; } && cat "${f%path}new" >"$p.netconfig-new" && cmp -s "${f%path}new" "$p.netconfig-new"; } || { rm -f "$p.netconfig-new"; fail "$p could not be written, is the disk full? It is NOT saved"; }
        case "$p" in /etc/systemd/*) chmod 644 "$p.netconfig-new" ;; /etc/wireguard/*) chmod 600 "$p.netconfig-new" ;; esac
        mv "$p.netconfig-new" "$p" || fail "$p could not be written. It is NOT saved"
    else
        rm -f "$p"
    fi
done
if [ -e /run/netconfig/net/made ]; then
    mkdir -p /etc/netconfig.d && cat /run/netconfig/net/made >/etc/netconfig.d/made || fail "/etc/netconfig.d could not be written, is the disk full?"
fi
if [ -e /run/netconfig/net/wgstarts ] && [ -d /run/systemd/system ]; then
    while read -r n on; do
        if [ "$on" = on ]; then systemctl enable "wg-quick@$n" >/dev/null 2>&1; else systemctl disable "wg-quick@$n" >/dev/null 2>&1; fi || fail "wg-quick@$n could not be switched $on"
    done </run/netconfig/net/wgstarts
fi
rm -rf /run/netconfig/net
sync
if [ -d /run/systemd/system ]; then init=systemd; elif [ -x /sbin/openrc-run ]; then init=openrc; else init=none; fi
if [ ! -e /run/netconfig/firewall.nft ]; then
    # Nothing is left of it, so nothing has to be loaded
    if [ $init = systemd ]; then systemctl disable netconfig-fw >/dev/null 2>&1; rm -f /etc/systemd/system/netconfig-fw.service; systemctl daemon-reload; fi
    [ $init = openrc ] && { rc-update del netconfig-fw boot >/dev/null 2>&1; rm -f /etc/init.d/netconfig-fw; }
    rm -f /etc/netconfig.d/firewall.nft /etc/netconfig.d/load
    part kept
    exit 0
fi
[ $init = none ] && fail "it has neither OpenRC nor systemd, so nothing would load the firewall when it starts. It is NOT saved"
mkdir -p /etc/netconfig.d &&
cp /run/netconfig/firewall.nft /etc/netconfig.d/.firewall.nft.new &&
cmp -s /run/netconfig/firewall.nft /etc/netconfig.d/.firewall.nft.new &&
mv /etc/netconfig.d/.firewall.nft.new /etc/netconfig.d/firewall.nft &&
printf '%s' "$BOOT" >/etc/netconfig.d/load || fail "/etc/netconfig.d could not be written, is the disk full? It is NOT saved"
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
part ruleset; have nft && nft -s list ruleset
netfiles | while read -r f; do part "file $f"; cat "$f"; done
for f in /etc/wireguard/*.conf; do [ -e "$f" ] && part "file $f" && wgclean "$f"; done
part end
"""

# A user who is not root needs help, and the scripts want to know from where
# they are reached
AS_ROOT = 'if [ "$(id -u)" = 0 ]; then exec sh -s; elif command -v sudo >/dev/null 2>&1; then exec sudo -n sh -s; else exec doas -n sh -s; fi'


# So long networkd and NetworkManager get to set addresses
NET_SETTLE_S = 3


# What the makers of boards leave in place of a name
NO_NAME_RE = re.compile(r"(system |base ?board )?(product ?|model ?)?(name|version)|to be filled.*|default( string)?|not (specified|applicable|available|defined)|all series|undefined|unknown|invalid|none|empty|n/?a|o\.?e\.?m\.?|x+|[0. -]*", re.IGNORECASE)


def release_of(text):
    """Return the name and the version of a distribution, from its os-release."""
    about = {}

    for row in text.splitlines():
        name, equals, value = row.partition("=")

        if equals:
            about[name.strip()] = value.strip().strip("\"'")

    # "Debian GNU/Linux" is Debian. One that is new all the time has no number
    name = re.sub(r"\s+(GNU/)?Linux$", "", about.get("NAME", "")) or about.get("ID", "") or "Linux"
    version = next((about[key] for key in ("VERSION_ID", "VERSION_CODENAME", "BUILD_ID") if about.get(key)), "")
    return name, version


def hardware_of(text):
    """Return the first name of the hardware that says something."""
    return next((row for row in map(str.strip, text.splitlines()) if row and not NO_NAME_RE.fullmatch(row)), "")


def wait_script(change, manager):
    """Return the script that keeps on the host what a save has to write."""
    rows = ["rm -rf /run/netconfig/net", "mkdir -p /run/netconfig/net/wait"]

    if manager == "none" and change.only_tunnels:
        rows.append("[ -e /run/netconfig/try/old-net/unknown ] && touch /run/netconfig/net/unknown")
    elif manager == "none":
        rows.append("touch /run/netconfig/net/unknown")

    for number, (path, text) in enumerate(sorted(change.waiting.items()), 1):
        name = f"/run/netconfig/net/wait/{number}"
        rows += [f"printf '%s\\n' {shlex.quote(path)} >{name}.path", f"filesum {shlex.quote(path)} >{name}.sum"]

        # The secrets of a tunnel were put into it on the host
        if path in change.tunnels and text is not None:
            rows.append(f"cp {shlex.quote('/run/netconfig/try/wg/new/' + path.rpartition('/')[2])} {name}.new")
        elif text is not None:
            rows.append(put_file(f"{name}.new", text))

    if change.starts:
        rows.append("printf '%s\\n' " + " ".join(shlex.quote(f"{name} {'on' if on else 'off'}") for name, on in change.starts.items()) + " >/run/netconfig/net/wgstarts")

    return "\n".join([*rows, f"echo {shlex.quote(' '.join(change.made))} >/run/netconfig/net/made"])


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


def tunnel_file(text):
    """Return a file of WireGuard to look at: its secrets are numbers here."""
    return re.sub(r"\*\*\*\d+\*\*\*", "(secret)", without_keys(text).replace(SECRET, "(a new one, made there)")) if text else text


class Linux(SshDevice):
    """One host. Every script is a connection of its own."""

    TYPE = "linux"
    LABEL = "Linux host: its interfaces, bridges and firewall, over ssh"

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
        self.netsum = ""
        self.manager = "none"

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
    def make_plan(switch, config, state, states, _secret):
        """Return the plan of a host."""
        return LinuxPlan(switch, config, state, states).make()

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
        system, version = release_of(parts["os"])
        state = State(model=system, firmware=version, hostname=parts["name"].strip(), management_vlan=0)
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
            "kept": parts["saved"] + "\n" if parts["saved"] else "",
            "same": bool(parts["loadedsum"].strip()) and parts["loadedsum"].strip() == self.sum,
            "interfaces": interfaces,
            "forwarding": {"ipv4": four != "0", "ipv6": six != "0"},
            "legacy": parts["legacy"].split(),
            "clock": self.clock(parts),
            "others": without(parts["others"], "inet netconfig"),
            "iptables": texts_of(lambda name: parts.get(name, "")),
            "net": read_facts(parts),
            "keys": dict(row.split() for row in parts["wgkeys"].splitlines() if len(row.split()) == 2),
        }
        self.netsum = state.facts["net"]["sum"]
        self.manager = state.facts["net"]["manager"]
        wireguard = state.facts["net"]["wireguard"]
        waits = bool(state.facts["net"]["waiting"] or wireguard["waiting"] or wireguard["pending"]) or parts["unknown"].strip() == "yes"
        saved = state.facts["kept"]
        state.saved = saved == state.facts["text"] and (not saved or parts["boot"].strip() == "yes")
        state.unsaved = [] if state.saved else ["firewall"]

        if waits:
            state.saved = False
            state.unsaved.append("interfaces")

        rules = sum(row.startswith("-A ") for texts in state.facts["iptables"].values() for text in texts.values() for row in text.splitlines())
        info = {
            "Hardware": hardware_of(parts["model"]),
            "Kernel": parts["kernel"].strip(),
            "nftables": parts["nft"].strip().removeprefix("nftables ") or "not installed",
            "iptables": f"{rules} rules, an import takes them into the files" if rules and not state.facts["text"] else "",
            "Network set by": LABELS[state.facts["net"]["manager"]],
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
        settle = self.settle_s

        # What makes the change of the interfaces needs a moment after it too
        if plan.net and settle:
            settle += NET_SETTLE_S

        values = {"SUM": self.sum, "NETSUM": self.netsum, "NETDO": "", "NETBACK": "", "NETWAIT": "", "UNDO": str(self.undo_s), "SETTLE": str(settle), "TEXT": plan.text, "COMMON_TEXT": COMMON, "RUN_TEXT": RUN}

        if plan.net:
            # Without a change of the kernel there is still what a save writes
            values.update({"NETDO": plan.net.do or ":", "NETBACK": plan.net.back or ":", "NETWAIT": wait_script(plan.net, self.manager)})

        if "started" not in self.parts("".join(f"{name}={shlex.quote(value)}\n" for name, value in values.items()) + START):
            raise SwitchError("the changes were not started")

        self.trying = True
        say(f"made, looking if it is still reached (if not, it undoes them after {self.undo_s} seconds)")
        self.wait(settle + self.undo_s)

    @staticmethod
    def files(plan, state):
        """Return the files that a deploy of the plan and a save change."""
        net = state.facts["net"]
        tunnels = net["wireguard"]
        waiting = plan.net.waiting if plan.net else {**net["waiting"], **{path_of(name): text for name, text in tunnels["waiting"].items()}}
        there = {**net["files"], **{path_of(name): text for name, text in tunnels["conf"].items()}}
        found = []

        for path, text in sorted(waiting.items()):
            clean = tunnel_file if path.startswith("/etc/wireguard/") else without_secrets
            found.append(File(path, clean(there.get(path)), clean(text)))

        return found + [File("/etc/netconfig.d/firewall.nft", state.facts["kept"] or None, plan.text or None)]

    def save(self):
        """Keep the firewall over a restart."""
        values = {"BOOT": BOOT, "OPENRC": OPENRC, "SYSTEMD": SYSTEMD}
        self.parts("".join(f"{name}={shlex.quote(value)}\n" for name, value in values.items()) + SAVE)

    def backup(self):
        """Return all of nftables, also of others, and the files of the network."""
        parts = self.parts(BACKUP)

        if "end" not in parts:
            raise SwitchError("the answer is not complete")

        text = f"# nftables of {self.switch.name}, load it with nft -f after a flush ruleset\n{parts['ruleset']}\n"

        # As comments, so that nft takes the file all the same
        for name, its in parts.items():
            if name.startswith("file "):
                text += "".join(f"#| {row}".rstrip() + "\n" for row in ["", f"==== {name[5:]}", *(its if name.startswith("file /etc/wireguard/") else without_secrets(its)).splitlines()])

        return text.encode("utf-8")


DRIVER = Linux
