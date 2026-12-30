# NetConfig

Switches, routers and access points, configured from one place. VLANs are
defined once, in groups; every device of a group gets the VLANs of it. What
each port does, and the descriptions of ports and VLANs, are kept here.
Switches connected together can be shown as one: a virtual stack.

It talks to each device itself, no controller is needed. Kinds of devices are
plugins:

| | |
|---|---|
| `type=omada-es` | TP-Link Omada ES switches, written for the ES210X-M2 with firmware 1.0.1 and 1.0.4: VLANs and ports |
| `type=openwrt` | [OpenWrt](#openwrt), written for 25.12: VLANs of the bridge, networks and DHCP, WiFi, WireGuard, the firewall |

## Quick start

```sh
doas apk add git python3 py3-cryptography openssh-client
git clone https://github.com/EvTheFuture/NetConfig.git
cd NetConfig
./netconfig
```

| Key | |
|---|---|
| `a` | add a switch: name, address, its stack and number (`st1/1`), and its login |
| `i` | [about a switch](#about-a-device): where it is, its model, firmware and addresses; `l` there sets the location |
| `w` | the [way to a switch](#the-way-to-a-device): through jump hosts, and other addresses for when the usual one does not answer |
| `l` | logins: change or clear the password of a switch, and the master password |
| `I` | take the VLANs and the ports of a switch that is set up already into the files, its VLANs into a group; of an OpenWrt device all the rest too. Only reads it |
| `g` | the VLAN groups of a stack or switch, marked in a list; a new one can be made there |
| Enter | the ports of a switch or stack (Enter there chooses its VLANs, Space marks several), the VLANs of a group, or the pages of an OpenWrt device |
| `r`, `R` | ask the switch how it is configured; every switch |
| `t` | which port is in which VLAN |
| `p` | what would change; changes nothing |
| `u` | the same, then `d` deploys it, or `s` deploys it and saves it on the switch |
| `s` | save on the switch what it runs now |
| `e` | edit the files |
| `?` | every key |

Where the likely values are known they are in a list. With `[ ]` in front Space
marks more than one. Anything else can still be typed, in the last row.

Without the full screen: `netconfig --plan`, `--apply` (with
`--save` to save it on the switch too), `--save`, `--table`,
`--refresh`, `--status`, `--info`, `--import NAME --group GROUP`, each for the switches
or stacks named, or for all.

## The files

In `~/.config/netconfig/`, made to be edited by hand:

```
# switches.conf
sw1          10.0.0.1           stack=st1/1 groups=home user=admin
sw2          10.0.0.2           stack=st1/2

# vlans.conf
[home]
30      clients     Computers and phones
40      iot         Things that should not reach the others

# ports.conf
sw1/9         tagged       Cable to sw2
sw1/1         access=30    Desk
```

The members of a stack share their groups.

| USE of a port | |
|---|---|
| `tagged` | every VLAN of the groups tagged, none untagged |
| `tagged=20,30-33` | only these VLANs tagged |
| `tagged=20,30-33/untagged=40` | the same, and VLAN 40 untagged |
| `trunk` | every VLAN tagged, and VLAN 1 untagged |
| `trunk=VID` | every VLAN tagged, but VID untagged |
| `access=VID` | only this VLAN, untagged |
| `-`, or no line | the port is left as it is |

In the full screen Enter on a port lets you choose this from a list, for all
marked ports at once. A port in yellow is not like that on the switch yet: it
shows what it has now and what it gets, and `u` deploys it.

Several netconfigs, and an editor, can be used at the same time. What another
one changed shows within a second, a change that was begun with older files is
refused instead of overwriting them, and only one of them is at a switch at a
time.

## About a device

`i` shows what a device told the last time it was asked: model, firmware, MAC
address, addresses, for an Omada switch the serial number, for OpenWrt how long
it runs. For a stack or marked switches all of them are shown.

`l` there sets the location, places in use already are in a list. It is kept
here only, nothing goes to the device, and the overview gets a column for it.
In `switches.conf`:

```
sw1          10.0.0.1           stack=st1/1 location="Attic, rack 2"
```

## The way to a device

As in the hosts file of AutoUpdate, for every kind of device. `w` in the
overview sets it, jump hosts are chosen from a list there; or in
`switches.conf`:

```
sw1    10.0.0.1    via=root@gw.example.org
ap1    10.0.20.5   type=openwrt wait=1 alt=10.9.0.5 alt-wait=2 alt=10.0.20.5 alt-via=root@10.9.0.1
deep   10.20.0.5   via=root@gw.example.org,admin@10.10.0.1:2222
```

| | |
|---|---|
| `via=[USER@]JUMP[:PORT]` | through this ssh jump host; several with commas, in the order they are passed |
| `wait=S` | seconds to connect before the next way is tried, 5 when not given |
| `alt=ADDRESS[:PORT]` | another way, tried when the usual one does not answer. Each further `alt=` starts one more |
| `alt-via=`, `alt-wait=` | the same for that way. `alt-via=` without `alt=` goes to the usual address |

- The way that worked last is tried first the next time, the notes in the
  overview name it when it is not the usual one. `--route primary`, `--route
  alt`, `--route alt2` take that one alone.
- The web page of an Omada switch goes through the jump host too. The switch
  then sees the address of the jump host, which has to be one that may manage
  it.
- A jump host needs an ssh key that fits (nothing asks for its password), and
  has to allow forwarding (`AllowTcpForwarding yes`; Alpine has no there).
- The ssh host key of a device with a jump host or more than one way is kept
  under its name, as the same address can be another device elsewhere.
- The user is that of `user=` on every way, and the port that of the usual
  address unless `alt=` has its own.

## OpenWrt

Reached over ssh as root (`user=` for another one), with a key when one fits,
else with a password. What is in `~/.ssh/config` counts too. A
host key that is new is taken, one that changed is refused. Nothing is
installed there.

`a` adds a device, then `I` takes what it has into the files. Start with that:
it changes nothing, and `p` shows nothing to change afterwards. Enter opens
its pages. There `a` adds, Enter changes, `D` removes, and what is marked `not
here` is on the device only: netconfig leaves that alone until you press Enter
on it.

The files can be edited by hand as well; each one starts with all that a line
can have:

```
# ports.conf: the ports have names
gw/lan1       tagged              Cable to sw1
ap1/eth0      tagged              Cable to sw1

# networks.conf
gw/guest      vlan=30 address=10.0.30.1/24 dhcp=100-249 lease=12h   Guests

# wifi.conf: one line for the same network on many access points
guest         ssid="Our guests" vlan=30 security=wpa2+wpa3 on=gw,ap1 isolate=yes
ap1/5g        channel=36 width=80 country=SE

# wireguard.conf: the devices of a tunnel are peers of each other
vpn/gw        address=10.0.99.1/24 port=51820 endpoint=vpn.example.org routes=10.0.20.0/24
vpn/office    address=10.0.99.2/24 routes=10.0.50.0/24 keepalive=25
vpn/phone     address=10.0.99.10/32 key=PUBLICKEY via=gw

# firewall.conf: the rules are in the order of the file
gw/zone/guest        networks=guest input=reject output=accept forward=reject
gw/forward/guest-wan from=guest to=wan
gw/rule/guest-dns    do=accept from=guest to=router port=53
gw/redirect/web      from=wan proto=tcp port=443 to=lan host=10.0.20.5
```

- **VLANs** are those of the bridge (`bridge-vlan`). When it had none, every
  port needs its VLANs in the same change, and a network on the bridge itself
  a VLAN: until then nothing is done. A built in switch of the older kind
  (swconfig) is not set up from here; VLANs that it does not pass are named.
- **WiFi**: an SSID on a VLAN needs no network on an access point, one without
  an address is made for it. Its password is asked for when it is new, `P`
  changes it. Passwords are with the saved logins, encrypted, never in the
  files.
- **WireGuard**: the key of a device is made there and never leaves it. The
  others can only know the new key afterwards, so a new tunnel between two
  devices takes a second `u`. For a phone the key is made here, `c` shows its
  file, and a QR code with `apk add libqrencode-tools`. The port has to be
  opened in the firewall, a note says so when it is not.
- **What goes**: what netconfig made goes when its line goes. What was there
  before stays, unless its line says `remove=yes` (`D` asks). Sections that
  netconfig made are listed on the device in `/etc/config/netconfig`.

### A change, and the way back

All changes of a device are made at once, on a copy of its settings in memory
that is mounted over `/etc/config`:

1. The settings are read again, and backed up as the web page does it
   (`sysupgrade -b`).
2. The changes are made and loaded. With a firewall that would not load, all
   is taken back at once.
3. netconfig connects again and looks if all is as it should be. When it does
   not get there within two minutes, or something is missing, **the device
   takes the change back by itself**.

Without saving, the flash still has the old settings: a restart goes back to
them. `s` writes the copy to the flash. Until then LuCI and `uci` work on the
copy too, so **what you change there is lost with a restart as well**, and an
upgrade should wait. SAVED is always known: it is compared on the device.

## Saved logins

The first time a switch is asked you choose a master password. Logins that
worked are saved in `logins.enc`, next to the files above, and the master
password is asked for once each time netconfig needs them. Leave it empty to
go on without: then a password is kept in memory only.

- The file is encrypted with AES-256-GCM, the key is made from the master
  password with scrypt. The master password is not saved anywhere: when it is
  forgotten, clear it and type the logins again.
- The key `l` changes and clears the password of a switch and the master
  password. Clearing the master password removes all saved logins, as nothing
  could open them any more. The passwords on the switches stay as they are.
- The same without the full screen: `netconfig --forget NAME`, `--master` to
  change the master password, `--clear-master`.
- Every switch has its own login: a password is asked for with the name of the
  switch and never tried on another one.
- An ES switch locks after 5 wrong logins; how many are left is shown.
- A login that a switch does not take is tried once, as switches lock out. The
  next time it is asked for, and the new one is saved when it works.
- Without `py3-cryptography` everything else works, but no login is saved.

## What happens in a change

1. The switch is asked again. When it is not as it was in the list you said
   yes to, nothing is done.
2. Its settings and its own backup file go to
   `~/.local/state/netconfig/backup/`. No backup, no change.
3. The changes, one at a time; the first one is looked at before the others.
   A port joins its new VLANs before it leaves the old ones.
4. The switch is asked once more, whether all is as it should be. Only then
   the settings are saved on it, and only when you chose deploy and save. With
   several switches, the first that fails stops the rest.

A VLAN on a switch that is in none of its groups is named and left alone:
nothing is ever deleted. A change that would leave no port with a link in the
management VLAN is refused.

The backups have the passwords and keys of the switch in them and are not
encrypted. Only your user can read them.

## Saved or not

A switch runs a change at once, and starts with it only when it is saved.
Deploying does not save unless you choose it. SAVED in the overview shows
where that is still to do, also after a change on the web page of the switch:

| SAVED | |
|---|---|
| `yes` | it runs what it was last saved with from here |
| `NO` | it runs something else; the notes say what is different |
| `?` | it was never saved from here, so it is not known |

An Omada switch does not tell this itself: netconfig compares. A change that was
made and saved on the web page shows `NO` too, until `s` here. Compared are
VLANs, PVIDs, the management VLAN, LAGs, port settings, IGMP snooping,
mirroring, loop prevention and the description of the device, each time the
switch is asked. The address, QoS and the other settings are not.

## Not yet

- LAGs: ports in one are left alone.
- The address and the management VLAN of a new switch, in one go.
- Port speed and state, and a restore of a backup from here.
- On OpenWrt: fixed addresses for clients, preshared keys of WireGuard (one
  that is there stays), WiFi with a RADIUS server or as a client, PPPoE, the
  VLANs of swconfig. All of that is left alone.
- Tried on real switches: reading. Changing has run against a stand-in only.
- OpenWrt has run against a stand-in, and against the settings, the firewall
  and the ssh server of a 25.12 image. Not on a real device, so not with real
  radios, ports or tunnels.

## Another kind of switch

One file in `nclib/drivers/`, or in `~/.config/netconfig/drivers/`. What it
has to have is in `nclib/drivers/__init__.py`.

## Tests

```sh
python3 tests/test_all.py
python3 tests/test_openwrt.py
python3 tests/test_lists.py
python3 tests/test_routes.py
python3 tests/test_shared.py
```
