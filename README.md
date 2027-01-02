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
| `type=netgear-gs` | [Netgear GS108Tv2 and GS110TP](#netgear-gs108tv2), firmware 5.4: VLANs and ports |
| `type=openwrt` | [OpenWrt](#openwrt), written for 25.12: VLANs of the bridge, networks and DHCP, WiFi, WireGuard, [the firewall](#the-firewall) |
| `type=linux` | [any Linux host](#linux-hosts): its interfaces, VLANs, bridges and [WireGuard](#wireguard), and [the firewall](#the-firewall) |

## Quick start

```sh
doas apk add git python3 py3-cryptography openssh-client
git clone https://github.com/EvTheFuture/NetConfig.git
cd NetConfig
./netconfig
```

| Key | |
|---|---|
| `a` | [add a device](#adding-a-device): name, address, its stack and number (`st1/1`), and its login. What kind it is netconfig finds out |
| `D` | [copy a device](#a-copy-of-a-device) to a new one, with another name and address, in the files |
| `i` | [about a device](#about-a-device): where it is, its model, firmware and addresses; `l` there sets the location, `p` the position on the [map](#the-map) |
| `w` | the [way to a device](#the-way-to-a-device): through jump hosts, and other addresses for when the usual one does not answer |
| `l` | logins: change or clear the password of a device, and the master password |
| `I` | take the VLANs and the ports of a device that is set up already into the files, its VLANs into a group; of an OpenWrt device all the rest too. Only reads it |
| `C` | [copy](#from-one-switch-to-another): give the switch the VLANs and ports of another one, in the files |
| `g` | the VLAN groups of a stack or device, marked in a list; a new one can be made there |
| `o` | the [folder](#folders) of the device, the stack, the VLAN group or the marked devices; on a folder: move it into another one |
| `O` | the [folders](#arranging-folders): make new ones, rename, move, merge and remove them |
| `N` | [another name](#another-name) for the device, or on the row of a stack or a folder for that; kept here only |
| Enter | the ports of a device or stack (Enter there chooses its VLANs, Space marks several), the VLANs of a group, or the pages of an OpenWrt device; on a folder: fold or open it |
| `r`, `R` | ask the device how it is configured; every device. It goes on [in the background](#tasks-in-the-background), the line at the bottom shows what it is asked for and for how long, `Esc` stops it. |
| `v` | the [tasks](#tasks-in-the-background): what goes on in the background, and how it ended |
| `b`, `B` | the [backups](#backups) of a device: make, compare, restore, export; a backup of every device now |
| `t` | the [grid](#the-grid): which port is in which VLAN, and change it |
| `p` | what would change; changes nothing |
| `f` | the [files](#the-new-files) that a deploy and a save would write on an OpenWrt device or Linux host, and what is different in them; changes nothing |
| `u` | the same as `p`, then `d` deploys it, or `S` deploys it and saves it on the device |
| `S` | save on the device what it runs now |
| `s` | a [shell](#a-shell) on the OpenWrt device or Linux host |
| `e` | edit the files |
| `?` | every key |

Where the likely values are known they are in a list. With `[ ]` in front Space
marks more than one. Anything else can still be typed, in the last row.

When something that you did does not work, a box with a red frame says why, and
Enter or Esc closes it. An error in the background does not get in the way: it is
a red bar at the bottom.

Without the full screen: `netconfig --plan`, `--diff`, `--files`, `--apply` (with
`--save` to save it on the device too), `--save`, `--table`,
`--refresh`, `--status`, `--info`, `--backup`, `--backups`, `--import NAME --group GROUP`,
each for the devices, stacks or [folders](#folders) named, or for all. For one backup:
`--compare`, `--restore`, `--export`.

## Tasks in the background

What takes its time at a device is a task: asking it, a deploy, a save, a move,
a backup, a restore, an import. A box shows how far it is. `b` leaves it alone:
it goes on in the background, and the line above the keys on every page has its
progress and its time. `r` and `R` go there at once.

- `v` on any page lists the tasks since the start, also those that are over.
  Enter opens one: what it did, or the changes that it found, to deploy them
  from there. `x` stops one.
- Tasks for different devices go on side by side. One for a device that is
  busy waits for its turn, in the order they were started.
- What only asks can be stopped at any time, and so can what still waits. A
  change at a device cannot: nobody would know how the device is then. Of a
  move the looking for the device can be stopped.
- The files can be changed meanwhile. A deploy makes what its list showed; when
  the files or the device are not as they were then, it does nothing.
- When a task needs a password it is asked for on the page you are on. In the
  middle of a box or a text it waits until that is closed.
- `q` during a change asks whether to stay, or to quit as soon as it is over. When
  the terminal is closed the change comes to its end too, and what still waited
  for its turn is not started.

Some things cannot go on in the background, as the next question needs their
result: looking what a new device is, opening the saved logins, changing the
master password, giving a device another name. A box shows what goes on and for
how long. Esc stops the look at a new device, the others come to their end.

The web page has the same: the button at the top, or `v`.

## The new files

`f` shows what a deploy and a save would do to the files of an OpenWrt device or
a Linux host, before anything is done: what goes is red, what is new is green.
`f` again shows the new files as a whole. It is also there in the box with the
changes, after `p` or `u`, and on the web page.

```sh
# What is different
netconfig vm1 --diff
# The new files as a whole
netconfig vm1 --files
```

| | |
|---|---|
| Linux host | `/etc/network/interfaces` and the files it takes in, or those for systemd-networkd or NetworkManager; `/etc/wireguard/*.conf`; the firewall, `/etc/netconfig.d/firewall.nft` |
| OpenWrt | `network`, `wireless`, `dhcp`, `firewall` and `netconfig` in `/etc/config` |

- It is compared with what is saved there. So what was deployed and not saved yet
  is in it too.
- Only files that change are shown.
- Passwords and private keys are not shown. On OpenWrt another password is seen as
  another number. One in the middle of a command, like in an `up` line of the
  interfaces, is not recognised and is shown.
- On OpenWrt the device makes the new files itself, with its own `uci`, from a
  copy in its memory that is removed right after it. What it runs and what it
  has saved stay as they are. Both sides are shown as `uci` writes them, so other
  quotes and spaces are no difference. Comments go with the first change of a file,
  which is told.
- A device with only a web page has no files, and says so: `p` has its changes.

## A shell

`s` opens a shell on the OpenWrt device or the Linux host of the row, in the
terminal that netconfig is in. `exit` or Ctrl-D comes back to the page.

- It goes the same way as all the rest: the user of `user=`, a key of ssh or the
  saved password, through the jump hosts of `via=`, and by another address when
  the usual one does not answer.
- It is the shell of that user. A Linux host with another user than root is not
  made root by it.
- Tasks go on meanwhile. One that needs a password waits until you are back.
- netconfig does not know what you change there: `r` asks the device again.
- A device with only a web page has no shell, and says so.

## Another name

`N` on a device gives it another name (on the page: **Rename**). It goes into
every file that has the name: its ports, WiFi, tunnels, firewall, and `@NAME` in
rules. Its saved login, backups and what was last read or saved go along, so the
master password is asked for when logins are saved. If one of these cannot be
changed, none is. `N` on the row of a stack gives the stack another name.

- The name that the device itself has stays as it is.
- A `via=` stays too: it has a name or an address for ssh, not one of a device.
- A name that still has backups of an earlier device is refused.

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

The members of a stack share their groups. The name of a VLAN group can have
letters of any language and a `/`, like `SE/Älvängen`, but no spaces.

The firewall and the interfaces are in a file for each device:

| | |
|---|---|
| `firewall/gw.conf` | the zones, rules and NAT of `gw`, nothing else |
| `firewall.conf` | the rules that several devices share, in groups like `[servers]` |
| `interfaces/vm1.conf` | the interfaces of the Linux host `vm1` |
| `addresses.conf`, `services.conf`, `times.conf` | the objects, for all devices |

- **Start over with one device**: delete its file, then `I` takes in again what
  the device has. The others, the groups and the objects stay. To keep the old
  one, give it a name that does not end in `.conf`.
- **Files of an earlier version**, with all devices in `firewall.conf` and
  `interfaces.conf`, are split by themselves at the first start. The order of
  the rules and the comments stay, and nothing changes on a device. The file as
  it was is kept as `firewall.conf.before-split`.
- After an update from such a version, restart netconfig and the web page
  everywhere before the next deploy: one that still runs the old version does
  not find the lines any more.

| USE of a port | |
|---|---|
| `tagged` | every VLAN of the groups tagged, none untagged |
| `tagged=20,30-33` | only these VLANs tagged |
| `tagged=20,30-33/untagged=40` | the same, and VLAN 40 untagged |
| `trunk` | every VLAN tagged, and VLAN 1 untagged |
| `trunk=VID` | every VLAN tagged, but VID untagged |
| `access=VID` | only this VLAN, untagged |
| `access=20+30,40` | untagged in VLAN 30 and 40 as well. The first one has the PVID: what comes in goes there. Also with `trunk=` and `/untagged=` |
| `-`, or no line | the port is left as it is |

In the full screen Enter on a port lets you choose this from a list, for all
marked ports at once. A port in yellow is not like that on the device yet: it
shows what it has now and what it gets, and `u` deploys it.

### The grid

`t` shows all ports of a device or stack next to each other, with a line for
each VLAN. Space (a press on the web page) makes a cell `T`, `U` or empty; `t`,
`u` and Del do it at once. Nothing is written until Enter (Set on the page),
then all of it goes into `ports.conf`, and `p` shows the changes and deploys
them.

- **One untagged VLAN**: a new `U` takes the old one of the port off, and that is
  told. When you go on to empty, the old one comes back.
- **Several untagged VLANs**: `a` makes a cell `U` and leaves the other one. On a
  port that has several, `U` adds one more, and `u` on one of them gives it the
  PVID.
- **No VLAN**: a port that would be in none is named, and nothing is set.
- **All VLANs tagged** stays that for as long as all are marked. When one is
  taken off the port has only those marked, and a VLAN that is added to the
  group later is not on it; that is told.
- **Not to be changed** are VLANs in no group of the device, and ports in a
  LAG. A port that is untagged in such a VLAN cannot get another `U`.
- **Changed by somebody else** meanwhile: what you marked on that port is
  dropped, and named.
- What a deploy would refuse, like no port left in the management VLAN, is told
  when it is set.

Several netconfigs, and an editor, can be used at the same time. What another
one changed shows within a second, a change that was begun with older files is
refused instead of overwriting them, and only one of them is at a device at a
time.

## Adding a device

`a` asks for a name and an address, then looks what kind of device is there. It
is asked only when that is not clear, with what was seen and the likely kind
chosen already. On the web page the same happens with the kind *Find out by
itself*.

- **No password is sent** for that. What counts is the first web page, by HTTP
  or HTTPS, how the ssh server introduces itself, and what system it is when an
  ssh key fits.
- An OpenWrt device without LuCI, or a Linux host, that no key fits cannot be
  told for sure. Then you choose.
- Without an answer it can be added all the same, with the kind you choose.
- A device that is only reached by HTTPS gets `https=yes`. When its certificate
  is from nobody this computer trusts, you are asked before it is taken
  (`insecure=yes`).

### A copy of a device

`D` on a device (on the page: **Copy**) makes a new one that is a copy of it.
Its name, address and user are filled in, ready to be changed. Then it shows
what would be written, and a yes writes it. That is in the files only: no device
is asked or changed until `r` or `u`.

- **Copied**: the VLAN groups, folder, location and the way through jump hosts,
  the ports, networks, radios, interfaces and its own firewall. It is added to
  the WiFi networks of the other one.
- **Its own address** becomes the new one everywhere in these lines, and `@NAME`
  of itself the new name. A gateway that does not fit the new address is left
  out.
- **Named, to be looked at**: other addresses that both have now, and the rules
  and names that have the other device as `@NAME`.
- **Not copied**: saved logins and backups, other addresses (`alt=`), the place
  in a stack, and tunnels of WireGuard, where each member needs an address of
  its own.

To copy only the VLANs and ports to a switch that is there already, see
[from one switch to another](#from-one-switch-to-another).

## About a device

`i` shows what a device told the last time it was asked: model, firmware, MAC
address, addresses, for an Omada switch the serial number, for OpenWrt how long
it runs. For a Linux host the model is its distribution and the firmware the
version of that, what hardware it is stands here. For a stack or marked devices all of them are shown.

`l` there sets the location, places in use already are in a list. It is kept
here only, nothing goes to the device, and the overview gets a column for it.
In `switches.conf`:

```
sw1          10.0.0.1           stack=st1/1 location="Attic, rack 2"
```

## Folders

Devices can be grouped in folders, and folders in folders, with as many levels
as you like and any names: country, data center and type, or customer and
building. `o` sets the folder of a device, a stack or all marked ones, a new one
is made by typing it, or [before there is anything for it](#arranging-folders).
In `switches.conf`:

```
sw1          10.0.0.1           stack=st1/1 folder="Sweden/Stockholm/Switches"
fw1          10.0.0.6           type=linux folder="Sweden/Stockholm/Firewalls"
```

- The row of a folder says how many devices are in it, and how many of them have
  a problem or something to look at.
- **Commands on that row are for all in it**, and in the folders below: `r` asks
  them, `p` shows what would change, Space marks them. `u` shows the changes
  and asks before it deploys, as always.
- Enter folds a folder and opens it, Left folds the one that the row is in. What
  is folded stays so the next time.
- `o` on a folder moves it into another one, `N` gives it another name. `a` adds
  a device to it. An empty folder stays until it is removed.
- **VLAN groups** can be in folders too, `o` on the group sets it and `n` on a
  folder makes a new one there. In `vlans.conf` it is on the line of the group:
  `[home] folder="Sweden/Stockholm"`. Which devices get its VLANs is still only
  what `g` says. Groups in no folder are at the end.
- The members of a stack share a folder, one of them has to have it.
- Without the full screen: `netconfig --plan Sweden/Stockholm`. When a device
  has the same name, a `/` at the end is for the folder: `Sweden/`.
- Folders only sort the overview. A device gets nothing from its folder but its
  place on the [map](#the-map), and nothing of it goes to a device.

### Arranging folders

`O` shows all folders with what is in them, to put them in order:

| Key | |
|---|---|
| `n` | a new folder in the one of the row, or at the top on the first row; `A/B/C` makes three levels at once |
| `N` | another name |
| `o` | move the folder, the device or the VLAN group into another folder, or all that Space marked |
| `m` | merge: all that is in it goes into another folder, and it is gone |
| `D` | remove it. What is in it goes to the folder above, no device and no VLAN group is removed |
| `+`, `-` | further down or up among those next to it. Without that they are sorted by name |
| `z` | take the last change back |

**When a folder was misspelled** and the right one is there too, give it the
right name with `N`: netconfig asks whether to make one of the two. Folders in
them with the same name become one as well.

On the web page the name of a device, a stack, a VLAN group or a folder can be
dragged onto a folder, with all devices that are picked. **New folder** is above
the list, **More** on a folder has the rest, and the message after a change has
Undo for some seconds, `z` does the same.

Folders that are empty or have an order of their own are in `folders.conf`, where
their [positions](#the-map) are too:

```
Sweden                  order=1
Norway/Oslo
```

## The way to a device

For every kind of device. `w` in the overview sets it, jump hosts are chosen from a list there; or in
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

# firewall/gw.conf: the rules of gw, in the order of the file
zone/guest           networks=guest input=reject output=accept forward=reject
forward/guest-wan    from=guest to=wan
rule/guest-dns       do=accept from=guest to=router port=53
redirect/web         from=wan proto=tcp port=443 to=lan host=10.0.20.5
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
  devices takes a second `u`. The port has to be opened in the firewall, a note
  says so when it is not.
- **A phone in the tunnel**: its key is made here. `c` on its line (Show the file
  on the page) shows a QR code to scan with the WireGuard app, and the same as a
  file for a computer. The code has the private key of the phone in it, so mind
  who else sees the screen. In a terminal it needs about 40 lines and a dark
  background.
- **What goes**: what netconfig made goes when its line goes. What was there
  before stays, unless its line says `remove=yes` (`D` asks). Sections that
  netconfig made are listed on the device in `/etc/config/netconfig`.

## The firewall

The same lines are for OpenWrt and for Linux hosts:

```
# addresses.conf: names, used as @NAME. The name of a device is one too
admins        is=10.0.20.5,10.0.99.0/24
web           is=10.0.20.10

# firewall/gw.conf
zone/lan             networks=lan input=accept output=accept forward=accept
zone/wan             networks=wan input=drop output=accept forward=drop masq=yes mss=yes
rule/ssh             do=accept from=lan to=router proto=tcp port=22 src=@admins
redirect/web         from=wan proto=tcp port=443 to=lan host=@web
nat/office           do=keep to=wan dst=10.0.50.0/24
nat/mail             do=snat to=wan src=10.0.20.25 address=198.51.100.25
mark/vpn             set=0x10/0xff from=lan src=10.0.20.40

# firewall/vm1.conf
zone/lan             interfaces=eth0,wg* input=reject output=accept forward=reject

# addresses.conf: a name may have other names in it
staff         is=@admins,10.0.30.0/24

# services.conf: protocol and port, for service=@NAME
web           is=tcp/80,tcp/443,udp/443
basics        is=@web,udp/53,icmp/echo-request

# times.conf: days and hours, for time=@NAME
worktime      is=mon-fri/08:00-17:00
schoolnights  is=sun-thu/21:00-06:00

# firewall/gw.conf
rule/kids            do=reject from=kids to=wan service=@web time=@schoolnights
rule/office          do=accept from=guest to=lan service=@basics time=@worktime

# firewall.conf: for several devices
[servers]
rule/web             do=accept from=any to=router proto=tcp port=80,443
rule/ping            do=accept from=any to=router proto=icmp icmp=echo-request
```

### The rules as a table

`Firewall: rules`, `Firewall: NAT` and `Firewall: marks` of a device show its
rules line by line, in the text UI and on the web page:

```
#   Name    From  Source      To      Destination  Service   Action  Time
1   ssh     lan   admins      router  Any          tcp/22    accept  Any
2   kids    kids  Any         wan     Any          web       reject  schoolnights
3x  test    lan   not admins  wan     Any          Any       drop    Any
After the rules ------------------------------------------------------------
    out     lan   Any         wan     Any          Any       accept
    zones   wan   Any         router  Any          Any       drop
```

- **A cell is changed alone**: Enter, or a click. It has objects in it: zones,
  names for addresses, services and times, or plain values. On the web page the
  objects are at the side, to be dragged into a cell; a rule is dragged by its
  number.
- **A new rule** (`a` below the row, `A` above) is switched off until `x`, so
  that nothing half done gets to a device. `c` copies a rule, `+` and `-` move
  it, `!` is all but what is in the cell, `f` has all fields. `?` shows the keys.
- **Objects** are changed in one place for all devices. One with a new name gets
  it in every rule that uses it.
- **After the rules** is what decides when no rule fits: the forwards, the port
  forwards and what the zones say.
- It is another way to look at the files, nothing else: the lines are as
  described here, and OpenWrt gets the same settings, seen in LuCI, as before.

### What the lines say

- **Groups**: the lines under `[servers]` in `firewall.conf` go to every device
  with `fw=servers` in `switches.conf` (`Firewall: groups` in its menu). Its own lines come
  first, and one with the same name takes the place of that of the group.
- **Names** stand for addresses, services or times, and are the same for all
  devices. `service=` takes the place of `proto=`, `port=` and `icmp=`. Without
  a name it works too, like `service=tcp/80,udp/443` or `time=sat-sun`.
- **Order**: the first rule that fits decides. OpenWrt looks at rules for all
  zones before those of one zone; where that would change the result,
  netconfig writes such a rule once for every zone, like `ssh (guest)`.
- **NAT rules** decide which address others see: `masquerade`, `snat` to a
  fixed one, or `keep` for no NAT. They come before `masq=yes` of the zone.
- **Marks** are numbers on packets, for a route (`ip rule fwmark`) or for
  `mark=` of another rule. `0x10/0xff` changes only the bits of `0xff`. Without
  `to=` a mark is set before the way is chosen. All marks that fit are set, the
  last one stays.
- **Zones** have `networks=` of OpenWrt, or `interfaces=`, where a `*` at the
  end is for all that begin like that. A line of a group may have both.
- `forward=` of a zone is for what goes between its own interfaces. To another
  zone only goes what a forward, a rule or a port forward lets through.

On OpenWrt all of it is in the usual settings, so LuCI shows it: rules and
marks under Traffic Rules, NAT rules under NAT Rules. Where OpenWrt takes one
address or port only, a line becomes more than one, like `web (2)`.

### Times

`time=` is for rules, port forwards and marks. Outside of its time a rule is as
if it was not there, so the next one that fits decides. `time=!@worktime` is all
the other time.

- A time over midnight belongs to the day it begins on: `fri/22:00-06:00` ends
  on Saturday morning.
- **It is for new connections.** One that is open goes on when the time is
  over, like a film or a game. On a Linux host `cut=yes` ends those as well, a
  few seconds later. OpenWrt cannot do that in its settings; a note says so.
- **The clock is that of the device**, with its time zone. A note tells when it
  is another one than here, or wrong by more than two minutes. OpenWrt and
  Alpine have UTC until one is set.
- **Summer time**: nftables gets the hours in UTC, once, when the rules are
  loaded. After the clocks change all times are an hour off until they are
  loaded again. netconfig says so when it asks the device (`u` does it on a
  Linux host), a restart does it too. To have it done by itself, once a night:

  ```
  # OpenWrt: System, Scheduled Tasks
  0 4 * * * service system reload; service firewall reload

  # Linux host: crontab of root, after S. It loads what was saved
  0 4 * * * sh /etc/netconfig.d/load
  ```

- A device without a battery for its clock, like most routers, starts with an
  old time until it reaches a time server. Until then a rule with `time=` may
  hold or not.
- LuCI shows the times of rules and marks under Time Restrictions. It does not
  show those of port forwards, but they are in the settings. A rule with more
  than one service or time becomes more than one there, like `kids (2)`.

### Linux hosts

`type=linux`, over ssh as root, or as `user=` with sudo or doas that ask for no
password. Nothing is installed there. The interfaces need `ip`, of iproute2 or
busybox, and the firewall needs nftables. Use one of them, or both: what has no
lines here is left alone.

#### Interfaces and bridges

```
# interfaces/vm1.conf: cards, VLANs on them, and bridges
eth0          address=none                                              The cable
br0           type=bridge ports=eth0 address=10.0.20.7/24 gateway=10.0.20.1
eth0.30       type=vlan parent=eth0 vlan=30 address=none
br30          type=bridge ports=eth0.30 address=none stp=yes            Guests
eth1          address=dhcp mtu=1500
dummy0        type=dummy address=10.0.40.1/24                           No cable, only an address
usb0          address=dhcp start=no                                     Only at times, with ifup
eth2          address=10.0.60.7/24 save=no                              For now, not in the file
wlan0         address=other                                             Wireless, set by iwd
```

`address=` is always there: one or more with the length of the network, `dhcp`
or `none`. A port of a bridge has none, the bridge has it. There are also `dns=`
and, on what `type=` makes, `remove=yes`.

`address=other` leaves an interface to the program that sets it, like iwd or
hostapd. The line is there to see it and to describe it.

`start=` is for hosts with `/etc/network/interfaces`: `no` is an interface that
comes up by hand only, `yes` one that comes up with the host. While one with
`start=no` is not up, or its card is not there, only its stanza in the file is
changed. So there can be several of them for one card, like one with a fixed
address and one with DHCP. `remove=yes` takes such a stanza out of the file.

`save=no`, for the same hosts, is an interface that is set up for now only: a
deploy sets it, and a save leaves the file as it is for that one. Take the line
away when it is over.

`ignore=yes` is for one that netconfig shall leave alone, like the interfaces of
a lab: no deploy, save or import has to do with it, however it is set up. `i` on
its row under Interfaces does that and takes it back, and `i` where `p` shows
the changes has a list to mark several in. On the page it is Ignore. A tunnel of
WireGuard can be ignored too, with all of its peers. The firewall is not about
that: a zone that has the interface in it still holds.

`I` takes the interfaces of a host into the files, `p` should then show
nothing to change. **Do that first.** An interface that runs in another way than
`/etc/network/interfaces` says comes in with `save=no`. Take that away to have
it written there.

What sets the network when a host starts is found out by netconfig, and `i`
shows it. A deploy changes what the host runs, `S` writes it down for the next
start:

| The host has | `S` writes |
|---|---|
| `/etc/network/interfaces`, as Alpine, Debian and Proxmox have it | that file and those it names with `source`. Only the stanzas that have to be different; the rest stays letter by letter |
| systemd-networkd | `/etc/systemd/network/05-netconfig-*` |
| NetworkManager | `/etc/NetworkManager/system-connections/netconfig-*` |
| something else | nothing, `S` refuses: a change is gone after a restart |

- **The host takes a change back by itself** when netconfig does not get there
  again, just like a change of the firewall below. Both are made together and
  taken back together.
- A change that leaves the host without the address netconfig reaches it by is
  refused.
- The first save keeps a file as it was in `/etc/netconfig.d/before`. A file that
  someone else changed after the deploy is not written.
- A bridge, VLAN or dummy made here is removed with its line. Others only with
  `remove=yes`, cards never.
- Commands in the file (`up`, `pre-up`, `post-down`) stay, and so do comments.
  If the setup uses those to load a firewall of its own, that one still runs
  next to the rules made here.
  When such a command still has an address that a change takes away, a warning
  says so: it has to be changed there.
- Of bonds and wireless cards only the address is set here, when they are in
  `/etc/network/interfaces`. Networks and passwords stay with iwd,
  wpa_supplicant or hostapd.
- Left alone: routes other than the gateway, and the interfaces of containers
  and virtual machines (Xen, KVM, LXC, Docker and the like). A bridge keeps the
  ports those have in it, whatever they are called: they come and go with their
  guests, so `ports=` does not have them.
- If the setup uses a bridge that sorts VLANs itself (`bridge-vlan-aware`), the
  rows for that stay in `/etc/network/interfaces`, but nothing here sets them.
- With systemd-networkd and NetworkManager, an interface that is changed here
  gets a file of netconfig instead of the one it had. A warning says so. Of the
  old one only what the line here says still holds.
- With `/etc/network/interfaces`, `dns=` is only written into the file. It holds
  from the next start, and when the host has resolvconf or ifupdown-ng.

#### WireGuard

The same lines as [for OpenWrt](#openwrt), and one tunnel can have both kinds in
it. The host needs `wg` and `wg-quick` (`apk add wireguard-tools`, or
`apt install wireguard-tools`).

```
# wireguard.conf
vpn/vm1       address=10.0.99.1/24 port=51820 endpoint=vpn.example.org interface=wg0
vpn/office    address=10.0.99.2/24 key=PUBLICKEY routes=10.0.50.0/24 keepalive=25 via=vm1
vpn/phone     address=10.0.99.10/24 key=PUBLICKEY via=vm1
```

- `S` writes `/etc/wireguard/NAME.conf`, as wg-quick has it, NAME being that of
  `interface=`. Only the rows that have to be different are written: `PostUp`,
  `Table`, `DNS`, preshared keys and comments stay.
- **Private and preshared keys never leave the host.** netconfig only sees where
  in the file they are.
- A tunnel that is up stays up during a change, and so do its other peers. When
  the change does not work, the host takes all of it back.
- `start=yes` brings it up with the host, `no` leaves that to you, and without it
  that stays as it is. A new one comes up with the host. That is a stanza in
  `/etc/network/interfaces`, or `wg-quick@NAME` of systemd.
- `I` takes the tunnels that are up, and those that something starts. Others in
  `/etc/wireguard` are only counted.
- `noroute=yes` is `Table = off` here, which is for all peers of a tunnel or for
  none.
- With `full=yes` a phone sends everything through the tunnel. The host then has
  to forward it (`net.ipv4.ip_forward`) and needs a NAT rule in its firewall.
  Its file has no DNS server, unlike on OpenWrt.

#### Its firewall

- All rules are in a table of their own, `inet netconfig`. Tables of others,
  like those of Docker or of iptables, stay as they are. They can still drop
  what is let through here; a note names them.
- What goes in and out by an interface in no zone is let through.
  `interfaces=*` is all that no other zone has.
- The table is replaced as a whole or not at all. When netconfig does not get
  to the host again with a new connection, **the host takes the change back by
  itself** after two minutes. Connections that are open stay open.
- `S` saves: `/etc/netconfig.d/firewall.nft`, and a service `netconfig-fw` that
  loads it when the host starts (OpenRC or systemd). Until then a restart
  leaves the host without these rules.
- Only here: `from=router` for port forwards, marks by `user=` or `cgroup=` of
  the program that sends, `cut=` for rules with a time, `cast=` for packets to
  many hosts, and `state=` for those that belong to no connection.
- `I` takes back what netconfig made there, or the rules of iptables.
- A port forward without `dst=` is for the addresses of the host only. OpenWrt
  takes everything that comes from the zone to that port. And what a zone with
  `forward=drop` sends to another zone is dropped here, on OpenWrt refused.

#### Taking over a firewall of iptables

`I` (Import) on a host that has no lines of a firewall yet takes the rules that
iptables has loaded, of IPv4 and IPv6. It asks `iptables-save`, so it does not
matter which script made them. The host is not changed.

- Each name of an interface in the rules becomes a zone, `eth+` as `eth*`, and
  the zone `other` has the rest. Chains are followed, and rules that differ in
  one thing only, like the interface, become one line.
- The import tells what it could not say in the files, rule by rule, and what
  is good to know, like IPv6 that nobody looked at. Read that before a deploy.
- What the host does is never guessed. If `ip6tables-save` gives no answer, or
  nothing is set in ip6tables, all IPv6 is stopped by the rules that are made,
  and the import says so. Without
  an answer for IPv4 nothing is taken.
- Not taken: matches like `set`, `recent` or `iprange`, `REDIRECT`, `CONNMARK`,
  tables of nftables that iptables did not make, and the chains that Docker,
  libvirt, fail2ban and such keep themselves. What the last ones let through
  needs a rule in the files too, for netconfig looks at it as well.
- Comments of a script are not known to iptables, only those with
  `-m comment`.

After that:

1. `p` shows the lines, `u` loads them next to the rules of iptables. A packet
   has to pass both, so nothing opens that was closed.
2. When all works, `S` saves them.
3. Take the rules out of the script that loads them, and out of iptables. If
   the script also sets routes, `ip rule` or other things, those have to stay in
   it: netconfig has no words for them.

```sh
#!/bin/sh
# Let all through in iptables, and remove its rules. Those of netconfig stay

for tool in iptables ip6tables; do
    # The chains of Docker, libvirt and fail2ban go too: start those again after it
    for chain in INPUT FORWARD OUTPUT; do
        $tool -P $chain ACCEPT
    done

    for table in filter nat mangle; do
        $tool -t $table -F
        $tool -t $table -X
    done
done
```

## A change on OpenWrt, and the way back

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
them. `S` writes the copy to the flash. Until then LuCI and `uci` work on the
copy too, so **what you change there is lost with a restart as well**, and an
upgrade should wait. SAVED is always known: it is compared on the device.

## Saved logins

The first time a device is asked you choose a master password. Logins that
worked are saved in `logins.enc`, next to the files above, and the master
password is asked for once each time netconfig is started. Leave it empty when
you choose it to do without: then a password is kept in memory only.

Once there are saved logins they have to be opened. A wrong master password is
asked for again, and when it is left empty, what needed it stops and nothing is
changed. The passwords of the devices are not asked for instead.

- The file is encrypted with AES-256-GCM, the key is made from the master
  password with scrypt. The master password is not saved anywhere: when it is
  forgotten, clear it and type the logins again.
- The key `l` changes and clears the password of a device and the master
  password. Clearing the master password removes all saved logins, as nothing
  could open them any more; the [backups](#backups) stay. The passwords on the devices stay as they are.
- The same without the full screen: `netconfig --forget NAME`, `--master` to
  change the master password, `--clear-master`.
- Every device has its own login: a password is asked for with the name of the
  device and never tried on another one.
- An ES switch locks after 5 wrong logins; how many are left is shown.
- A login that a device does not take is tried once, as devices lock out. The
  next time it is asked for, and the new one is saved when it works.
- Without `py3-cryptography` everything else works, but no login is saved.

## Backups

One is made before every deploy and every restore, and whenever you want: `b`
shows those of the device, of the marked ones, or on a VLAN group those of all.
There `b` makes one, and Enter tells what can be done with the row:

| | | Without the full screen |
|---|---|---|
| `b` | make a backup now (`B` in the overview: of every device) | `--backup [NAME...]` |
| | list them | `--backups [NAME...]` |
| `c` | what is different: between two, or with the device as it is now. Passwords and keys are not shown, only that they are others | `--compare BACKUP [BACKUP]` |
| `r` | give it back to the device | `--restore BACKUP` |
| `x` | write the file that the web page of the device takes, **not encrypted** | `--export BACKUP [--to PATH]` |
| `D` | delete it | |
| `E` | encrypt all that are not yet | `--encrypt-backups` |

BACKUP is the name in the list; the name of a device is its newest one.

- **Kept** are the last 20 of each device, in `~/.local/state/netconfig/backup/`.
  Older ones are deleted when a new one is made.
- **Encrypted** with the master password, like the logins. Each file opens with
  that password alone, also on another computer or without `logins.enc`. What
  and when it is of can be seen without it.
- **Without a master password** they are not encrypted, only your user can read
  them, and the list says so. The same goes for those of older versions of
  netconfig. They stay like that until you press `E`.
- **Changing the master password** encrypts the backups again with the new one.
- **Clearing it** leaves them as they are: they still open, with the password
  that was in use then. When it is forgotten nobody can open them, so export
  what you need before.

### A restore

The device gets **all** its settings of that time back and restarts, like on
its web page. Its address and its passwords are those of that time too.

1. A backup of how it is now is made. No backup, no restore.
2. The device gets the file. On OpenWrt changes that were not saved go, as the
   file goes to the flash; files that are in no backup stay.
3. netconfig waits for the restart, asks the device, and names what is not as
   in the backup.

Unlike a deploy nothing takes it back by itself, so think of how to reach the
device when its address was another one. A backup of another model is refused.
The files of netconfig stay as they are: `p` shows what is different then, `u`
would deploy it again.

An Omada switch probably puts in its file what it has **saved**, not what it
runs. What was not saved is named with the backup, as far as it is known.

## From one switch to another

To replace a switch, also by one of another kind:

1. `a` adds the old and the new one, `r` asks the new one.
2. `I` on the old one takes its VLANs into a group and its ports into the files.
3. `C` on the new one, and choose the old one. It shows what goes into the files:
   the VLANs, and the same use for the port with the same number. A VLAN is known
   by its id: one that the new switch has already keeps the name it has there.
   When the names differ or do not fit, the missing ones go into a group that
   only the new switch has, with a shorter name where that is needed. A port that
   it does not have is told there. With ports that are untagged in several VLANs
   it asks: only in that of the PVID, or in all of them with the same PVID. A port that takes tagged frames only ("VLAN Only" on a
   Netgear) gets no untagged VLAN. What is left out is shown.
   Other ports of the new one stay as they are.
4. Change what has to be different: Enter on the switch, or `t`, for the ports;
   `e` for the names of the VLANs.
5. `u` on the new one shows the changes and deploys them.

Nothing is changed on the old one. A port of it that is as from the factory is
`access=1` on the new one. LAGs, port speeds and the address are not copied.

## Netgear GS108Tv2

In `switches.conf` it has `type=netgear-gs`. Groups, stacks, the grid, deploying
and saving are as for the other switches.

- It has no user, only a password. The password goes over the network as it is,
  like from a browser: use a [jump host](#the-way-to-a-device) where others can
  listen.
- It takes 64 VLANs, with ids up to 4093.
- VLAN 1, 2 and 3 are there from the factory (Default, Voice VLAN, Auto-Video)
  and keep their names, whatever the group calls them. A space in a name is shown
  as `_`.
- A backup is the text file of its web page. When it gives none, the backup has
  only what netconfig reads: VLANs, PVIDs and port settings. That is told.
  netconfig cannot restore it: export it, and use the web page of the switch.
- When a page is not as netconfig knows it, reading stops and names a file in
  `~/.local/state/netconfig/pages/` with the pages about VLANs, PVIDs and LAGs,
  to look at. There are no passwords or addresses in it.
- It is slow, reading it can take minutes. How long each page took the last time is
  in `~/.local/state/netconfig/pages/NAME-times.txt`.
- Ingress filtering is off on a new one: a port then takes in tagged frames of
  VLANs it is not in. netconfig leaves that as it is, it is under Port PVID
  Configuration on the web page of the switch.

The v3 of the GS108T and the GS108E are other switches, and do not work with it.
What the forms of its pages want was found out by
[Netquor/netgear](https://github.com/Netquor/netgear).

## The web page

The same as the text UI, in a browser: the overview, ports, VLANs and groups,
the pages of OpenWrt devices, changes and deploys, backups, the files as text.
The keys of the text UI work there too, `?` shows them.

```sh
./netconfig-web --add-user NAME
./netconfig-web
```

Then http://127.0.0.1:8481/ in a browser on that computer. Without a
[certificate](#https-and-the-network) it answers that computer only. From
another one, through ssh:

```sh
ssh -L 8481:127.0.0.1:8481 USER@COMPUTER
```

- **Accounts** are the page's own, made on the computer with `--add-user`
  (again for a new password), listed with `--users`, removed with
  `--remove-user`. Everyone with an account may do everything. A login ends
  after 30 minutes without use, and after 12 hours. More than a password for it
  is set up in the page, see [a stronger login](#a-stronger-login).
- **The master password** is not needed to start it. The page asks for it the
  first time a saved login is needed, keeps it in memory for that login to the
  page only, and forgets it at the logout.
- **The account's password is asked for again** before a deploy, a save, a
  restore and what else is hard to take back or shows secrets, and is then good
  for two minutes.
- **The text UI and the page can be used at the same time.** What one writes
  shows in the other within a second or two. A change made on top of files that
  somebody else has just changed is refused, not written over theirs. Only one
  at a time talks to a device, the other waits for it.
- [Tasks](#tasks-in-the-background) go on when the browser is closed, the log (`v`) shows how they went.
- **The columns** of the tables can be resized: drag the line next to a title, or
  double-click it to fit the longest text. `↺` at the right brings the default
  widths back. The browser remembers them, for each table.
- Who did what is in `~/.local/state/netconfig/web-audit.log`.

### The map

**Map**, or `M`, shows the devices on a map of the world, if you like: without a
position nothing is different. The mouse wheel, two fingers or `+` and `-` zoom
from the whole world down to a few metres.

- **A position for a folder** is for all devices in it, and in the folders below:
  Position on its row. A device, or a folder below, may have one of its own, and
  that counts then. In the full screen it is `p` after `i`.
- A position is the name of a city, chosen from a list, or latitude and
  longitude. Or point at it on the map. Devices without one are in a list beside
  the map.
- **A country** lights up under the mouse. A press on it zooms to it, and so does
  its name beside the map, where those with devices are. Any other one is
  found by typing its name.
- **A pin** has the number of devices there and the colour of the worst one.
  Pins that are close to each other are one, a press on it zooms in to them. A
  press on a single one lists its devices, to open, ask or deploy them.
- **Nothing is loaded from elsewhere**, so nobody else learns where your devices
  are. The map is a part of netconfig: coasts, borders, lakes and 7300 cities,
  drawn from lines. It has no streets, and a coast can be some hundred metres
  off.

The positions are in the files, and go nowhere else:

```
# folders.conf
Sweden/Stockholm        position=59.33,18.07

# switches.conf
ap1          10.0.0.5           type=openwrt folder="Sweden/Stockholm" position=59.35,18.1
```

The map is made from [Natural Earth](https://www.naturalearthdata.com/), which is
in the public domain, and shows borders as that does. `tools/make_map.py` makes
it again from newer data.

### A stronger login

Account (`A`) on the page sets up what your own login needs. Everything there
that opens a way in wants the password again.

- **Codes from an app** (TOTP): asked for after the password. The QR code is
  shown there, and the key to type. Each code is good once. The clocks of the
  phone and of this computer have to be right.
- **Passkeys**: a fingerprint, a face or a PIN in place of the password and the
  code. A passkey belongs to the name in the address, so one made at `localhost`
  is not good at `switches.example.org`, and an address that is a number has
  none. It confirms a deploy too, in place of the password.
- **Recovery codes**: ten of them are shown once, with the first of the two
  above. Each is good for one login. When they are gone as well, on the computer:
  `./netconfig-web --reset-login NAME`, and the password alone is enough again.
- **Remember this browser**, a box in the login: the page lets this browser in
  without the password, for 30 days without use and 90 days at most. A deploy
  still asks for the password or a passkey, and the master password is asked
  for in every login. Logging out forgets the browser, Account lists those that
  are remembered, and removing one logs it out at once. A new password with
  `--add-user` forgets all of them.

**A copied cookie is of no use.** At the first visit the browser makes a key
pair, and signs every request with it. Pages cannot read the private half, only
sign with it, and a remembered browser is known by that key and by no cookie. A
signed request is good once, and for a minute. It does not help against a
program on the same computer that copies all files of the browser, or acts in it:
such a copy could look, but not deploy without the password.

Passkeys, remembered browsers and signed requests need `py3-cryptography`.
Without it there are codes, and a login is a cookie as elsewhere. What was set
up is in `~/.config/netconfig/web-strong.json`, readable by its owner only: the
key for the codes is in it as it is, so keep it out of backups others can read.

### HTTPS and the network

With a certificate the page speaks HTTPS, and may listen on the network, for a
phone say. There are two ways to one.

**Made here.** Give every name and address you open the page by:

```sh
./netconfig-web --make-cert switches.example.org 192.0.2.10
./netconfig-web --listen 0.0.0.0
```

Then https://switches.example.org:8481/. Each phone and computer has to trust
its CA once: open `/ca.crt` of the page there, past the warning, and compare the
SHA-256 with what `--make-cert` said (`--cert` says it again), or bring the file
from `./netconfig-web --ca > ca.crt`.

- Android: Settings, search for "CA certificate", install the file.
- iPhone: install the profile in Settings, then switch it on under General,
  About, Certificate Trust Settings.
- Alpine: `doas cp ca.crt /usr/local/share/ca-certificates/netconfig.crt` and
  `doas update-ca-certificates`. Firefox has a list of its own in its settings.

That CA is good for the names given and nothing else, so it cannot be used to
pose as another site. The certificate is good for 13 months and is made anew
by itself while the page runs. Another name later needs `--make-cert` with all
of them, and then a new CA too.

**One you have**, from Let's Encrypt or a CA of your own. As the user the page
runs as, with the whole chain and the key:

```sh
./netconfig-web --install-cert fullchain.pem privkey.pem
```

It is checked and copied to `~/.config/netconfig/web-cert.pem`. The same command
installs a renewed one, a page that runs with HTTPS takes it within half a
minute, without a restart. `-` reads both from the standard input, for when
another user or another computer has them:

```sh
cat fullchain.pem privkey.pem | ssh USER@COMPUTER NetConfig/netconfig-web --install-cert -
```

For certbot on the same computer, as `/etc/letsencrypt/renewal-hooks/deploy/netconfig`
(`chmod 755`), run once by hand with `RENEWED_LINEAGE` set for the first one:

```sh
#!/bin/sh
# Give netconfig-web its renewed certificate
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/switches.example.org ] || exit 0
cat "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" |
    su - USER -c '/home/USER/NetConfig/netconfig-web --install-cert -'
```

- `--cert` shows the names and until when it is good, `--remove-cert` goes back
  to http on this computer only. In its last 14 days the log says so.
- The page answers to the names of the certificate only. http:// on the same
  port leads to https://.
- After 5 failed logins there is a pause of 5 minutes, longer each time, for the
  address they came from and for the user. Where that user has logged in before
  (since the start) the failures of others do not count.
- It is meant for your own network: do not forward the port from the internet,
  use a VPN to get there from outside.

### As a service

With OpenRC, as your own user, not root:

```sh
doas install -m 755 extras/openrc/netconfig-web.initd /etc/init.d/netconfig-web
doas install -m 644 extras/openrc/netconfig-web.confd /etc/conf.d/netconfig-web
doas vi /etc/conf.d/netconfig-web
doas rc-update add netconfig-web default
doas rc-service netconfig-web start
```

`NETCONFIG_WEB_USER` (your user) and `NETCONFIG_WEB_DIR` (where netconfig was
cloned to) have to be set, and `NETCONFIG_WEB_LISTEN="0.0.0.0"` for the network,
with a certificate. A service has no ssh agent, so an ssh key for OpenWrt
devices or jump hosts has to work without one.

## What happens in a change

1. The device is asked again. When it is not as it was in the list you said
   yes to, nothing is done.
2. A [backup](#backups) is made. No backup, no change.
3. The changes, one at a time; the first one is looked at before the others.
   A port joins its new VLANs before it leaves the old ones.
4. The device is asked once more, whether all is as it should be. Only then
   the settings are saved on it, and only when you chose deploy and save. With
   several devices, the first that fails stops the rest.

A VLAN on a device that is in none of its groups is named and left alone:
nothing is ever deleted. A change that would leave no port with a link in the
management VLAN is refused.

## A new switch, and moving one

An Omada switch from the box is at 192.168.0.1 in VLAN 1, with 802.1Q VLAN
turned off. To bring it to 10.0.20.5 in VLAN 20:

1. The computer needs an address of both networks on the interface with the
   cable, once: `doas ip addr add 192.168.0.250/24 dev eth0` and
   `doas ip addr add 10.0.20.250/24 dev eth0`. The cable goes into a port that
   stays in VLAN 1 for now.
2. `a` adds the switch with 192.168.0.1, `g` gives it its VLAN group. In its
   ports, give VLAN 20 to at least one other port: untagged for a computer,
   tagged for the cable to another switch.
3. `u` deploys that. The first change is to turn on 802.1Q VLAN; the port based
   VLANs of the switch are dropped with it. Then it is asked again, and when it
   is not as expected nothing else is done.
4. `m` moves it: the new address like 10.0.20.5/24, the gateway and the VLAN. It
   shows what will happen, with the port for the cable of this computer. When
   the computer lacks an address, the exact command for it is shown and nothing
   is done.
5. Choose move and save. When it says so, move the cable to the port with
   VLAN 20. netconfig waits up to 10 minutes, checks that it is the same switch,
   and only then saves. switches.conf has the new address.

While it goes on every step is shown with its time, also
[in the background](#tasks-in-the-background). Esc stops the looking for the switch
at its new place, nothing else.

The switch has no single setting for both, so it gets the address first and the
VLAN last, and is asked in between. When contact is lost there, it is told where
the switch is; `m` again does the rest.

A computer that reaches the switch through another one, like a virtual machine
through its host, or that gets to the new network over a VPN only, cannot do
anything in between. Then both changes are sent at once, on two connections:
the switch has the whole of both before the first one counts. No cable and no
address of the computer has to change. When the switch is not found at its new
place nothing is saved, and switching its power off and on is the way back. It
may keep the new address then, in the old VLAN; that is not known yet.

Without a full screen:

```sh
netconfig sw3 --move 10.0.20.5/24 --vlan 20 --gateway 10.0.20.1 --save
```

## Saved or not

A device runs a change at once, and starts with it only when it is saved.
Deploying does not save unless you choose it. SAVED in the overview shows
where that is still to do, also after a change on the web page of the switch:

| SAVED | |
|---|---|
| `yes` | it runs what it was last saved with from here |
| `NO` | it runs something else; the notes say what is different |
| `?` | it was never saved from here, so it is not known |

Omada and Netgear switches do not tell this themselves: netconfig compares. A change that was
made and saved on the web page shows `NO` too, until `S` here. Compared are
VLANs, PVIDs, the management VLAN, LAGs, port settings, IGMP snooping,
mirroring, loop prevention and the description of the device, each time the
device is asked. The address, QoS and the other settings are not.

## Not yet

- The web page and its service have not been used with real devices. The map was
  tried in Chromium only, with its size for a phone, but not on a real one.
- LAGs: ports in one are left alone.
- Firewall: taking over rules that others made with nftables itself, and routes
  that use the marks.
- The import from iptables was tried with real packets over IPv4: the same ones
  through the rules of iptables and through what was made of them. IPv6 was not.
- The interfaces of Linux hosts have not been used on a real host. Changing,
  saving and taking back were tried with bridges and addresses on a real kernel,
  in the user land of Alpine 3.25, with systemd-networkd 262 and with
  NetworkManager 1.58. Not tried: VLANs on a real card, an address from a real
  DHCP server, IPv6, the ifupdown of Debian and that of Proxmox, and a restart.
- On Linux hosts: the networks of wireless cards, the ports of bonds, and routes
  other than the gateway and those of WireGuard.
- WireGuard of Linux hosts has not been used on a real host. It was tried with
  the real `wg` and `wg-quick` and real packets, in a host with
  `/etc/network/interfaces`, but with WireGuard as a program instead of the one
  in the kernel. Not tried: `wg-quick@` of a real systemd, a tunnel between
  OpenWrt and a Linux host, and scanning with a real phone. The QR codes were
  read by zbar.
- Dummy interfaces and `start=` have run against a stand-in only.
- The firewall of Linux hosts has not been used on a real host. Its rules were
  tried with real packets against those that OpenWrt 25.12 makes of the same
  lines, over IPv4. Times were tried with real packets here, on OpenWrt only
  that its firewall takes them. The service that loads them at the start was not started
  by a real OpenRC or systemd.
- Turning on 802.1Q VLAN and moving a switch were worked out from the web pages
  of the firmware, and have run against a stand-in only.
- Port speed and state.
- On OpenWrt: fixed addresses for clients, preshared keys of WireGuard (one
  that is there stays), WiFi with a RADIUS server or as a client, PPPoE, the
  VLANs of swconfig. All of that is left alone.
- Tried on real switches: reading, of Omada. Changing has run against a stand-in
  only.
- The Netgear driver has not been used on a real switch, not even for reading. It
  was written after pages of a real GS108Tv2 with firmware 5.4.2.30. Not known
  from there, so least sure: another name for a VLAN, the ports of a LAG, and the
  file for a backup.
- A restore has not been tried on any real device. For Omada switches it was
  worked out from the web pages of the firmware and has run against a stand-in;
  for OpenWrt it has also run with the programs of a 25.12 image, without a
  real restart.
- OpenWrt has run against a stand-in, and against the settings, the firewall
  and the ssh server of a 25.12 image. Not on a real device, so not with real
  radios, ports or tunnels.

## Another kind of device

One file in `nclib/drivers/`, or in `~/.config/netconfig/drivers/`. What it
has to have is in `nclib/drivers/__init__.py`.

## Tests

```sh
python3 tests/test_all.py
python3 tests/test_backups.py
python3 tests/test_busy.py
python3 tests/test_clone.py
python3 tests/test_files.py
python3 tests/test_firewall.py
python3 tests/test_grid.py
python3 tests/test_interfaces.py
python3 tests/test_wireguard.py
python3 tests/test_iptables.py
python3 tests/test_netgear.py
python3 tests/test_openwrt.py
python3 tests/test_lists.py
python3 tests/test_map.py
python3 tests/test_move.py
python3 tests/test_policy.py
python3 tests/test_routes.py
python3 tests/test_shared.py
python3 tests/test_split.py
python3 tests/test_strong.py
python3 tests/test_tasks.py
python3 tests/test_tls.py
python3 tests/test_web.py
```
