# NetConfig

VLANs of many switches, configured once. VLANs are defined in groups; every
switch of a group gets the VLANs of it. What each port does, and the
descriptions of ports and VLANs, are kept here. Switches connected together
can be shown as one: a virtual stack.

It talks to each switch itself, no controller is needed. Kinds of switches
are plugins; there is one so far, for TP-Link Omada ES switches
(`type=omada-es`), written for the ES210X-M2 with firmware 1.0.1 and 1.0.4.

## Quick start

```sh
doas apk add git python3 py3-cryptography
git clone https://github.com/EvTheFuture/NetConfig.git
cd NetConfig
./netconfig
```

| Key | |
|---|---|
| `a` | add a switch: name, address, its stack and number (`st1/1`), and its login |
| `l` | logins: change or clear the password of a switch, and the master password |
| `I` | take the VLANs and the ports of a switch that is set up already into the files, its VLANs into a group. Only reads the switch |
| `g` | the VLAN groups of a stack or switch |
| Enter | the ports of a switch or stack (Enter there chooses its VLANs, Space marks several), or the VLANs of a group |
| `r`, `R` | ask the switch how it is configured; every switch |
| `t` | which port is in which VLAN |
| `p` | what would change; changes nothing |
| `u` | the same, then `d` deploys it, or `s` deploys it and saves it on the switch |
| `s` | save on the switch what it runs now |
| `e` | edit the files |
| `?` | every key |

Without the full screen: `netconfig --plan`, `--apply` (with
`--save` to save it on the switch too), `--save`, `--table`,
`--refresh`, `--status`, `--import NAME --group GROUP`, each for the switches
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

The switch does not tell this itself: netconfig compares. A change that was
made and saved on the web page shows `NO` too, until `s` here. Compared are
VLANs, PVIDs, the management VLAN, LAGs, port settings, IGMP snooping,
mirroring, loop prevention and the description of the device, each time the
switch is asked. The address, QoS and the other settings are not.

## Not yet

- LAGs: ports in one are left alone.
- The address and the management VLAN of a new switch, in one go.
- Port speed and state, and a restore of a backup from here.
- Tried on real switches: reading. Changing has run against a stand-in only.

## Another kind of switch

One file in `nclib/drivers/`, or in `~/.config/netconfig/drivers/`. What it
has to have is in `nclib/drivers/__init__.py`.

## Tests

```sh
python3 tests/test_all.py
```
