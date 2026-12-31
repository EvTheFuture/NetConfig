"""What has to change on a switch so that it is as the files say."""

import dataclasses

from .config import number_list
from .model import TAGGED, UNTAGGED, Vlan


@dataclasses.dataclass
class Step:
    """One change: a VLAN with its members, or the PVID of a port."""

    kind: str
    text: str
    vid: int
    name: str = ""
    ports: dict = dataclasses.field(default_factory=dict)
    lags: dict = dataclasses.field(default_factory=dict)
    port: int = 0

    # For OpenWrt: what does it there, and the line of the files it is from
    commands: list = dataclasses.field(default_factory=list)
    about: str = ""


@dataclasses.dataclass
class Plan:
    """The changes of one switch, in the order they are made."""

    steps: list = dataclasses.field(default_factory=list)
    warnings: list = dataclasses.field(default_factory=list)
    errors: list = dataclasses.field(default_factory=list)
    missing: int = 0

    # Which lines of the files are on the device: "own" when netconfig made
    # it there, "there" when it was there before, "card" for a network card,
    # which cannot go
    found: dict = dataclasses.field(default_factory=dict)

    # The errors that are about a line of the files, by its name
    wrong: dict = dataclasses.field(default_factory=dict)

    # The file with the firewall of a Linux host, empty for none
    text: str = ""

    # The change of the interfaces of a Linux host, a NetChange
    net: object = None

    # Tunnels that have to be started again
    restart: list = dataclasses.field(default_factory=list)


def wanted_mark(port, vid):
    """Return how a port of the files is a member of a VLAN, None for not."""
    if vid == port.vid or vid in port.also:
        return UNTAGGED

    if port.use == "trunk" and (vid != 1 if port.tagged is None else vid in port.tagged):
        return TAGGED

    return None


def port_error(number, port, state, group_vlans):
    """Return why the USE of a port cannot be done, or an empty text."""
    if number in state.facts.get("virtual", ()):
        return f"port {number} is a VLAN device, choose the VLANs of the port under it"

    if number not in state.ports:
        return f"port {number} is in ports.conf, the switch does not have it"

    if number in state.lag_ports:
        return f"port {number} is in a LAG, those are not handled yet: use - for it"

    if port.vid > 1 and port.vid not in group_vlans:
        return f"port {number} uses VLAN {port.vid}, which is in no group of the switch"

    missing = set(port.tagged or ()) - set(group_vlans) - {1}

    if missing:
        return f"port {number} has VLAN {number_list(missing)} tagged, in no group of the switch"

    missing = set(port.also) - set(group_vlans) - {1}

    if missing:
        return f"port {number} has VLAN {number_list(missing)} untagged too, in no group of the switch"

    if not port.vid and port.tagged is None and not group_vlans:
        return f"port {number} gets all VLANs tagged, but the switch has no VLANs from a group"

    return ""


def port_now(number, state):
    """Return the VLANs a port is in, with U or T for each."""
    return {vid: vlan.ports[number] for vid, vlan in state.vlans.items() if vlan.ports.get(number)}


def port_after(number, port, state, group_vlans):
    """Return the same for when the changes are made."""
    now = port_now(number, state)

    if not port or port.use == "-":
        return now

    # A VLAN that is in no group stays as it is
    wanted = set(group_vlans) | {1}
    after = {vid: mark for vid, mark in now.items() if vid not in wanted}
    after.update({vid: wanted_mark(port, vid) for vid in wanted if wanted_mark(port, vid)})
    return after


def describe(old, new):
    """Return the difference of two member lists in words."""
    words = []

    for mark, word in ((TAGGED, "tagged"), (UNTAGGED, "untagged"), (None, "no member")):
        ports = [port for port in set(old) | set(new) if old.get(port) != new.get(port) and new.get(port) == mark]

        if ports:
            words.append(f"port {number_list(ports)} {word}")

    return ", ".join(words)


def just_enabled(state):
    """Return how a switch is right after 802.1Q VLAN was turned on.

    All ports are in VLAN 1 then. It is read again before anything else is
    changed, so when this is wrong nothing happens.
    """
    ports = {port: UNTAGGED for port in state.ports}
    return dataclasses.replace(state, vlan_enabled=True, management_vlan=1, pvids=dict.fromkeys(state.ports, 1), vlans={1: Vlan(1, "", ports)})


def make_plan(switch, config, state, max_vlans):
    """Compare the files with a switch and return the plan."""
    plan = Plan()
    group_vlans = config.vlans_of(switch)
    managed = {}

    # VLANs the switch came with: it keeps them, and their names
    builtin = state.facts.get("builtin", ())

    if not state.vlan_enabled:
        # The changes after it are for how the switch is then
        plan.steps = [Step("8021q", "turn on 802.1Q VLAN: this drops the port based and MTU VLANs of the switch", 1)]
        state = just_enabled(state)

    for (name, number), port in config.ports.items():
        if name != switch.name or port.use == "-":
            continue

        wrong = port_error(number, port, state, group_vlans)

        if wrong:
            plan.errors.append(wrong)
        else:
            managed[number] = port

    # VLAN 1 is on every switch, also when no group names it
    wanted = sorted(set(group_vlans) | {1})
    first = []
    last = []

    for vid in wanted:
        now = state.vlans.get(vid)
        name = group_vlans[vid].name if vid in group_vlans else ""
        name = now.name if now and (not name or vid in builtin) else name
        old = dict(now.ports) if now else {}
        new = {port: mark for port, mark in old.items() if port not in managed}

        for number, port in managed.items():
            mark = wanted_mark(port, vid)

            if mark:
                new[number] = mark

        lags = dict(now.lags) if now else {}

        # A port joins its new VLANs before it leaves the old ones, so it is
        # never without one
        between = {**old, **new}

        if now is None:
            plan.missing += 1
            words = describe({}, new) or "no ports"
            first.append(Step("add", f"VLAN {vid} {name}".rstrip() + f": new, {words}", vid, name, new, lags))
        elif name != now.name or between != old:
            words = [f"name {now.name or '-'} to {name or '-'}"] if name != now.name else []
            words += [describe(old, between)] if between != old else []
            first.append(Step("edit", f"VLAN {vid}: " + ", ".join(words), vid, name, between, lags))

        if between != new:
            last.append(Step("edit", f"VLAN {vid}: " + describe(between, new), vid, name, new, lags))

        if vid == state.management_vlan:
            check_management(plan, state, vid, old, new)

    pvids = []

    for number, port in sorted(managed.items()):
        # Without an untagged VLAN the PVID leads nowhere, and stays
        if port.vid and state.pvids.get(number) != port.vid:
            pvids.append(Step("pvid", f"port {number}: PVID {state.pvids.get(number)} to {port.vid}", port.vid, port=number))

    plan.steps += first + pvids + last
    extra = sorted(vid for vid, vlan in state.vlans.items() if vid not in wanted and (vid not in builtin or vlan.ports))
    highest = state.facts.get("max_vid", 4094)

    if wanted[-1] > highest:
        plan.errors.append(f"VLAN {number_list([vid for vid in wanted if vid > highest])}: the switch takes ids up to {highest}")

    if extra:
        plan.warnings.append(f"VLAN {number_list(extra)} is in no group of the switch and stays as it is")

    if len(set(state.vlans) | set(wanted)) > max_vlans:
        plan.errors.append(f"{len(set(state.vlans) | set(wanted))} VLANs, the switch takes {max_vlans} at most")

    if plan.missing and not any(port.use == "trunk" for port in managed.values()):
        plan.warnings.append("no trunk port in ports.conf: new VLANs get no way to the other switches")

    return plan


def check_management(plan, state, vid, old, new):
    """Look at who still reaches the switch after the change."""
    # A port that is its own LAN side keeps the way in, others may not
    lost = [port for port in old if port not in new]
    linked = [port for port in new if state.links.get(port)]

    if any(state.links.get(port) for port in old) and not linked:
        plan.errors.append(f"no port with a link would be left in the management VLAN {vid}: the switch could not be reached")
    elif lost:
        plan.warnings.append(f"port {number_list(lost)} leaves the management VLAN {vid}: do not be connected through it")
