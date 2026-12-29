"""What has to change on a switch so that it is as the files say."""

import dataclasses

from .model import TAGGED, UNTAGGED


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


@dataclasses.dataclass
class Plan:
    """The changes of one switch, in the order they are made."""

    steps: list = dataclasses.field(default_factory=list)
    warnings: list = dataclasses.field(default_factory=list)
    errors: list = dataclasses.field(default_factory=list)
    missing: int = 0


def wanted_mark(port, vid):
    """Return how a port of the files is a member of a VLAN, None for not."""
    if port.vid == vid:
        return UNTAGGED

    if port.use == "trunk" and vid != 1:
        return TAGGED

    return None


def port_list(ports):
    """Return port numbers as short text: 1-3,9."""
    parts = []

    for port in sorted(ports):
        if parts and parts[-1][1] == port - 1:
            parts[-1][1] = port
        else:
            parts.append([port, port])

    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in parts)


def describe(old, new):
    """Return the difference of two member lists in words."""
    words = []

    for mark, word in ((TAGGED, "tagged"), (UNTAGGED, "untagged"), (None, "no member")):
        ports = [port for port in set(old) | set(new) if old.get(port) != new.get(port) and new.get(port) == mark]

        if ports:
            words.append(f"port {port_list(ports)} {word}")

    return ", ".join(words)


def make_plan(switch, config, state, max_vlans):
    """Compare the files with a switch and return the plan."""
    plan = Plan()
    group_vlans = config.vlans_of(switch)
    managed = {}

    if not state.vlan_enabled:
        plan.errors.append("802.1Q VLAN is off on the switch: turn it on there first, that drops its port based VLANs")
        return plan

    for (name, number), port in config.ports.items():
        if name != switch.name or port.use == "-":
            continue

        if number not in state.ports:
            plan.errors.append(f"port {number} is in ports.conf, the switch does not have it")
        elif number in state.lag_ports:
            plan.errors.append(f"port {number} is in a LAG, those are not handled yet: use - for it")
        elif port.vid > 1 and port.vid not in group_vlans:
            plan.errors.append(f"port {number} uses VLAN {port.vid}, which is in no group of the switch")
        else:
            managed[number] = port

    # VLAN 1 is on every switch, also when no group names it
    wanted = sorted(set(group_vlans) | {1})
    first = []
    last = []

    for vid in wanted:
        now = state.vlans.get(vid)
        name = group_vlans[vid].name if vid in group_vlans else ""
        name = name or (now.name if now else "")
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

    plan.steps = first + pvids + last
    extra = sorted(set(state.vlans) - set(wanted))

    if extra:
        plan.warnings.append(f"VLAN {port_list(extra)} is in no group of the switch and stays as it is")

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
        plan.warnings.append(f"port {port_list(lost)} leaves the management VLAN {vid}: do not be connected through it")
