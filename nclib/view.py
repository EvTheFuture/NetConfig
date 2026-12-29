"""The rows of the lists and tables, as text with a colour for each row."""

import time

from .model import ConfigError
from .plan import port_list

GOOD = "good"
WARN = "warn"
BAD = "bad"
PLAIN = ""


def age(when):
    """Return how long ago a time was, short."""
    seconds = max(0, int(time.time() - when))

    if seconds < 3600:
        return f"{seconds // 60}m"

    if seconds < 172800:
        return f"{seconds // 3600}h"

    return f"{seconds // 86400}d"


def switch_status(work, name):
    """Return the colour of a switch and the reason in words."""
    if name in work.failed:
        return BAD, work.failed[name]

    if name not in work.states:
        return WARN, "never asked (r asks it)"

    switch = work.config.switches[name]

    if not work.config.groups_of(switch):
        return WARN, "in no VLAN group (g sets it)"

    try:
        plan = work.plan(name)
    except ConfigError as error:
        return BAD, str(error)

    if plan.errors:
        return BAD, plan.errors[0]

    if plan.steps:
        words = f"{len(plan.steps)} changes to make" if len(plan.steps) > 1 else "1 change to make"
        return WARN, words + (f", {plan.missing} VLANs missing" if plan.missing > 1 else ", 1 VLAN missing" if plan.missing else "")

    if plan.warnings:
        return GOOD, "ok, " + plan.warnings[0]

    return GOOD, "ok"


def overview(work):
    """Return the rows (kind, key, text, colour, reason) and the heading."""
    head = f"{'SWITCH':<16} {'ADDRESS':<21} {'MODEL':<14} {'FIRMWARE':<8} {'GROUPS':<14} {'VLANS':>5} {'ASKED':>5}  NOTES"
    rows = []

    for stack, members in work.config.stacks().items():
        alone = members[0].name == stack and len(members) == 1

        if not alone:
            statuses = [switch_status(work, switch.name) for switch in members]
            colour = next((c for c in (BAD, WARN) if c in [status[0] for status in statuses]), GOOD)
            ports = sum(len(work.states[switch.name].ports) for switch in members if switch.name in work.states)
            text = f"{stack:<16} {f'stack of {len(members)}, {ports} ports':<21}"
            rows.append(("stack", stack, text, colour, f"{len(members)} switches shown as one"))

        for switch in members:
            state = work.states.get(switch.name)
            colour, why = switch_status(work, switch.name)
            label = switch.name if alone else f"  {switch.member} {switch.name}"
            cells = [
                f"{label:<16}",
                f"{switch.address:<21}",
                f"{(state.model if state else '-'):<14}",
                f"{(state.firmware.split(' ')[0] if state else '-'):<8}",
                f"{(','.join(work.config.groups_of(switch)) or '-'):<14}",
                f"{(len(state.vlans) if state else '-'):>5}",
                f"{(age(work.asked[switch.name]) if state else '-'):>5}",
            ]
            rows.append(("switch", switch.name, " ".join(cells) + "  " + why, colour, why))

    for group, vlans in work.config.groups.items():
        users = [name for name, switch in work.config.switches.items() if group in work.config.groups_of(switch)]
        text = f"[{group}]".ljust(16) + f" {len(vlans)} VLANs for {', '.join(users) or 'no switch'}"
        rows.append(("group", group, text, PLAIN, "a VLAN group: Enter shows its VLANs"))

    return head, rows


def port_rows(work, stack):
    """Return the ports of a stack as rows, the key is (switch, port)."""
    head = f"{'PORT':<6} {'SWITCH':<10} {'LINK':<9} {'USE':<11} {'PVID':>4}  {'DESCRIPTION':<28} VLANS NOW"
    rows = []

    for switch in work.config.stacks()[stack]:
        state = work.states.get(switch.name)

        if not state:
            rows.append(("none", switch.name, f"{switch.member}/-    {switch.name}: never asked", WARN, "r in the overview asks it"))
            continue

        for port in state.ports:
            line = work.config.ports.get((switch.name, port))
            use = line.text if line else "-"
            untagged = [vid for vid, vlan in state.vlans.items() if vlan.ports.get(port) == "U"]
            tagged = [vid for vid, vlan in state.vlans.items() if vlan.ports.get(port) == "T"]
            now = " ".join(words for words in (f"U {port_list(untagged)}" if untagged else "", f"T {port_list(tagged)}" if tagged else "") if words)
            text = f"{f'{switch.member}/{port}':<6} {switch.name:<10} {state.links.get(port) or '-':<9} {use:<11} {state.pvids.get(port, '-'):>4}  {(line.description if line else ''):<28.28} {now or '-'}"
            why = line.description if line and line.description else f"port {port} of {switch.name}"
            rows.append(("port", (switch.name, port), text, GOOD if state.links.get(port) else PLAIN, why))

    return head, rows


def vlan_rows(work, group):
    """Return the VLANs of a group as rows."""
    head = f"{'VID':>4}  {'NAME':<11} DESCRIPTION"
    rows = []

    for vid, vlan in sorted(work.config.groups[group].items()):
        rows.append(("vlan", vid, f"{vid:>4}  {vlan.name or '-':<11} {vlan.description}", PLAIN, vlan.description))

    return head, rows


def table_lines(work, stack):
    """Return which port of a stack is in which VLAN, as lines."""
    members = [switch for switch in work.config.stacks()[stack] if switch.name in work.states]
    columns = [(switch, port) for switch in members for port in work.states[switch.name].ports]
    vlans = {}

    for switch in members:
        for vid, vlan in work.states[switch.name].vlans.items():
            vlans.setdefault(vid, vlan.name)

    lines = ["U untagged, T tagged, - no member, blank: the switch does not have the VLAN", ""]
    lines.append(f"{'VLAN':>4} {'NAME':<10} " + " ".join(f"{f'{switch.member}/{port}':>4}" for switch, port in columns))
    lines.append(f"{'PVID':>4} {'':<10} " + " ".join(f"{work.states[switch.name].pvids.get(port, '-'):>4}" for switch, port in columns))

    for vid, name in sorted(vlans.items()):
        cells = []

        for switch, port in columns:
            vlan = work.states[switch.name].vlans.get(vid)
            cells.append(vlan.ports.get(port, "-") if vlan else "")

        lines.append((f"{vid:>4} {name:<10} " + " ".join(f"{cell:>4}" for cell in cells)).rstrip())

    return lines


def plan_lines(name, plan):
    """Return a plan as (text, colour) lines."""
    lines = [(name, PLAIN)]
    lines += [(f"  [FAIL] {text}", BAD) for text in plan.errors]
    lines += [(f"  [warn] {text}", WARN) for text in plan.warnings]
    lines += [(f"  {step.text}", PLAIN) for step in plan.steps]

    if not plan.steps and not plan.errors:
        lines.append(("  [ ok ] nothing to change", GOOD))

    return lines
