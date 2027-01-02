"""The rows of the lists and tables, as text with a colour for each row."""

import time
import unicodedata

from .config import number_list
from .lines import IGNORED, NAMES, ROUTERS, can_ignore
from .model import ConfigError
from .plan import port_after, port_error, port_now

GOOD = "good"
WARN = "warn"
BAD = "bad"
PLAIN = ""

# Did a switch save what it runs
SAVED = {True: "yes", False: "NO", None: "?"}


# What is in front of the name of a folder
OPEN, FOLDED = "-", "+"


def text_width(text):
    """Return the columns a text takes: marks over a letter take none."""
    return sum(0 if unicodedata.category(char) in ("Mn", "Me") else 2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def cell(text, width):
    """Return a text of the user as wide as a column, cut when it is longer."""
    while text_width(text) > width:
        text = text[:-1]

    return text + " " * (width - text_width(text))


def inside_words(devices, groups):
    """Return how much is in a folder; there are devices, groups or both."""
    words = [f"{devices} device{'' if devices == 1 else 's'}"] if devices or not groups else []
    return "empty" if not devices and not groups else ", ".join(words + ([f"{groups} VLAN group{'' if groups == 1 else 's'}"] if groups else []))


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

    if not work.config.groups_of(switch) and switch.kind != "linux":
        return WARN, "in no VLAN group (g sets it)"

    try:
        plan = work.plan(name)
    except ConfigError as error:
        return BAD, str(error)

    if plan.errors:
        return BAD, plan.errors[0]

    _, differ = work.saved(name)
    unsaved = f"NOT SAVED on the device: {', '.join(differ)} (S saves)" if differ else ""

    if plan.steps:
        words = f"{unsaved}; " if unsaved else ""
        words += f"{len(plan.steps)} changes to make" if len(plan.steps) > 1 else "1 change to make"
        return WARN, words + (f", {plan.missing} VLANs missing" if plan.missing > 1 else ", 1 VLAN missing" if plan.missing else "")

    if unsaved:
        return WARN, unsaved

    if plan.warnings:
        return GOOD, "ok, " + plan.warnings[0]

    return GOOD, "ok"


def overview(work):
    """Return the rows (kind, key, text, colour, reason) and the heading."""
    config = work.config
    tree = config.tree()
    statuses = {name: switch_status(work, name) for name in config.switches}

    # If the setup uses folders, we need to have room for how deep a name is
    wide = max([16, *(2 * level + 2 + text_width(name.rpartition("/")[2]) for kind, name, level, _ in tree if kind == "folder"),
                *(2 * level + 2 + text_width(name) for kind, name, level, _ in tree if kind == "group" and level),
                *(2 * level + (4 if len(members) > 1 or switch.name != name else 0) + len(switch.name) for kind, name, level, members in tree if kind == "stack" and level for switch in members)])
    head = f"{cell('DEVICE', wide)} {'ADDRESS':<21} {'MODEL':<14} {'FIRMWARE':<8} {'GROUPS':<14} {'VLANS':>5} {'ASKED':>5} {'SAVED':<5}  "
    rows = []

    # The column is only there when it is used
    places = [text_width(switch.location) for switch in work.config.switches.values() if switch.location]
    width = min(20, max([8, *places])) if places else 0
    head += (cell("LOCATION", width) + "  " if width else "") + "NOTES"

    for kind, stack, level, members in tree:
        indent = "  " * level

        if kind == "folder":
            colours = [statuses[switch.name][0] for switch in members]
            failed, waiting = colours.count(BAD), colours.count(WARN)
            words = [inside_words(len(members), len(config.groups_in(stack)))] + [f"{count} {what}" for count, what in ((failed, "with a problem"), (waiting, "to look at")) if count]
            text = f"{cell(f'{indent}{OPEN} ' + stack.rpartition('/')[2], wide)} {', '.join(words)}"
            rows.append(("folder", stack, text, BAD if failed else WARN if waiting else GOOD if members else PLAIN, f"{stack}: the commands on this row are for all in it, Enter folds it"))
            continue

        if kind == "group":
            users = [name for name, switch in config.switches.items() if stack in config.groups_of(switch)]
            text = f"{cell(f'{indent}[{stack}]', max(wide, len(indent) + text_width(stack) + 2))} {len(config.groups[stack])} VLANs for {', '.join(users) or 'no device'}"
            rows.append(("group", stack, text, PLAIN, "a VLAN group: Enter shows its VLANs, o puts it into a folder"))
            continue

        alone = members[0].name == stack and len(members) == 1

        if not alone:
            colour = next((c for c in (BAD, WARN) if c in [statuses[switch.name][0] for switch in members]), GOOD)
            ports = sum(len(work.states[switch.name].sockets) for switch in members if switch.name in work.states)
            text = f"{cell(indent + stack, max(wide, len(indent + stack)))} {f'stack of {len(members)}, {ports} ports':<21}"
            rows.append(("stack", stack, text, colour, f"{len(members)} switches shown as one"))

        for switch in members:
            state = work.states.get(switch.name)
            colour, why = statuses[switch.name]
            label = indent + (switch.name if alone else f"  {switch.member} {switch.name}")
            groups = ",".join(switch.fw if switch.kind == "linux" else config.groups_of(switch)) or "-"
            cells = [
                f"{label:<{wide}}",
                f"{switch.address:<21}",
                f"{(state.model if state else '-'):<14.14}",
                f"{(state.firmware.split(' ')[0] if state else '') or '-':<8.8}",
                cell(groups, max(14, text_width(groups))),
                f"{(len(state.vlans) if state else '-'):>5}",
                f"{(age(work.asked[switch.name]) if state else '-'):>5}",
                f"{(SAVED[work.saved(switch.name)[0]] if state else '-'):<5}",
            ]
            text = " ".join(cells) + "  " + (cell(switch.location, width) + "  " if width else "") + why

            other = work.other_way(switch.name)

            if state and other:
                why += f"; reached by {other.text}"

            if state and work.saved(switch.name)[0] is None:
                why += "; it is not known if the device saved its settings (S saves)"

            rows.append(("switch", switch.name, text, colour, why))

    return head, rows


def without_folded(rows, folded):
    """Return the rows of the overview without what is in FOLDED folders."""
    found = []
    level = None

    for row in rows:
        kind, key, text, colour, why = row
        depth = len(text) - len(text.lstrip(" "))

        # What is in a folder is further to the right, up to the next row
        # that is not
        if level is not None and depth > level:
            continue

        level = None

        if kind == "folder" and key in folded:
            level = depth
            row = (kind, key, text.replace(OPEN, FOLDED, 1), colour, why.replace("folds it", "opens it"))

        found.append(row)

    return found


def info_facts(work, name):
    """Return all that is known of a switch itself, as (label, text, colour)."""
    switch = work.config.switches[name]
    state = work.states.get(name)
    way = work.other_way(name)
    about = {
        "Location": switch.location or "not set (l sets it)",
        "Position": work.config.position_of(switch) + ("" if switch.position or not work.config.position_of(switch) else ", of its folder"),
        "Folder": work.config.folder_of(switch.stack),
        "Kind": switch.kind,
        "Stack": f"{switch.stack}, number {switch.member}" if switch.options.get("stack") else "",
        "Reached at": (way or switch.routes[0]).text,
        "VLAN groups": ", ".join(work.config.groups_of(switch)),
        "Firewall groups": ", ".join(switch.fw),
    }

    if state:
        up = sum(bool(link) for link in state.sockets.values())
        about.update({
            "System" if switch.kind == "linux" else "Model": state.model,
            "Version" if switch.kind == "linux" else "Firmware": state.firmware,
            "Its own name": state.hostname,
            **state.info,
            "Management": f"VLAN {state.management_vlan}" if state.vlan_enabled and state.management_vlan else "",
            "Ports": f"{len(state.sockets)}, {up} with a link" if switch.kind != "linux" else "",
            "VLANs": str(len(state.vlans)) if switch.kind != "linux" else "",
            "Saved": {True: "yes", False: "NO, it runs something else", None: "not known"}[work.saved(name)[0]],
            "Asked": f"{age(work.asked[name])} ago" + ("" if state.info else ", r in the overview asks it for more"),
        })

    facts = [(label, text, PLAIN) for label, text in about.items() if text]

    if name in work.failed:
        facts.append(("Last time", work.failed[name], BAD))
    elif not state:
        facts.append(("", "never asked (r in the overview asks it)", WARN))

    return facts


def info_lines(work, name):
    """Return the same as (text, colour) lines."""
    return [(name, PLAIN)] + [((f"  {label:<14} " if label else "  ") + text, colour) for label, text, colour in info_facts(work, name)]


def backup_rows(backups):
    """Return backups as rows, the key is their id."""
    width = max([10] + [len(backup.name) for backup in backups])
    head = f"{'TAKEN':<16} {'AGO':>4}  {'DEVICE':<{width}} {'WHY':<17} {'FIRMWARE':<10} {'SIZE':>7}  ENCRYPTED"
    rows = []

    for backup in backups:
        about = backup.about
        taken = time.strftime("%Y-%m-%d %H:%M", time.localtime(backup.when))
        firmware = (about.get("firmware") or "-").split(" ")[0]
        text = f"{taken:<16} {age(backup.when):>4}  {backup.name:<{width}} {about.get('why') or '-':<17} {firmware:<10} {f'{(backup.size + 1023) // 1024} kB':>7}  {'yes' if backup.encrypted else 'NO'}"
        colour, why = PLAIN, f"{backup.id}, {about.get('model') or 'model not known'}"

        if backup.error:
            colour, why = BAD, backup.error
        elif not backup.encrypted:
            colour = WARN
            why += ": passwords and keys can be read in the file, E encrypts it"

        if about.get("unsaved"):
            why += f"; not saved on the device then: {', '.join(about['unsaved'])}"

        rows.append(("backup", backup.id, text, colour, why))

    return head, rows


def compare_lines(lines):
    """Return what is different as (text, colour) lines."""
    if not lines:
        return [("Nothing is different.", GOOD)]

    # A line that went away, and one that came
    colours = {"-": BAD, "+": GOOD}
    return [(line, colours.get(line[2:3], PLAIN) if line.startswith("  ") else PLAIN) for line in lines]


def note_colour(text):
    """Return the colour of a line that may be a warning."""
    return WARN if text.startswith("[warn]") else PLAIN


def marks_text(marks):
    """Return the VLANs of a port as short text: U 1 T 20-31."""
    parts = []

    for mark in ("U", "T"):
        vids = [vid for vid, one in marks.items() if one == mark]
        parts += [f"{mark} {number_list(vids)}"] if vids else []

    return " ".join(parts) or "no VLAN"


def port_facts(work, stack):
    """Return what is known of each port of a stack, as dicts.

    A switch that was never asked has one with no port. AFTER is what the
    port gets with the next deploy, when that is not what it has NOW.
    """
    found = []

    for switch in work.config.stacks()[stack]:
        state = work.states.get(switch.name)

        if not state:
            found.append({"switch": switch.name, "member": switch.member, "port": None})
            continue

        try:
            vlans = work.config.vlans_of(switch)
        except ConfigError:
            # The overview tells what is wrong with the groups
            vlans = {}

        for port in state.ports:
            line = work.config.ports.get((switch.name, port))
            use = line.words if line else "-"
            now = marks_text(port_now(port, state))
            after = marks_text(port_after(port, line, state, vlans))
            pvid = state.pvids.get(port, "-")
            coming = ""
            colour = GOOD if state.links.get(port) else PLAIN
            why = f"port {port} of {switch.name}" + (f", {line.description}" if line and line.description else "")
            wrong = port_error(port, line, state, vlans) if line and line.use != "-" else ""

            if wrong:
                colour, why = BAD, wrong
            elif now != after or (use != "-" and line.vid not in (0, pvid)):
                colour = WARN
                why += f": waits for u, then it has {after}" + (f" and PVID {line.vid}" if line.vid not in (0, pvid) else "")
                coming = after if now != after else ""

            found.append({
                "switch": switch.name,
                "member": switch.member,
                "port": port,
                "label": port if isinstance(port, str) else f"{switch.member}/{port}",
                "link": state.links.get(port) or "",
                "use": use,
                "pvid": pvid,
                "text": line.description if line else "",
                "now": now,
                "after": coming,
                "colour": colour,
                "why": why,
            })

    return found


def port_rows(work, stack):
    """Return the ports of a stack as rows, the key is (switch, port).

    A port that is not yet as it should be shows both, with an arrow.
    """
    head = f"{'PORT':<6} {'DEVICE':<10} {'LINK':<9} {'SET TO':<18} {'PVID':>4}  {'DESCRIPTION':<28} VLANS (U untagged, T tagged)"
    rows = []

    for one in port_facts(work, stack):
        if one["port"] is None:
            rows.append(("none", one["switch"], f"{one['member']}/-    {one['switch']}: never asked", WARN, "r in the overview asks it"))
            continue

        vlans = one["now"] + (f"  ->  {one['after']}" if one["after"] else "")
        text = f"{one['label']:<6} {one['switch']:<10} {one['link'] or '-':<9} {one['use']:<18} {one['pvid']:>4}  {one['text']:<28.28} {vlans}"
        rows.append(("port", (one["switch"], one["port"]), text, one["colour"], one["why"]))

    return head, rows


def line_words(line):
    """Return what a line says, without its name."""
    words = [f"{key} {'' if value == 'yes' else value}".rstrip() for key, value in line.options.items() if value and key != "ignore"]
    return ", ".join(words)


def name_facts(work, line):
    """Return the same for a name, which is on no device."""
    fields = NAMES[line.kind]
    users = [one.key for one in work.config.lines_of["firewall.conf"].values() if any(part.removeprefix("!") == f"@{line.name}" for field in fields for part in one.list(field))]
    users += [f"@{one.name}" for one in work.config.of_kind(line.kind) if f"@{line.name}" in one.list("is")]
    where = " or ".join(filter(None, [", ".join(f"{field}=" for field in fields[:-1]), f"{fields[-1]}="]))
    return line, True, line.name, "used" if users else "not used", GOOD if users else PLAIN, (f"used by {', '.join(users)}" if users else f"@{line.name} can be used as {where} of the firewall")


def line_facts(work, name, kind):
    """Return the lines of one kind for a device, and what only it has.

    Each is (line, is it in the files, label, mark, colour, why).
    """
    lines = work.config.of_kind(kind, name)
    state = work.states.get(name)

    if kind in NAMES:
        return [name_facts(work, line) for line in lines]

    plan = work.plan(name) if state else None
    others = [line for line in work.there(name).lines if line.kind == kind] if state else []
    labels = {id(line): line.key if kind in ("ssid", "tunnel") else line.name + (f" [{line.group}]" if line.group else "") for line in lines + others}
    found = []

    for line in lines:
        steps = [step.text for step in plan.steps if step.about == line.key] if plan else []
        wrong = plan.wrong.get(line.key, "") if plan else ""
        colour, mark, why = GOOD, "ok", line.text

        if line.ignored:
            colour, mark, why = PLAIN, "ignored", "netconfig leaves it alone, i lets it take care of it again"
        elif not plan:
            colour, mark, why = WARN, "?", f"{name} was never asked (r in the overview)"
        elif wrong:
            colour, mark, why = BAD, "wrong", wrong
        elif steps:
            colour, mark, why = WARN, "to remove" if line.removed else "waits", "waits for u: " + "; ".join(steps)
        elif line.key not in plan.found:
            colour, mark, why = WARN, "-", f"not on {name}"

        found.append((line, True, labels[id(line)], mark, colour, why))

    for line in others:
        found.append((line, False, labels[id(line)], "not here", PLAIN, f"on {name}, but not in the files: netconfig leaves it alone. Enter takes it into them"))

    return found


def ignorable(work, name):
    """Return what of a device can be left alone, as (line, is it in the files, mark, why).

    Those that a change is about come first.
    """
    if name not in work.states or work.config.switches[name].kind not in ROUTERS:
        return []

    facts = [fact for kind in IGNORED for fact in line_facts(work, name, kind)]
    facts = [(line, ours, mark, why, colour) for line, ours, _, mark, colour, why in facts if can_ignore(name, line)]
    return [fact[:4] for fact in sorted(facts, key=lambda fact: fact[4] not in (WARN, BAD))]


def line_rows(work, name, kind):
    """Return the same as rows.

    The key of a row is that of the line; "there" rows have the line itself.
    """
    facts = line_facts(work, name, kind)
    width = max([14] + [len(label) for _, _, label, _, _, _ in facts])
    head = f"{'NAME':<{width}} {'STATE':<9} WHAT"
    rows = []

    for line, ours, label, mark, colour, why in facts:
        text = f"{label:<{width}} {mark:<9} {line_words(line)}" + (f"   {line.text}" if line.text and ours else "")
        rows.append(("line" if ours else "there", line.key if ours else line, text, colour, why))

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

    lines = ["U untagged, T tagged, - no member, blank: the device does not have the VLAN", ""]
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
