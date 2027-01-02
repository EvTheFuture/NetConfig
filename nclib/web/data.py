"""What the page shows, as plain values for JSON."""

import re

from .. import policy, view
from ..config import GroupVlan
from ..drivers import labels, user_of
from ..grid import Grid, first_untagged
from ..known import closed, free_cards, gateway_entries, group_entries, jump_entries, location_entries, management_entries, radios, suggest, takes_many, value_of
from ..lines import FIREWALL, KINDS, YES, Line, can_ignore
from ..model import TAGGED, UNTAGGED, ConfigError
from ..move import can_move, place_now
from ..pages import FRESH, front_of, fw_entries, menu_of
from ..places import positions
from ..plan import port_after

SEVERITY = {view.PLAIN: 0, view.GOOD: 0, view.WARN: 1, view.BAD: 2}

# Words that name a key of the full screen, the page has buttons for them
HINTS_RE = re.compile(r" \([a-zA-Z] [^()]*\)")


def without_keys(text):
    """Return a text without the hints about keys."""
    return HINTS_RE.sub("", text)


def entries(known):
    """Return the entries of a list as value and text."""
    found = []

    for entry in known:
        value, _, text = entry.partition("  ")
        found.append({"value": value, "text": text.strip()})

    return found


def job_summary(job):
    """Return what the page always knows of a job."""
    title, text = job.question or ("", "")
    return {
        "id": job.number,
        "kind": job.kind,
        "title": job.title,
        "state": job.state,
        "started": job.started,
        "ended": job.ended,
        "last": job.last[0],
        "at": job.at,
        "total": job.total,
        "waits": bool(job.behind),
        "stops": job.stops,
        "question": {"title": title, "text": text} if job.question else None,
    }


def rows_of(job, lines):
    """Return lines for the page, without keys that are secret.

    Those of files have none, and public ones would look like they were.
    """
    return [{"text": text if job.kind == "files" else without_keys(text), "colour": colour} for text, colour in lines]


def job_all(job):
    """Return a job with its lines."""
    return {**job_summary(job), "file": job.file[0] if job.file else "", "found": job.found, "picture": job.picture, "lines": rows_of(job, job.lines), "whole": rows_of(job, job.whole), "ready": job.ready, "names": list(job.steps), "ignorable": bool(job.ignorable), "with_files": [name for name in job.steps if name in job.desk.work.config.switches and job.desk.work.has_files(name)], "move": bool(job.move)}


def switch_data(work, switch):
    """Return the row of a switch."""
    name = switch.name
    state = work.states.get(name)
    colour, why = view.switch_status(work, name)
    way = work.other_way(name)
    saved, differ = work.saved(name) if state else (None, [])
    return {
        "name": name,
        "stack": switch.stack,
        "member": switch.member,
        "address": switch.address,
        "kind": switch.kind,
        "user": user_of(switch),
        "moves": can_move(switch),
        "location": switch.location,
        "position": work.config.position_of(switch),
        "placed": bool(switch.position),
        "folder": work.config.folder_of(switch.stack),
        "groups": switch.fw if switch.kind == "linux" else work.config.groups_of(switch),
        "asked": work.asked.get(name) if state else None,
        "model": state.model if state else "",
        "firmware": state.firmware.split(" ")[0] if state else "",
        "vlans": len(state.vlans) if state else None,
        "ports": len(state.sockets) if state else None,
        "saved": saved,
        "differ": differ,
        "way": way.text if state and way else "",
        "severity": SEVERITY[colour],
        "failed": name in work.failed,
        "note": without_keys(why),
    }


def state(desk):
    """Return the overview."""
    work = desk.work
    config = work.config
    switches = []

    for switch in config.switches.values():
        try:
            switches.append(switch_data(work, switch))
        except ConfigError as error:
            # No driver for it, or its groups do not fit together
            switches.append({
                "name": switch.name, "stack": switch.stack, "member": switch.member, "address": switch.address, "kind": switch.kind, "user": "", "location": switch.location, "position": config.position_of(switch), "placed": bool(switch.position), "folder": config.folder_of(switch.stack),
                "groups": [], "asked": None, "model": "", "firmware": "", "vlans": None, "ports": None, "saved": None, "differ": [], "way": "", "severity": 2, "failed": True, "note": str(error),
            })

    return {
        "count": desk.count,
        "broken": config.broken,
        "switches": switches,
        "stacks": [{"name": stack, "members": [switch.name for switch in members], "alone": len(members) == 1 and members[0].name == stack} for stack, members in config.stacks().items()],
        "groups": [{"name": group, "folder": config.group_folders.get(group, ""), "vlans": [{"vid": vid, "name": vlan.name, "text": vlan.description} for vid, vlan in sorted(vlans.items())], "users": [name for name, switch in config.switches.items() if group in config.groups_of(switch)]} for group, vlans in config.groups.items()],
        "locations": location_entries(config),
        "positions": [{"position": position, "name": name, "members": members} for position, name, members in positions(config)],
        "tree": [{"kind": kind, "name": name, "level": level, "members": [switch.name for switch in members], "position": config.folder_positions.get(name, "") if kind == "folder" else ""} for kind, name, level, members in config.tree()],
        "jobs": [job_summary(job) for job in desk.jobs],
        "logins": {"usable": work.logins.usable, "exists": work.logins.exists, "open": work.logins.is_open},
        "files": list(config.heads()),
        "kinds": [{"kind": kind, "text": text} for kind, text in labels().items()],
    }


def info(work, name):
    """Return what is known of a switch itself."""
    return [{"label": label, "text": without_keys(text), "colour": colour} for label, text, colour in view.info_facts(work, name)]


def ports(work, stack):
    """Return the ports of a stack."""
    if stack not in work.config.stacks():
        raise ConfigError(f"there is no stack {stack} any more")

    found = view.port_facts(work, stack)

    for one in found:
        if one["port"] is not None:
            one["why"] = without_keys(one["why"].replace("waits for u, then it has", "after a deploy it has"))

    return found


def grid(work, stack):
    """Return which port is in which VLAN, now and as the files want it."""
    found = Grid(work, stack)
    return {
        "unknown": found.unknown,
        "vlans": [{"vid": vid, "name": found.vlans[vid][0], "text": found.vlans[vid][1], "group": found.vlans[vid][2]} for vid in found.vids],
        "ports": [
            {
                "label": one.label, "switch": one.switch, "port": one.port, "text": one.line.description if one.line else "", "pvid": one.pvid, "locked": one.locked, "wrong": one.wrong,
                "base": one.base, "vids": sorted(one.vids), "now": one.now, "marks": one.was, "first": one.first, "fixed": one.fixed, "follows": one.follows,
            }
            for one in found.columns
        ],
    }


def port_choice(work, name, port):
    """Return what can be chosen for a port, and what it has now."""
    line = work.config.ports.get((name, port))
    switch = work.config.switches[name]
    groups = work.config.vlans_of(switch)
    vlans = {1: GroupVlan(1, "", ""), **groups}
    marks = port_after(port, line, work.states[name], groups)
    mode = "all"

    if line and line.use == "access":
        mode = "one"
    elif line and line.use == "trunk":
        mode = "some" if line.tagged is not None else "all_one" if line.vid else "all"
    elif line:
        mode = "leave"

    # One VLAN only would take the others off
    mode = "some" if mode == "one" and line.also else mode
    first = first_untagged({vid: mark for vid, mark in marks.items() if vid in vlans}, line.vid if line and line.use != "-" else work.states[name].pvids.get(port))
    return {
        "mode": mode,
        "groups": bool(groups),
        "text": line.description if line else "",
        "vlans": [{"vid": vid, "name": vlan.name, "text": vlan.description, "mark": marks.get(vid, "")} for vid, vlan in sorted(vlans.items())],
        "untagged": first or None,
        "also": [vid for vid, mark in marks.items() if mark == UNTAGGED and vid in vlans and vid != first],
        "tagged": [vid for vid, mark in marks.items() if mark == TAGGED and vid in vlans],
    }


def lines(work, name, kind):
    """Return the lines of a kind for a device, and how many there are."""
    counts = {}
    rows = []

    switch = work.config.switches[name]
    menu = [entry for entry in menu_of(switch.kind) if entry[0] != "fwgroups"]

    for one, _, _ in menu:
        if one == "ports":
            continue

        facts = [fact for part in policy.TABLES.get(one, (one,)) for fact in view.line_facts(work, name, part)]
        counts[one] = {"all": len(facts), "waiting": sum(fact[4] in (view.WARN, view.BAD) for fact in facts)}

        if one == kind:
            rows = facts

    return {
        "kinds": [{"kind": one, "title": title, "text": text, **counts.get(one, {})} for one, title, text in menu],
        "fw": {"known": entries(fw_entries(work.config)), "chosen": switch.fw},
        "one": KINDS[kind].one if kind in KINDS else "",
        "table": rule_table(work, name, kind) if kind in policy.TABLES else None,
        "rows": [
            {
                "key": line.key, "front": line.front, "ours": ours, "label": label, "mark": mark, "colour": colour, "why": without_keys(why.replace("waits for u: ", "after a deploy: ").replace(". Enter takes it into them", "")),
                "words": view.line_words(line), "text": line.text if ours else "", "removed": line.removed, "phone": bool(line["key"]), "password": line["security"].startswith("wpa"),
                "devices": work.on_devices(line) if ours else {}, "ignored": line.ignored, "ignorable": can_ignore(name, line),
            }
            for line, ours, label, mark, colour, why in rows
        ],
    }


def ignorable(work, names):
    """Return what of devices can be left alone."""
    return [
        {"name": name, "kind": line.kind, "key": line.key, "label": line.key.removeprefix(f"{name}/"), "mark": mark, "words": view.line_words(line), "ignored": line.ignored}
        for name in names for line, _, mark, _ in view.ignorable(work, name)
    ]


def rule_table(work, name, table):
    """Return the rules of a device as a table, with the objects for its cells."""
    kinds = policy.TABLES[table]
    columns = policy.COLUMNS[table]
    rows = []

    for row in policy.table_rows(work, name, table):
        line = row.line
        mine = line is not None and row.sort in ("rule", "fixed") and line.key in work.config.lines_of["firewall.conf"]
        rows.append({
            "sort": row.sort, "number": row.number, "label": row.label, "mark": row.mark, "colour": row.colour,
            "why": without_keys(row.why.replace("waits for u: ", "after a deploy: ").replace(". Enter takes it into them", "")),
            "kind": line.kind if line else "", "key": line.key if line else "", "front": line.front if line else "", "ours": mine,
            "was": line.write() if mine else "", "off": bool(line and line["off"]), "removed": bool(line and line.removed), "text": line.text if mine else "",
            "devices": work.on_devices(line) if mine and row.sort == "rule" else {},
            "cells": {key: [{"text": item.text, "value": item.value, "sort": item.sort, "title": item.title} for item in items] for key, items in row.cells.items()},
        })

    return {
        "kinds": [{"kind": kind, "one": KINDS[kind].one} for kind in kinds],
        "columns": [
            {
                "key": column.key, "title": column.title, "help": column.help, "fields": column.fields, "not": column.key in policy.NEGATED,
                "takes": {kind: policy.OBJECTS.get(column.key, "zone") for kind in kinds if policy.takes_objects(kind, column.key)},
            }
            for column in columns
        ],
        "rows": rows,
        "objects": [
            {
                "kind": sort, "title": title,
                "entries": [{"value": value, "name": text, "text": about, "key": line.key if line else "", "users": [one.key for one in policy.users_of(work.config, line)] if line else []} for value, text, about, line in entries_of],
            }
            for sort, title, entries_of in policy.object_groups(work, name)
        ],
    }


def form(work, name, kind, key):
    """Return the fields of a line to edit, a new one without a KEY."""
    line = next((line for line in work.config.of_kind(kind) if line.key == key), None)

    if key and not line:
        raise ConfigError(f"{key} is not there any more")

    if not line:
        line = Line(kind, "", dict(FRESH.get(kind, {})))

        if kind == "ssid":
            line.options["on"] = name

        # Where the list for a field depends on the name of the line
        line.key = f"new/{name}" if kind == "tunnel" else front_of(name, line) + "new"

    there = {}

    def of_device(one):
        """Return the lines that only the device has, looked up once."""
        if name not in work.states:
            return []

        if "all" not in there:
            there["all"] = work.there(name).lines

        return [other for other in there["all"] if other.kind == one]

    fields = []

    for field in KINDS[kind].fields:
        yes = field.choices == YES
        fields.append({
            "key": field.key, "label": field.label, "help": field.help, "needed": field.needed, "yes": yes,
            "many": takes_many(line, field), "only": closed(line, field),
            "known": [] if yes else entries(suggest(work, name, line, field, of_device)),
        })

    members = work.config.of_kind("tunnel") if kind == "tunnel" else []
    return {
        "kind": kind,
        "one": KINDS[kind].one,
        "key": line.key if key else "",
        "name": line.name if key else "",
        "text": line.text,
        "was": line.write() if key else "",
        "options": {option: value for option, value in line.options.items() if option != "remove"},
        "fields": fields,
        "groups": work.config.switches[name].fw if kind in FIREWALL and not key else [],
        "names": entries(radios(work.states.get(name)) if kind == "radio" else free_cards(work.config, name, work.states.get(name), of_device) if kind == "interface" else []),
        "tunnels": sorted({one.parts[0] for one in members}),
        "mine": sorted({one.parts[0] for one in members if one.device == name and not one["key"]}),
    }


def ways(work, name):
    """Return the ways to a switch, and the jump hosts there are."""
    jumps = [{"value": value, "text": text[:14].strip() if value else text} for value, text in jump_entries(work.config, name).items()]
    routes = work.config.switches[name].routes if name else []
    return {"ways": [{"address": route.address, "via": route.via, "wait": route.wait} for route in routes], "jumps": jumps}


def place(work, name):
    """Return where a switch is, and what is likely for where it shall be."""
    state = work.states.get(name)
    now = place_now(state) if state else None

    if not can_move(work.config.switches[name]):
        raise ConfigError(f"{name}: the address and the management VLAN are set for Omada switches only")

    if not now:
        raise ConfigError(f"{name} was not asked yet, or did not tell its address: ask it first")

    return {"address": str(now.address), "gateway": now.gateway, "vlan": str(now.vid), "vlans": entries(management_entries(work, name, state)), "gateways": entries(gateway_entries(work, now.address.network))}


def backups(work, name):
    """Return the backups of a device, or all there are."""
    rows = []

    for backup in work.backups.list([name] if name else None):
        colour, why = next((colour, why) for _, _, _, colour, why in view.backup_rows([backup])[1])
        rows.append({
            "id": backup.id, "name": backup.name, "when": backup.when, "encrypted": backup.encrypted, "size": backup.size, "why": backup.about.get("why") or "",
            "firmware": (backup.about.get("firmware") or "").split(" ")[0], "error": backup.error, "severity": SEVERITY[colour], "note": re.sub(r", E encrypts it", "", why),
            "known": backup.name in work.config.switches,
        })

    return rows


def group_choice(work, stack):
    """Return the groups a stack can have."""
    members = work.config.stacks()[stack]
    return {"known": [value_of(entry) for entry in group_entries(work.config)], "chosen": work.config.groups_of(members[0])}
