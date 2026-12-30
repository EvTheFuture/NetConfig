"""What the page shows, as plain values for JSON."""

import re

from .. import view
from ..config import PORTS_HEAD, SWITCHES_HEAD, VLANS_HEAD, GroupVlan
from ..drivers import find_drivers, user_of
from ..known import closed, group_entries, jump_entries, location_entries, radios, suggest, takes_many, value_of
from ..lines import FILES, KINDS, YES, Line, head_of
from ..model import TAGGED, UNTAGGED, ConfigError
from ..pages import FRESH, MENU
from ..plan import port_after

SEVERITY = {view.PLAIN: 0, view.GOOD: 0, view.WARN: 1, view.BAD: 2}

# Words that name a key of the full screen, the page has buttons for them
HINTS_RE = re.compile(r" \([a-zA-Z] [^()]*\)")

FILE_HEADS = {"switches.conf": SWITCHES_HEAD, "vlans.conf": VLANS_HEAD, "ports.conf": PORTS_HEAD, **{file: head_of(file) for file in FILES}}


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
        "last": job.lines[-1][0] if job.lines else "",
        "question": {"title": title, "text": text} if job.question else None,
    }


def job_all(job):
    """Return a job with its lines."""
    return {**job_summary(job), "file": job.file[0] if job.file else "", "lines": [{"text": without_keys(text), "colour": colour} for text, colour in job.lines], "ready": job.ready}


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
        "location": switch.location,
        "groups": work.config.groups_of(switch),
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
                "name": switch.name, "stack": switch.stack, "member": switch.member, "address": switch.address, "kind": switch.kind, "user": "", "location": switch.location,
                "groups": [], "asked": None, "model": "", "firmware": "", "vlans": None, "ports": None, "saved": None, "differ": [], "way": "", "severity": 2, "failed": True, "note": str(error),
            })

    return {
        "count": desk.count,
        "broken": config.broken,
        "switches": switches,
        "stacks": [{"name": stack, "members": [switch.name for switch in members], "alone": len(members) == 1 and members[0].name == stack} for stack, members in config.stacks().items()],
        "groups": [{"name": group, "vlans": [{"vid": vid, "name": vlan.name, "text": vlan.description} for vid, vlan in sorted(vlans.items())], "users": [name for name, switch in config.switches.items() if group in config.groups_of(switch)]} for group, vlans in config.groups.items()],
        "locations": location_entries(config),
        "jobs": [job_summary(job) for job in desk.jobs],
        "logins": {"usable": work.logins.usable, "exists": work.logins.exists, "open": work.logins.is_open},
        "files": list(FILE_HEADS),
        "kinds": sorted(find_drivers()),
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


def table(work, stack):
    """Return which port is in which VLAN."""
    if stack not in work.config.stacks():
        raise ConfigError(f"there is no stack {stack} any more")

    members = [switch for switch in work.config.stacks()[stack] if switch.name in work.states]
    columns = [(switch, port) for switch in members for port in work.states[switch.name].ports]
    names = {}

    for switch in members:
        for vid, vlan in work.states[switch.name].vlans.items():
            names[vid] = names.get(vid) or vlan.name

    rows = []

    for vid, name in sorted(names.items()):
        marks = []

        for switch, port in columns:
            vlan = work.states[switch.name].vlans.get(vid)

            # None is for a switch that does not have the VLAN at all
            marks.append(vlan.ports.get(port, "") if vlan else None)

        rows.append({"vid": vid, "name": name, "marks": marks})

    return {
        "ports": [{"label": port if isinstance(port, str) else f"{switch.member}/{port}", "switch": switch.name} for switch, port in columns],
        "pvids": [work.states[switch.name].pvids.get(port, "") for switch, port in columns],
        "vlans": rows,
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

    return {
        "mode": mode,
        "groups": bool(groups),
        "text": line.description if line else "",
        "vlans": [{"vid": vid, "name": vlan.name, "text": vlan.description, "mark": marks.get(vid, "")} for vid, vlan in sorted(vlans.items())],
        "untagged": next((vid for vid, mark in marks.items() if mark == UNTAGGED and vid in vlans), None),
        "tagged": [vid for vid, mark in marks.items() if mark == TAGGED and vid in vlans],
    }


def lines(work, name, kind):
    """Return the lines of a kind for a device, and how many there are."""
    counts = {}
    rows = []

    for one, _, _ in MENU:
        if one == "ports":
            continue

        facts = view.line_facts(work, name, one)
        counts[one] = {"all": len(facts), "waiting": sum(fact[4] in (view.WARN, view.BAD) for fact in facts)}

        if one == kind:
            rows = facts

    return {
        "kinds": [{"kind": one, "title": title, "text": text, **counts.get(one, {})} for one, title, text in MENU],
        "one": KINDS[kind].one if kind in KINDS else "",
        "rows": [
            {
                "key": line.key, "ours": ours, "label": label, "mark": mark, "colour": colour, "why": without_keys(why.replace("waits for u: ", "after a deploy: ").replace(". Enter takes it into them", "")),
                "words": view.line_words(line), "text": line.text if ours else "", "removed": line.removed, "phone": bool(line["key"]), "password": line["security"].startswith("wpa"),
                "devices": work.on_devices(line) if ours else {},
            }
            for line, ours, label, mark, colour, why in rows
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
        line.key = {"ssid": "new", "tunnel": f"new/{name}"}.get(kind, f"{name}/new")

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
        "names": entries(radios(work.states.get(name))) if kind == "radio" else [],
        "tunnels": sorted({one.parts[0] for one in members}),
        "mine": sorted({one.parts[0] for one in members if one.device == name and not one["key"]}),
    }


def ways(work, name):
    """Return the ways to a switch, and the jump hosts there are."""
    jumps = [{"value": value, "text": text[:14].strip() if value else text} for value, text in jump_entries(work.config, name).items()]
    routes = work.config.switches[name].routes if name else []
    return {"ways": [{"address": route.address, "via": route.via, "wait": route.wait} for route in routes], "jumps": jumps}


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
