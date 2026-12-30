"""The grid of a stack: VLANs down, ports across, U, T or nothing in a cell.

What is marked is a draft until it is written into ports.conf, so a port may
be without a VLAN on the way to another one.
"""

import json

from .config import Port, number_list
from .model import TAGGED, UNTAGGED, ConfigError
from .plan import port_after, port_error, port_now

NO_GROUP = "the switch has no VLANs from a group yet: import them from a switch, or choose its groups"

# What Space makes of a cell
NEXT = {None: TAGGED, TAGGED: UNTAGGED, UNTAGGED: None}
WORDS = {None: "no member", TAGGED: "tagged", UNTAGGED: "untagged"}


class Column:
    """A port, with its VLANs as the files want them and as marked."""

    def __init__(self, switch, port, line, state, vlans, trouble):
        self.switch = switch.name
        self.port = port
        self.label = port if isinstance(port, str) else f"{switch.member}/{port}"
        self.line = line
        self.pvid = state.pvids.get(port, "")
        self.now = port_now(port, state)

        # The VLANs that can be marked: those of the groups, and VLAN 1
        self.groups = set(vlans)
        self.vids = self.groups | {1}
        after = port_after(port, line, state, vlans)

        # Those in no group stay as they are on the switch
        self.fixed = {vid: mark for vid, mark in after.items() if vid not in self.vids}
        self.was = {vid: mark for vid, mark in after.items() if vid in self.vids}
        self.marks = dict(self.was)

        # Why nothing can be marked, and what is wrong with the line now
        self.locked = trouble or ("" if vlans else NO_GROUP) or port_error(port, Port("access", 1, ""), state, vlans)
        self.wrong = port_error(port, line, state, vlans) if line and line.use != "-" else ""

        # The untagged VLANs that made room, and for which one
        self.moved = None

    @property
    def key(self):
        """The port as the files have it."""
        return self.switch, self.port

    @property
    def base(self):
        """What the marks began with, to notice that it is another now."""
        return json.dumps([self.line.text if self.line else "-", sorted(self.was.items()), sorted(self.fixed.items()), self.locked])

    @property
    def changed(self):
        """Tell whether something is marked that is not in the files."""
        return self.marks != self.was

    def mark(self, vid):
        """Return what is in a cell."""
        return self.marks.get(vid) or self.fixed.get(vid)

    def why_not(self, vid):
        """Return why a cell cannot be changed, or an empty text."""
        if self.locked:
            return self.locked

        if vid not in self.vids:
            return f"VLAN {vid} is in no group of {self.switch}, it stays as it is"

        return ""

    def put(self, vid, mark):
        """Mark a cell; return what happened to other cells, in words.

        A port has one untagged VLAN at most, so the one before makes room.
        It comes back when the new one is changed again, as Space passes U
        on the way to nothing.
        """
        wrong = self.why_not(vid)

        if wrong:
            raise ConfigError(wrong)

        if mark == UNTAGGED:
            other = [one for one, was in self.fixed.items() if was == UNTAGGED]

            if other:
                raise ConfigError(f"port {self.label} is untagged in VLAN {number_list(other)}, which is in no group: put that VLAN in a group first")

        said = ""

        if self.marks.get(vid) != mark and self.moved and self.moved[0] == vid:
            back = [one for one in self.moved[1] if one != vid and one not in self.marks]
            self.moved = None

            # It is replaced below when this one is to be untagged after all
            self.marks.update(dict.fromkeys(back, UNTAGGED))
            said = f"VLAN {number_list(back)} is untagged again" if back else ""

        self.marks.pop(vid, None)

        if mark:
            self.marks[vid] = mark

        others = [one for one, was in self.marks.items() if was == UNTAGGED and one != vid]

        if mark == UNTAGGED and others:
            for one in others:
                del self.marks[one]

            self.moved = vid, others
            return f"one untagged VLAN is all a port can have: VLAN {number_list(others)} is taken off"

        # Another untagged VLAN was chosen on purpose, nothing comes back
        if mark != UNTAGGED and self.moved and vid in self.moved[1]:
            self.moved = None

        return said

    def conflict(self):
        """Return why the marks cannot be written, or an empty text."""
        if not self.changed:
            return ""

        if self.locked:
            return f"port {self.label}: {self.locked}"

        unknown = set(self.marks) - self.vids

        if unknown:
            return f"port {self.label}: VLAN {number_list(unknown)} is in no group of {self.switch}"

        untagged = [vid for vid, mark in {**self.fixed, **self.marks}.items() if mark == UNTAGGED]

        if len(untagged) > 1:
            return f"port {self.label} is untagged in more than one VLAN: {number_list(untagged)}"

        if not self.marks:
            return f"port {self.label} would be in no VLAN: mark one for it"

        return ""

    @property
    def use(self):
        """The marks as the USE of ports.conf."""
        untagged = next((vid for vid, mark in self.marks.items() if mark == UNTAGGED), 0)
        tagged = {vid for vid, mark in self.marks.items() if mark == TAGGED}

        # Where all are tagged it stays "all", also for VLANs of later
        if self.follows and tagged == self.groups - {1, untagged}:
            return Port("trunk", untagged, "").text

        return Port("trunk", untagged, "", tuple(sorted(tagged))).text if tagged else f"access={untagged}"

    @property
    def follows(self):
        """Tell whether the port gets every VLAN that a group gets."""
        return bool(self.line) and self.line.use == "trunk" and self.line.tagged is None

    @property
    def stops_following(self):
        """Tell whether that ends with what is marked."""
        return self.changed and self.follows and ("tagged=" in self.use or "access=" in self.use)


class Grid:
    """The ports of a stack and their VLANs."""

    def __init__(self, work, stack):
        self.stack = stack
        self.columns = []

        # The name and the description of each VLAN, and is it in a group
        self.vlans = {}

        # Members that were never asked, their ports are not known
        self.unknown = []

        if stack not in work.config.stacks():
            raise ConfigError(f"there is no stack {stack} any more")

        for switch in work.config.stacks()[stack]:
            state = work.states.get(switch.name)

            if not state:
                self.unknown.append(switch.name)
                continue

            trouble = ""

            try:
                vlans = work.config.vlans_of(switch)
            except ConfigError as error:
                vlans, trouble = {}, str(error)

            for vid, vlan in state.vlans.items():
                self.vlans.setdefault(vid, (vlan.name, "", vid == 1))

            self.vlans.setdefault(1, ("", "", True))
            self.vlans.update({vid: (vlan.name, vlan.description, True) for vid, vlan in vlans.items()})

            for port in state.ports:
                self.columns.append(Column(switch, port, work.config.ports.get((switch.name, port)), state, vlans, trouble))

        self.vids = sorted(self.vlans)

    @property
    def changed(self):
        """The ports with something marked that is not in the files."""
        return [column for column in self.columns if column.changed]

    def take_over(self, old):
        """Take the marks of an older grid; return the ports where that fails.

        A port that is another one meanwhile, by another netconfig or by
        asking the switch, starts again from how it is now.
        """
        columns = {column.key: column for column in self.columns}
        lost = []

        for column in old.changed:
            new = columns.get(column.key)

            if new and new.base == column.base:
                new.marks, new.moved = column.marks, column.moved
            elif not new or new.was != column.marks:
                lost.append(column.label)

        return lost

    def write(self, work):
        """Write what is marked into ports.conf, all of it or nothing.

        Returns what the user should know about it.
        """
        columns = self.changed
        wrong = [text for text in (column.conflict() for column in columns) if text]

        if wrong:
            raise ConfigError("; ".join(wrong))

        names = list(dict.fromkeys(column.switch for column in columns))
        before = {name: set(self.errors(work, name)) for name in names}
        fixed = [column.label for column in columns if column.stops_following]
        work.config.put_ports([(*column.key, column.use, column.line.description if column.line else "") for column in columns])
        notes = []

        if fixed:
            notes.append(f"port {', '.join(fixed)} had all VLANs, now only those marked: a VLAN that is added to the group later is not on it")

        for name in names:
            notes += [f"{name} cannot be deployed like this: {text}" for text in self.errors(work, name) if text not in before[name]]

        return notes

    @staticmethod
    def errors(work, name):
        """Return what stands in the way of a deploy."""
        try:
            return work.plan(name).errors
        except ConfigError as error:
            return [str(error)]
