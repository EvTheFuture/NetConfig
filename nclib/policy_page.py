"""The page with the rules of a firewall as a table, a part of the full screen."""

import copy
import curses

from . import view
from .known import name_entries, suggest, value_of
from .lines import KINDS, NAMES, ORDERED, Line
from .model import ConfigError
from .policy import (
    COLUMNS, NEGATED, OBJECTS, TABLES, blank_rule, copy_of, fields_of, negated, switched, table_of, table_rows, takes_objects, values_of, with_cell, with_not,
)
from .view import cell, text_width

TITLES = {"rule": "Rules", "nat": "NAT and port forwards", "mark": "Marks"}
FOOT = "Enter change, a A new, c copy, x on/off, ! not, D remove, + - move, ? keys, Esc back"

KEYS = """\
Arrows  another cell            Home End   the first and the last cell
Enter   change the cell: choose objects, or type a value
Del     empty it, then it is Any
!       all but what is in the cell, and back
n       a new object for the cell: a name for addresses, a service or a time
a  A    a new rule after this one, or before it. It is switched off, x
        switches it on when its cells are right
c       the same rule once more, after this one
x       switch the rule off or on
+  -    move it down or up
f       all fields of the rule in one box
D       remove it
o       the objects: addresses, services and times
p  u    show the changes, deploy them
s       a shell on the device, exit comes back
S       save on the device what it runs now

The first rule that fits decides, from the top to the bottom. Yellow is not on
the device yet. What is under "After the rules" holds for what no rule fits: it
comes from the zones and the forwards."""

# The room of the numbers, and what the widest cells get
NUMBER = 4
WIDEST = {"name": 16, "text": 40}
WIDE = 24


def widths_of(columns, rows):
    """Return how wide each column has to be."""
    found = {}

    for column in columns:
        texts = [item.text for row in rows if row.sort != "head" for item in row.cells.get(column.key, [])]
        found[column.key] = min(WIDEST.get(column.key, WIDE), max([len(column.title)] + [text_width(text) for text in texts]))

    return found


def first_shown(columns, widths, column, room):
    """Return the first column to show, so that the chosen one is seen."""
    first = 0

    while first < column and sum(widths[one.key] + 2 for one in columns[first:column + 1]) > room:
        first += 1

    return first


def height_of(row):
    """Return how many lines a row takes: one for each thing in a cell."""
    return max([1] + [len(items) for items in row.cells.values()])


def item_style(item, row, colours):
    """Return how a thing in a cell looks."""
    if row.sort != "rule" or row.line["off"] or row.line.removed:
        return curses.A_DIM

    if item.sort == "action":
        return colours[view.BAD if item.value in ("drop", "reject") else view.GOOD]

    return curses.A_BOLD if item.sort == "name" else curses.A_DIM if item.sort in ("any", "none") else 0


def cell_words(row, column):
    """Return the chosen cell in words, for the line under the table."""
    names = [f"{item.text}: {item.title}" if item.sort == "name" else item.title for item in row.cells.get(column.key, []) if item.title]
    why = row.why if row.sort != "rule" or row.colour in (view.WARN, view.BAD) else ""
    off = "switched off, x switches it on" if row.sort == "rule" and row.line["off"] and not row.line.removed else ""
    return ". ".join(filter(None, [why if row.colour == view.BAD else "", off, "; ".join(names) or column.help, why if row.colour != view.BAD else ""]))


class PolicyPage:
    """This page. The screen itself is in ui.py."""

    def policy(self, name, table):
        """Let the rules of a device be changed, one cell at a time."""
        columns = COLUMNS[table]
        backdrop = self.backdrop
        column, at = 1, None

        # Where the page was, for when that line is gone
        place = 0
        kept = None

        while name in self.work.config.switches:
            kept = self.up_to_date(kept, table_rows, name, table)
            rows = kept[1]
            places = [index for index, row in enumerate(rows) if row.sort != "head"]
            found = next((index for index in places if at and rows[index].line and rows[index].line.key == at), None)
            place = found if found is not None else min(places, key=lambda index: abs(index - place), default=0)
            row = rows[place] if places else None
            self.draw_policy(name, table, rows, place, column)
            self.note = ""
            at = row.line.key if row and row.line else None
            key = self.page_key(editing=True)
            step = None if key in ("home", "end") else self.move(key, places.index(place), len(places)) if places else None
            sideways = {"left": column - 1, "right": column + 1, "home": 0, "end": len(columns) - 1}

            # Any other key can change what the rows say
            kept = kept if step is not None or key in sideways else None

            if step is not None:
                place = places[step]
                at = rows[place].line.key if rows[place].line else None
            elif key in sideways:
                column = max(0, min(sideways[key], len(columns) - 1))
            elif key in ("esc", "q"):
                self.backdrop = backdrop
                return
            else:
                at = self.policy_key(name, table, row, columns[column], key) or at

    def policy_key(self, name, table, row, column, key):
        """Do what a key says; returns the name of the line to go to."""
        line = row.line if row and row.sort == "rule" else None
        done = []

        def do(what, *args):
            """Do it, an error is told on the page."""
            self.guard(lambda: done.append(what(*args)))

        if key in ("p", "u"):
            self.guard(self.changes, [name], key == "u")
        elif key == "S":
            self.guard(self.save, [name])
        elif key == "s":
            self.guard(self.shell, name)
        elif key == "?":
            self.show("Keys", KEYS.splitlines())
        elif key == "o":
            self.guard(self.objects, name)
        elif key in ("a", "A"):
            do(self.new_rule, name, table, line, key == "a")
        elif row and row.sort == "there" and key == "enter":
            self.guard(self.take, name, row.line)
        elif row and row.sort == "there":
            self.note = f"it is only on {name}: Enter takes it into the files, then it can be changed"
        elif row and row.sort == "fixed" and key == "enter":
            self.guard(self.open_fixed, name, row)
        elif line:
            do(self.rule_key, name, line, column, key)

        return done[0] if done else None

    def open_fixed(self, name, row):
        """Open what a row comes from that is no rule."""
        mine = row.line and any(one.key == row.line.key for one in self.work.config.of_kind(row.line.kind, name))

        if mine:
            self.change_line(name, row.line)
        else:
            self.lines(name, row.line.kind if row.line else "zone")

    def new_rule(self, name, table, near, below):
        """Put a new rule next to another one; returns its name."""
        config = self.work.config
        kinds = TABLES[table]
        kind = near.kind if near else kinds[0]

        if len(kinds) > 1:
            chosen = self.choose("What is new?", [f"A {KINDS[one].one}: {text}" for one, text in zip(kinds, ("from outside to a host inside", "which address the others see"))], kinds.index(kind))

            if chosen is None:
                return None

            kind = kinds[chosen]

        near = near if near and near.kind == kind else None

        # A rule can wait until its cells are right, the others need more
        if kind != "rule":
            return self.add_line(name, kind, (near, below) if near else None)

        if near:
            line = blank_rule(config, name, near)
        else:
            group = self.which_group(name, kind)

            if group is None:
                return None

            line = blank_rule(config, name)
            line.key = f"[{group}]/rule/{line.name}" if group else line.key

        text = self.prompt("A new rule", "Its name", line.name)

        if not text:
            return None

        line.key = line.front + text.strip()

        if line.key in config.lines_of["firewall.conf"]:
            raise ConfigError(f"{line.key} is there already")

        if near:
            config.put_beside(line, near, below)
        else:
            config.put(line)

        self.note = "it is switched off: fill in its cells, then x switches it on"
        return line.key

    def rule_key(self, name, line, column, key):
        """Do what a key says for one rule; returns its name when it is another."""
        config = self.work.config

        if key == "enter":
            return self.change_cell(name, line, column)

        if key == "f":
            return self.change_line(name, line)

        if key == "d":
            self.line_text(line)
        elif key == "D":
            self.remove(line)
        elif key == "x":
            config.put(switched(line, not line["off"]))
        elif key == "c":
            new = copy_of(config, line)
            config.put_beside(new, line)
            self.note = f"{new.name} is the same as {line.name}, so it does nothing until one of them is changed"
            return new.key
        elif key in ("+", "-") and line.kind in ORDERED:
            self.move_rule(name, line, 1 if key == "+" else -1)
        elif key == "!":
            config.put(with_not(line, column.key))
        elif key in ("delete", "back"):
            self.empty_cell(line, column)
        elif key == "n":
            self.object_for(name, line, column)

        return None

    def empty_cell(self, line, column):
        """Take everything out of a cell."""
        fields = fields_of(line.kind, column.key)

        if column.key == "text":
            self.work.config.put(Line(line.kind, line.key, line.options))
        elif takes_objects(line.kind, column.key):
            self.work.config.put(with_cell(line, column.key, []))
        elif not fields or any(KINDS[line.kind].field(field).needed for field in fields):
            raise ConfigError("that cannot be empty, Enter changes it")
        else:
            self.work.config.put(Line(line.kind, line.key, {key: value for key, value in line.options.items() if key not in fields}, line.text))

    def change_cell(self, name, line, column):
        """Ask what a cell gets; returns the name of the line when it changed."""
        key = column.key
        fields = fields_of(line.kind, key)
        line = copy.deepcopy(line)

        # u would remove it: what is changed stays
        line.options.pop("remove", None)

        if key == "text":
            self.line_text(line)
            return None

        if key == "name":
            text = self.prompt(line.key, "Its name", line.name)

            if not text or text.strip() == line.name:
                return None

            old = line.key
            line.key = line.front + text.strip()
            self.finish(name, line, old)
            return line.key

        if not fields:
            raise ConfigError(f"a {KINDS[line.kind].one} has nothing in {column.title}")

        if takes_objects(line.kind, key):
            values = self.ask_objects(name, line, column)

            if values is not None:
                self.work.config.put(with_cell(line, key, values))

            return None

        if len(fields) > 1:
            return self.form(name, line, line.key, only=fields)

        before = dict(line.options)
        wrong = self.edit_field(name, line, KINDS[line.kind].field(fields[0]), False, line.group)

        if wrong:
            raise ConfigError(f"{fields[0]}=: {wrong}")

        if line.options != before:
            self.finish(name, line, line.key)

        return None

    def ask_objects(self, name, line, column):
        """Let the things in a cell be marked; None for Esc."""
        key = column.key
        field = KINDS[line.kind].field(key)
        values = values_of(line, key)

        # With a ! before all of them the list has them without it
        turned = key in NEGATED and bool(values) and all(value.startswith("!") for value in values)
        known = suggest(self.work, name, line, field, lambda kind: self.there(name, kind))
        title = f"{column.title}, {'all but these' if turned else 'any of these'}"
        nothing = [] if key == "service" and line.kind == "redirect" else ["any  everything"]
        known = nothing + [entry for entry in known if value_of(entry) != "any"]
        chosen = self.mark_many(title, known, (negated(values) if turned else values) or (["any"] if nothing else []), "Type another", lambda text: "" if text == "any" else field.wrong(text))

        if chosen is None:
            return None

        chosen = [value for value in chosen if value != "any"]
        return negated(chosen) if turned and chosen else chosen

    def object_for(self, name, line, column):
        """Make a new object and put it into a cell."""
        kind = OBJECTS.get(column.key)

        if not kind or not fields_of(line.kind, column.key):
            raise ConfigError("source, destination, service and time take objects")

        key = self.form(name, Line(kind, "", {}))

        if key:
            self.work.config.put(with_cell(line, column.key, values_of(line, column.key) + [f"@{key}"]))

    def objects(self, name):
        """Choose which objects to look at."""
        chosen = 0
        kinds = list(NAMES)

        while chosen is not None:
            rows = [f"{KINDS[kind].title:<10} {len(name_entries(self.work.config, kind))}" for kind in kinds]
            chosen = self.choose("Objects, the same for all devices", rows, chosen)

            if chosen is not None:
                self.lines(name, kinds[chosen])

    def draw_policy(self, name, table, rows, place, column):
        """Draw the table around the cell that is chosen."""
        self.backdrop = lambda: self.draw_policy(name, table, rows, place, column)
        columns = COLUMNS[table]
        waiting = sum(row.sort == "rule" and row.colour == view.WARN for row in rows)
        title = f"{TITLES[table]} of {name}" + (f", {waiting} not on the device yet: u deploys" if waiting else "")
        self.frame(title + (", NOT SAVED: S saves" if self.work.saved(name)[0] is False else ""), FOOT)
        height, width = self.window.getmaxyx()
        widths = widths_of(columns, rows)
        room = max(1, height - 7)

        # The number and the name stay in sight, the others move
        fixed_room = NUMBER + widths["name"] + 2
        rest = columns[1:]
        first = first_shown(rest, widths, max(0, column - 1), width - 4 - fixed_room)
        spots = {columns[0].key: 2 + NUMBER}
        spot = 2 + fixed_room

        for one in rest[first:]:
            if spot >= width - 3:
                break

            spots[one.key] = spot
            spot += widths[one.key] + 2

        for one in columns:
            if one.key in spots:
                chosen = one is columns[column]
                self.put(1, spots[one.key], one.title[:max(0, width - 2 - spots[one.key])], curses.A_BOLD | (curses.A_REVERSE if chosen else 0))

        if first:
            self.put(1, 2, "<", curses.A_BOLD)

        if rest and rest[-1].key not in spots or spot > width - 1:
            self.put(1, width - 2, ">", curses.A_BOLD)

        lines = []
        chosen_at = 0

        for index, row in enumerate(rows):
            chosen_at = len(lines) if index == place else chosen_at
            lines += [(index, part) for part in range(height_of(row))]

        if not any(row.sort == "rule" for row in rows) and not self.note:
            self.note = "no rule yet: a makes one"

        tall = height_of(rows[place]) if rows else 1
        top = max(0, min(chosen_at - (room - min(tall, room)) // 2, len(lines) - room))

        for spot, (index, part) in enumerate(lines[top:top + room]):
            self.draw_line(2 + spot, rows[index], part, spots, widths, columns[column].key if index == place else "")

        words = self.note or (cell_words(rows[place], columns[column]) if rows and rows[place].sort != "head" else "")
        self.put(height - 5, 2, words[:width - 4], 0 if self.note or not rows else self.colours[rows[place].colour])

    def draw_line(self, spot, row, part, spots, widths, chosen):
        """Draw one line of a row; CHOSEN is its column with the cursor."""
        width = self.window.getmaxyx()[1]

        if row.sort == "head":
            self.put(spot, 2, f"{row.label} ".ljust(width - 4, "-"), curses.A_BOLD)
            return

        if part == 0:
            sign = "-" if row.sort == "rule" and row.line.removed else "x" if row.sort == "rule" and row.line["off"] else "*" if row.colour == view.WARN and row.sort == "rule" else ""
            self.put(spot, 2, f"{f'{row.number or chr(32)}{sign}':<{NUMBER}}", self.colours[row.colour] | curses.A_BOLD)

        for key, place in spots.items():
            items = row.cells.get(key, [])
            item = items[part] if part < len(items) else None
            style = item_style(item, row, self.colours) if item else 0
            text = cell(item.text if item else "", widths[key])
            self.put(spot, place, text[:max(0, width - 2 - place)], style | (curses.A_REVERSE if key == chosen else 0))


def is_table(kind):
    """Tell whether the lines of a kind are shown as a table."""
    return bool(table_of(kind))
