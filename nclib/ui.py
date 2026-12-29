"""The full screen: a frame, lists, and boxes over them."""

import curses
import os
import shlex
import subprocess
import unicodedata

from . import view
from .config import PORTS_HEAD, SWITCHES_HEAD, VLANS_HEAD, GroupVlan, parse_vid, write_private
from .model import Cancelled, ConfigError, SwitchError

KEYS = """\
Up Down PgUp PgDn Home End   move
Enter   a switch or a stack: its ports; a group: its VLANs
Space   mark a switch, or all of a stack; the commands are for the marked
        ones, or for the row when none is marked
r  R    ask the switch how it is configured; R every switch
p       show what would change, change nothing
u       show what would change, then do it on a yes
t       which port of the stack is in which VLAN
g       the VLAN groups of the switch or the stack
n       a new VLAN group
I       take the VLANs and the ports of the switch into the files
a       add a switch
l       logins: change or clear the password of the switch, and the
        master password
e       edit the files: switches, VLANs, ports
q       quit

In a text:      Left Right Home End move, Backspace Delete remove, Ctrl-U
                clears, Ctrl-K cuts to the end
In the ports:   Space mark, Enter what the marked ports (or the row's) are
                for, d the description of the row's
In the VLANs:   a add, Enter the name and the description

Nothing goes to a switch before you said yes to its list of changes. Each
one is checked afterwards, and only then saved on the switch."""


def text_width(text):
    """Return the columns a text takes: marks over a letter take none."""
    return sum(0 if unicodedata.category(char) in ("Mn", "Me") else 2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def edit_line(value, place, key):
    """Return the line and the place of the cursor after a key."""
    # A letter and the marks over it are passed in one step
    before, after = place - 1, place + 1

    while before > 0 and text_width(value[before]) == 0:
        before -= 1

    while after < len(value) and text_width(value[after]) == 0:
        after += 1

    if key == "left":
        return value, max(0, before)

    if key == "right":
        return value, min(len(value), after)

    if key in ("home", "\x01"):
        return value, 0

    if key in ("end", "\x05"):
        return value, len(value)

    if key == "back" and place > 0:
        return value[:place - 1] + value[place:], place - 1

    if key == "delete":
        return value[:place] + value[after:], place

    # Ctrl-U clears the line, Ctrl-K what is after the cursor
    if key == "\x15":
        return "", 0

    if key == "\x0b":
        return value[:place], place

    if len(key) == 1 and key.isprintable():
        return value[:place] + key + value[place:], place + 1

    return value, place


class Screen:
    """The terminal, with what every page of the program needs."""

    def __init__(self, window, work):
        self.window = window
        self.work = work
        self.note = ""
        self.colours = {view.PLAIN: 0}
        self.backdrop = None
        window.keypad(True)
        curses.curs_set(0)

        if curses.has_colors() and not os.environ.get("NO_COLOR"):
            curses.start_color()
            curses.use_default_colors()

            for number, (name, colour) in enumerate(((view.GOOD, curses.COLOR_GREEN), (view.WARN, curses.COLOR_YELLOW), (view.BAD, curses.COLOR_RED)), 1):
                curses.init_pair(number, colour, -1)
                self.colours[name] = curses.color_pair(number)

        work.ask = lambda title, question: self.prompt(title, question, hidden=True)

    def put(self, row, column, text, style=0):
        """Write text, cut at the right edge."""
        rows, columns = self.window.getmaxyx()

        if 0 <= row < rows and column < columns - 1:
            try:
                self.window.addnstr(row, column, text, columns - 1 - column, style)
            except curses.error:
                # The terminal got smaller while it was drawn
                pass

    def frame(self, title, foot):
        """Draw the frame with its title and the keys at the bottom."""
        self.window.erase()
        rows, columns = self.window.getmaxyx()

        try:
            self.window.border()
            self.window.hline(rows - 3, 1, curses.ACS_HLINE, columns - 2)
            self.window.addch(rows - 3, 0, curses.ACS_LTEE)
            self.window.insch(rows - 3, columns - 1, curses.ACS_RTEE)
        except curses.error:
            return

        self.put(0, 2, f" {title} "[:columns - 4], curses.A_BOLD)
        self.put(rows - 2, 2, foot[:columns - 4])

    def list_page(self, title, foot, head, rows, chosen, marks=()):
        """Draw a list: the heading, the rows, the reason of the row."""
        self.backdrop = (title, foot, head, rows, chosen, marks)
        self.frame(title, foot)
        height, columns = self.window.getmaxyx()
        room = max(1, height - 6)
        width = columns - 4
        indent = "    " if marks is not None else ""
        self.put(1, 2, (indent + head)[:width], curses.A_BOLD)
        top = max(0, min(chosen - room // 2, len(rows) - room))

        for line, (kind, key, text, colour, _) in enumerate(rows[top:top + room]):
            box = ""

            if marks is not None:
                box = "    " if kind == "group" else "[x] " if self.is_marked(kind, key, marks) else "[ ] "

            style = self.colours[colour] | (curses.A_REVERSE if top + line == chosen else 0)
            self.put(2 + line, 2, (box + text)[:width].ljust(width), style)

        words = self.note or (rows[chosen][4] if rows else "")
        self.put(height - 4, 2, words[:width], self.colours[rows[chosen][3]] if rows and not self.note else 0)
        self.window.refresh()

    def is_marked(self, kind, key, marks):
        """Tell whether a row, or all of a stack, is marked."""
        if kind == "stack":
            return all(switch.name in marks for switch in self.work.config.stacks()[key])

        return key in marks

    def redraw(self):
        """Draw the page under a box again."""
        if self.backdrop:
            self.list_page(*self.backdrop)

    def key(self, editing=False):
        """Wait for a key and return its name.

        Right opens a row like Enter does, but not while a text is edited.
        """
        while True:
            try:
                key = self.window.get_wch()
            except curses.error:
                continue

            names = {
                curses.KEY_UP: "up", curses.KEY_DOWN: "down", curses.KEY_PPAGE: "pgup", curses.KEY_NPAGE: "pgdn",
                curses.KEY_HOME: "home", curses.KEY_END: "end", curses.KEY_ENTER: "enter", curses.KEY_BACKSPACE: "back",
                curses.KEY_LEFT: "left", curses.KEY_RIGHT: "right" if editing else "enter", curses.KEY_RESIZE: "resize",
                curses.KEY_DC: "delete",
                "\n": "enter", "\r": "enter", "\x1b": "esc", "\x7f": "back", "\b": "back",
            }
            return names.get(key, key if isinstance(key, str) else "other")

    def move(self, key, chosen, count):
        """Return the row after a key that moves, None for another key."""
        page = max(1, self.window.getmaxyx()[0] - 7)
        steps = {"up": -1, "down": 1, "pgup": -page, "pgdn": page, "home": -count, "end": count}

        if key not in steps:
            return None

        return max(0, min(count - 1, chosen + steps[key]))

    def box(self, title, foot, lines, top=0):
        """Draw a box in the middle; return its place and its inner height."""
        self.redraw()
        rows, columns = self.window.getmaxyx()
        width = min(columns - 4, max([24, len(title) + 6, len(foot) + 4] + [len(text) + 4 for text, _ in lines]))
        height = min(rows - 2, len(lines) + 4)
        inner = max(1, height - 4)
        first, left = (rows - height) // 2, (columns - width) // 2

        for row in range(height):
            self.put(first + row, left, " " * width)

        for row in range(1, height - 1):
            self.window.addch(first + row, left, curses.ACS_VLINE)
            self.window.addch(first + row, left + width - 1, curses.ACS_VLINE)

        for row, start, end in ((0, curses.ACS_ULCORNER, curses.ACS_URCORNER), (height - 3, curses.ACS_LTEE, curses.ACS_RTEE), (height - 1, curses.ACS_LLCORNER, curses.ACS_LRCORNER)):
            self.window.hline(first + row, left, curses.ACS_HLINE, width)
            self.window.addch(first + row, left, start)
            self.window.addch(first + row, left + width - 1, end)

        self.put(first, left + 2, f" {title} "[:width - 4], curses.A_BOLD)
        self.put(first + height - 2, left + 2, foot[:width - 4])

        for row, (text, colour) in enumerate(lines[top:top + inner]):
            self.put(first + 1 + row, left + 2, text[:width - 4], self.colours[colour])

        self.window.refresh()
        return first, left, width, inner

    def show(self, title, lines, confirm=False):
        """Show lines that can be scrolled; return True for a yes."""
        foot = "y to confirm, n or Esc to cancel" if confirm else "Up Down scroll, Esc back"
        lines = [(line, view.PLAIN) if isinstance(line, str) else line for line in lines]
        top = 0

        while True:
            inner = self.box(title, foot, lines, top)[3]
            key = self.key()
            place = self.move(key, top, max(1, len(lines) - inner + 1))

            if place is not None:
                top = place
            elif confirm and key in ("y", "Y"):
                return True
            elif key in ("n", "N", "q", "esc", "left") or (key == "enter" and not confirm):
                return False

    def prompt(self, title, question, value="", hidden=False):
        """Ask for one line; return None when it was cancelled."""
        place = len(value)

        while True:
            shown = "*" * len(value) if hidden else value
            room = max(40, min(70, self.window.getmaxyx()[1] - 10))

            # Of a long line the part around the cursor is shown
            start = max(0, place - (room - 4))
            row, column = self.box(title, "Enter to go on, Esc to cancel", [(question.ljust(room), view.PLAIN), ("> " + shown[start:start + room - 3], view.PLAIN)])[:2]

            try:
                self.window.move(row + 2, column + 4 + text_width(shown[start:place]))
                curses.curs_set(1)
            except curses.error:
                # A tiny window, or a terminal that cannot hide the cursor
                pass

            key = self.key(editing=True)

            try:
                curses.curs_set(0)
            except curses.error:
                pass

            if key == "esc":
                return None

            if key == "enter":
                return value

            value, place = edit_line(value, place, key)

    def say(self, text):
        """Show at once what goes on, in the line under the rows."""
        self.note = text
        self.redraw()

    def edit_file(self, name, head):
        """Open a file in the editor of the user."""
        path = self.work.config.path(name)

        if not os.path.exists(path):
            write_private(path, head)

        curses.def_prog_mode()
        curses.endwin()

        try:
            subprocess.run([*shlex.split(os.environ.get("EDITOR") or "vi"), path], check=False)
        except OSError as error:
            self.note = f"the editor did not start: {error}"

        curses.reset_prog_mode()
        self.window.clear()
        self.window.refresh()
        self.work.config.load()
        self.work.load_cache()


class Overview(Screen):
    """The first page and the pages behind it."""

    def __init__(self, window, work):
        super().__init__(window, work)
        self.marks = set()
        self.chosen = 0

    def targets(self, row):
        """Return the switches a command is for."""
        if self.marks:
            return [name for name in self.work.config.switches if name in self.marks]

        if row and row[0] == "switch":
            return [row[1]]

        if row and row[0] == "stack":
            return [switch.name for switch in self.work.config.stacks()[row[1]]]

        return []

    def stack_of(self, row):
        """Return the stack of a row, None for a group."""
        if not row or row[0] == "group":
            return None

        return row[1] if row[0] == "stack" else self.work.config.switches[row[1]].stack

    def refresh_all(self, names):
        """Ask switches; return those that answered."""
        good = []

        for name in names:
            self.say(f"asking {name}...")

            try:
                self.work.refresh(name)
                good.append(name)
                self.note = ""
            except SwitchError as error:
                self.note = f"{name}: {error}"

                if isinstance(error, Cancelled):
                    break

        return good

    def changes(self, names, do_it):
        """Show what would change, and do it on a yes."""
        good = self.refresh_all(names)

        if not good:
            return

        plans = {name: self.work.plan(name) for name in good}
        lines = [line for name, plan in plans.items() for line in view.plan_lines(name, plan)]
        ready = do_it and good == names and any(plan.steps for plan in plans.values()) and not any(plan.errors for plan in plans.values())

        if not self.show("Make these changes?" if ready else "What would change", lines, confirm=ready) or not ready:
            return

        said = []

        for name, plan in plans.items():
            if not plan.steps:
                continue

            try:
                self.work.apply(name, [step.text for step in plan.steps], lambda text: (said.append((text, view.PLAIN)), self.say(text)))
            except (ConfigError, SwitchError) as error:
                said.append((f"[FAIL] {name}: {error}", view.BAD))
                break

        self.note = ""
        self.show("Done" if said[-1][1] != view.BAD else "Stopped", said)

    def groups(self, stack):
        """Ask for the groups of a stack and write them on every member."""
        members = self.work.config.stacks()[stack]
        there = ", ".join(self.work.config.groups) or "none yet, n makes one"
        value = self.prompt(f"Groups of {stack}", f"With a comma between them. There are: {there}", ",".join(self.work.config.groups_of(members[0])))

        if value is None:
            return

        value = ",".join(group.strip() for group in value.split(",") if group.strip())

        # A member that still had an old group would give it to the whole
        # stack, so all of them get the same line
        for switch in members:
            self.work.config.put_switch(switch.name, switch.address, dict(switch.options, groups=value))

    def add_switch(self):
        """Ask for a new switch."""
        name = self.prompt("Add a switch", "Its name")
        address = self.prompt("Add a switch", f"The address of {name}") if name else None

        if not address:
            return

        stack = self.prompt("Add a switch", "Its stack and number, like st1/2 (empty: a switch alone)")

        if stack is not None:
            self.work.config.put_switch(name, address, {"stack": stack})
            self.login(name)

    def logins(self, name):
        """The menu of the passwords; NAME is None when the row is no switch."""
        keys = []

        if name:
            keys += [("s", f"s  change the user and the password for {name}"), ("c", f"c  clear the password for {name}")]

        if self.work.logins.exists:
            keys += [("m", "m  change the master password"), ("x", "x  clear the master password, and all saved logins with it")]

        lines = [(text, view.PLAIN) for _, text in keys] or [("no logins are saved, choose a switch first", view.PLAIN)]

        if name:
            lines += [("", view.PLAIN), ("This is what netconfig logs in with. The switch itself keeps its password.", view.PLAIN)]

        self.box("Logins", "Esc to cancel", lines)
        key = self.key()

        if key not in [one for one, _ in keys]:
            return

        if key == "s":
            self.login(name)
        elif key == "c":
            found = self.work.forget([name])
            self.note = f"{name}: the password is cleared" if found else f"{name}: no password was saved"
        elif key == "m":
            self.work.change_master()
            self.note = "the master password is changed"
        elif self.show("Clear the master password?", ["All saved switch logins are removed with it.", "They have to be typed again."], confirm=True):
            self.work.clear_master()
            self.note = "the master password and all saved logins are cleared"

    def login(self, name):
        """Ask for the login of a switch, and try it."""
        # First, so that the user and the password come after each other
        self.work.unlock()
        user = self.prompt(f"Login of {name}", f"{name}: the user to log in as", self.work.config.switches[name].options.get("user") or "admin")

        if user and len(user.split()) == 1:
            self.work.new_login(name, user.strip())
            self.refresh_all([name])

    def import_one(self, name):
        """Take the VLANs and ports of a switch into the files."""
        group = self.prompt(f"Import {name}", "The VLAN group its VLANs go into (made when it is not there)", (self.work.config.switches[name].groups or [""])[0])

        if not group:
            return

        self.say(f"asking {name}...")
        odd = self.work.import_switch(name, group)
        self.note = f"{name}: its VLANs are in [{group}]"

        if odd:
            self.note += f", left alone because used in a way of their own: port {', '.join(map(str, odd))}"

    def edit(self):
        """Ask which file to edit."""
        files = {"s": ("switches.conf", SWITCHES_HEAD), "v": ("vlans.conf", VLANS_HEAD), "p": ("ports.conf", PORTS_HEAD)}
        self.box("Edit", "Esc to cancel", [("s  the switches", ""), ("v  the VLAN groups", ""), ("p  the ports", "")])
        key = self.key()

        if key in files:
            self.edit_file(*files[key])

    def ports(self, stack):
        """The page with the ports of a stack."""
        chosen = 0
        marks = set()

        while True:
            head, rows = view.port_rows(self.work, stack)
            title = f"{stack}: {len(rows)} ports" + (f", {len(marks)} marked" if marks else "")
            self.list_page(title, "Space mark, Enter use, d description, Esc back (nothing goes to a switch before u in the overview)", head, rows, chosen, marks)
            self.note = ""
            key = self.key()
            place = self.move(key, chosen, len(rows))

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                return
            elif rows[chosen][0] != "port":
                continue
            elif key == " ":
                marks ^= {rows[chosen][1]}
                chosen = min(chosen + 1, len(rows) - 1)
            elif key == "d":
                self.guard(self.port_text, rows[chosen][1])
            elif key == "enter":
                self.guard(self.port_use, sorted(marks) or [rows[chosen][1]], rows[chosen][1])

    def port_text(self, key):
        """Ask for the description of a port."""
        name, number = key
        line = self.work.config.ports.get(key)
        text = self.prompt(f"Port {number} of {name}", "Its description, kept here only", line.description if line else "")

        if text is not None:
            self.work.config.put_port(name, number, line.text if line else "-", text.strip())

    def port_use(self, keys, row):
        """Ask what ports are for, the same for all of them."""
        line = self.work.config.ports.get(row)
        title = f"Port {row[1]} of {row[0]}" if keys == [row] else f"{len(keys)} marked ports"
        use = self.prompt(title, "trunk, trunk=VID, trunk=none, access=VID, or - to leave it alone", line.text if line else "-")

        if use is None:
            return

        for name, number in keys:
            line = self.work.config.ports.get((name, number))
            self.work.config.put_port(name, number, use.strip() or "-", line.description if line else "")

    def vlans(self, group):
        """The page with the VLANs of a group."""
        chosen = 0

        while True:
            head, rows = view.vlan_rows(self.work, group)
            self.list_page(f"VLAN group {group}: {len(rows)} VLANs", "a add, Enter change, Esc back (e in the overview removes)", head, rows, chosen, None)
            self.note = ""
            key = self.key()
            place = self.move(key, chosen, len(rows)) if rows else None

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                return
            elif key == "a":
                self.guard(self.vlan, group, None)
            elif key == "enter" and rows:
                self.guard(self.vlan, group, rows[chosen][1])

    def vlan(self, group, vid):
        """Ask for a VLAN of a group, a new one without a VID."""
        if vid is None:
            answer = self.prompt("Add a VLAN", "Its id, 1 to 4094")

            if not answer:
                return

            vid = parse_vid(answer.strip(), "VLAN")

            if vid in self.work.config.groups[group]:
                raise ConfigError(f"VLAN {vid} is in the group already")

        old = self.work.config.groups[group].get(vid) or GroupVlan(vid, "", "")
        name = self.prompt(f"VLAN {vid}", "Its name on the switch: 10 letters, digits and _ at most", old.name)
        text = self.prompt(f"VLAN {vid}", "Its description, kept here only", old.description) if name is not None else None

        if text is None:
            return

        if len(name.split()) > 1:
            raise ConfigError("a VLAN name has no spaces")

        self.work.config.put_vlans(group, [GroupVlan(vid, name.strip(), text.strip())])

    def guard(self, what, *args):
        """Do something and show what went wrong in the note line."""
        try:
            what(*args)
        except (ConfigError, SwitchError) as error:
            self.note = str(error)

    def command(self, key, row):
        """Do what a key of the overview says."""
        names = self.targets(row)
        stack = self.stack_of(row)

        if key == "r" and names:
            self.refresh_all(names)
        elif key == "R":
            self.refresh_all(list(self.work.config.switches))
        elif key in ("p", "u") and names:
            self.changes(names, key == "u")
        elif key == "t" and stack:
            self.show(f"VLANs of {stack}", view.table_lines(self.work, stack))
        elif key == "g" and stack:
            self.groups(stack)
        elif key == "n":
            name = self.prompt("New VLAN group", "Its name")

            if name:
                self.work.config.put_vlans(name, [])
        elif key == "I" and row and row[0] == "switch":
            self.import_one(row[1])
        elif key == "a":
            self.add_switch()
        elif key == "l":
            self.logins(row[1] if row and row[0] == "switch" else None)
        elif key == "e":
            self.edit()
        elif key == "?":
            self.show("Keys", KEYS.splitlines())
        elif key == "enter" and row:
            if row[0] == "group":
                self.vlans(row[1])
            else:
                self.ports(stack)
        elif key == " " and row and row[0] != "group":
            found = {switch.name for switch in self.work.config.stacks()[stack]} if row[0] == "stack" else {row[1]}
            self.marks = self.marks - found if found <= self.marks else self.marks | found
            self.chosen += 1

    def loop(self):
        """Show the overview until the user quits."""
        while True:
            head, rows = view.overview(self.work)
            self.marks &= set(self.work.config.switches)
            self.chosen = max(0, min(self.chosen, len(rows) - 1))
            title = f"netconfig: {len(self.work.config.switches)} switches" + (f", {len(self.marks)} marked" if self.marks else "")

            if not rows and not self.note:
                self.note = "no switches yet: a adds one, ? shows the keys"

            self.list_page(title, "Enter open, r ask, p changes, u apply, t table, g groups, I import, a add, l logins, e edit, ? help, q quit", head, rows, self.chosen, self.marks)
            self.note = ""
            key = self.key()
            place = self.move(key, self.chosen, len(rows)) if rows else None

            if place is not None:
                self.chosen = place
            elif key in ("q", "Q"):
                return 0
            else:
                self.guard(self.command, key, rows[self.chosen] if rows else None)


def run(work):
    """Start the full screen."""
    # A lone Esc should not wait for the rest of a key sequence for long
    os.environ.setdefault("ESCDELAY", "50")
    return curses.wrapper(lambda window: Overview(window, work).loop())
