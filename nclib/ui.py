"""The full screen: a frame, lists, and boxes over them."""

import contextlib
import curses
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

from . import view
from .backup_pages import BackupPages
from .busy import BusyBox
from .config import NAME_RE, PORTS_HEAD, SWITCHES_HEAD, VLANS_HEAD, GroupVlan, Port, clean_folder, group_name, number_list, parse_vid, state_dir, write_private, wrong_group_name
from .desk import LOOKING, Desk
from .detect import ODD_CERTIFICATE, detect
from .drivers import driver_of, labels, user_of
from .grid import first_untagged
from .grid_page import GridPage
from .known import ALONE, folder_entries, folder_names, gateway_entries, group_entries, in_columns, jump_entries, location_entries, management_entries, position_entries, value_of
from .lines import OWN_INTRO, ROUTERS, head_of, owner_of, place_of
from .model import TAGGED, UNTAGGED, ConfigError, Stopped, SwitchError
from .move import Move, place_now, read_target, stopped
from .pages import RouterPages
from .places import find_cities
from .plan import port_after
from .routes import Route, write_routes
from .task_pages import IDLE_MS, TICK_MS, TaskPages
from .view import cell, text_width

# So many seconds the switches have to end their sessions, when it quits
GOODBYE_S = 5

KEYS = """\
Up Down PgUp PgDn Home End   move
Enter   a device or a stack: its ports; a group: its VLANs; an OpenWrt
        device: its ports, networks, WiFi, WireGuard and firewall; a Linux
        host: its interfaces, bridges and firewall
Space   mark a device, or all of a stack or a folder; the commands are for
        the marked ones, or for the row when none is marked
o       the folder of the device, the stack, the VLAN group or the marked
        devices, like A/B/C
        with as many levels as you like. On a folder: move it into another
        one, N gives it another name
        Enter folds a folder and opens it, Left folds the one the row is in
r  R    ask the device how it is configured; R every device. It goes on in
        the background, Esc stops it
v       the tasks: what goes on in the background, how far it is, and how it
        ended. Enter opens one, x stops one that only asks. On every page
p       show what would change, change nothing
f       the files that a deploy and a save would write on the OpenWrt device or
        Linux host, like the interfaces and the firewall: what is different in
        them, red is now and green is new. f there shows them as a whole
u       show what would change, then deploy it: with or without saving it on
        the device
s       a shell on the OpenWrt device or Linux host of the row, with the login
        and the way that netconfig has for it. exit or Ctrl-D comes back
S       save on the device what it runs now. SAVED is NO when that is not
        what it was last saved with from here, ? when that is not known
b  B    the backups of the device: make one, compare, restore, export; on a
        VLAN group those of all. B makes a backup of every device now
t       the grid: which port of the stack is in which VLAN, and change it
g       the VLAN groups of the device or the stack
N       another name for the device, or on the row of a stack for the stack.
        It is kept here only, all that is known of the device goes along
n       a new VLAN group, on a folder in that
I       take the VLANs and the ports of the device into the files, of an
        OpenWrt device all the rest too. Only reads it
C       copy: give this switch the VLANs and the ports of another one, in the
        files. Change there what has to be different, u deploys it
a       add a device, by its name and address. netconfig finds out what kind
        it is, and asks only when that is not clear
i       about the device: where it is, its model, firmware, addresses and
        more, as it said the last time. l there sets the location, p
        the position on the map of the web page, on a folder that of the folder
m       move an Omada switch: another address and another management VLAN in
        one go
w       the way to the device: through jump hosts, and other addresses that
        are tried when the usual one does not answer
l       logins: change or clear the password of the device, and the
        master password
e       edit the files
q       quit

While a task goes on in a box, b leaves it alone: it goes on in the
background, and the line at the bottom of every page has how far it is. Tasks
for different devices go on side by side, one for a device that is busy waits
for its turn. A change at a device cannot be stopped halfway, and q waits for
it when you want that.

In a text:      Left Right Home End move, Backspace Delete remove, Ctrl-U
                clears, Ctrl-K cuts to the end
In a list:      Up Down move, Enter choose. With [ ] in front more than one
                can be chosen: Space marks, Enter is done
In the ports:   Space mark, Enter choose the VLANs of the marked ports (or
                the row's), d the description of the row's, t the grid, p and
                u as here.
                Yellow is not on the device yet: now -> after u
In the grid:    arrows move, a makes a cell U and leaves the other U of the
                port, Space makes a cell T (tagged), U (untagged) or
                empty; t, u and Del do it at once. A port has one U: a new
                one takes the old one off. * is not set yet, Enter sets all
                of it. Yellow is not on the device yet, - is a VLAN that
                the port leaves: p shows the changes and deploys them
In the VLANs:   a add, d the description, Enter the name and the description
Of OpenWrt and Linux hosts:
                a add, Enter change, d the description, D remove, P the
                password of a WiFi network, c the file for a phone.
                "not here" is on the device only: Enter takes it into the
                files
In the rules of a firewall, NAT and marks:
                arrows move, Enter changes the cell, a adds a rule after the
                row, x switches it off or on, c copies it, + and - move it,
                ! is all but what is in the cell. ? shows all of the keys

Of the backups: b makes one, Enter shows what can be done with the row: c
                compare, r restore, x export, D delete. E encrypts all that
                are not yet

Nothing goes to a device before you said yes to its list of changes. Each
one is checked afterwards. Without saving, a restart of the device can take
it back to how it was. An OpenWrt device takes a change back by itself when
netconfig does not reach it any more."""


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

    def __init__(self, window, desk):
        self.window = window
        self.desk = desk
        self.work = work = desk.work
        self.note = ""

        # The note that the page shows, which stays when it is drawn again
        self.noted = ""

        # The last note that is an error, which looks different from others
        self.trouble = ""

        # The rows that a box covers, the task that is followed in one, and
        # what was taken in of the tasks
        self.covered = (0, 0)
        self.followed = None
        self.news = 0

        # Whether the page with all tasks is there
        self.listed = False

        # Whether a key is waited for that often only to follow a task
        self.following = False
        self.colours = dict.fromkeys((view.PLAIN, view.GOOD, view.WARN, view.BAD), 0)
        self.backdrop = None
        self.waiting = False
        window.keypad(True)
        self.cursor(0)

        if curses.has_colors() and not os.environ.get("NO_COLOR"):
            curses.start_color()
            curses.use_default_colors()

            for number, (name, colour) in enumerate(((view.GOOD, curses.COLOR_GREEN), (view.WARN, curses.COLOR_YELLOW), (view.BAD, curses.COLOR_RED)), 1):
                curses.init_pair(number, colour, -1)
                self.colours[name] = curses.color_pair(number)

        work.tell = self.say
        work.ask = self.ask
        work.meanwhile = self.let_ask

    def ask(self, title, question):
        """Ask for a password, and take the box away before it goes on."""
        if self.is_doing():
            return self.doing.ask(title, question)

        try:
            return self.prompt(title, question, hidden=True)
        finally:
            self.redraw()
            self.window.refresh()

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
        self.noted = self.note
        self.covered = (0, 0)
        self.window.erase()
        rows, columns = self.window.getmaxyx()

        try:
            self.window.border()

            # Under this line are the status of the tasks and the keys
            self.window.hline(rows - 4, 1, curses.ACS_HLINE, columns - 2)
            self.window.addch(rows - 4, 0, curses.ACS_LTEE)
            self.window.insch(rows - 4, columns - 1, curses.ACS_RTEE)
        except curses.error:
            return

        self.put(0, 2, f" {title} "[:columns - 4], curses.A_BOLD)
        self.put(rows - 2, 2, foot[:columns - 4])
        self.draw_status()

    def list_page(self, title, foot, head, rows, chosen, marks=()):
        """Draw a list: the heading, the rows, the reason of the row."""
        self.backdrop = lambda: self.list_page(title, foot, head, rows, chosen, marks)
        self.frame(title, foot)
        height, columns = self.window.getmaxyx()
        room = max(1, height - 7)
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

        self.put_note(rows[chosen][4] if rows else "", self.colours[rows[chosen][3]] if rows else 0)

    def put_note(self, words, style):
        """Draw the line below the list: the note, or WORDS when there is none."""
        rows, columns = self.window.getmaxyx()
        width = columns - 4

        if self.note and self.note == self.trouble:
            # An error is a bar over the whole line
            self.put(rows - 5, 2, f" {self.note}"[:width].ljust(width), self.colours[view.BAD] | curses.A_REVERSE | curses.A_BOLD)
        else:
            self.put(rows - 5, 2, (self.note or words)[:width], 0 if self.note else style)

    def note_trouble(self, text):
        """Tell an error in the line below the list, without a box.

        That is for what happened in the background: a box would be in the way
        of what the user does right now.
        """
        self.note = self.trouble = text

    def tell_trouble(self, text, title="That did not work"):
        """Tell an error in a box, as an answer to what the user just did.

        It stays in the line below the list after that, until the next key.
        """
        # A key that was pressed too often would close it unread
        self.flush()
        self.show(title, self.whole([(line, view.BAD) for line in text.splitlines()]), bad=True)
        self.note_trouble(text)

    def is_marked(self, kind, key, marks):
        """Tell whether a row, or all of a stack or a folder, is marked."""
        if kind == "stack":
            return all(switch.name in marks for switch in self.work.config.stacks()[key])

        if kind == "folder":
            # There may be VLAN groups only in it, which have no mark
            return bool(self.inside.get(key)) and all(name in marks for name in self.inside[key])

        return key in marks

    def redraw(self):
        """Draw the page under a box again."""
        if self.backdrop:
            self.backdrop()

    def key(self, editing=False):
        """Show what was drawn, wait for a key and return its name.

        Only here the terminal gets the page, with the boxes over it: so just
        what is different on it is written, and nothing flickers.

        Right opens a row like Enter does, but not while a text is edited.
        """
        self.window.refresh()

        while True:
            self.window.timeout(TICK_MS if self.following or self.desk.live else IDLE_MS if self.waiting else -1)

            try:
                key = self.window.get_wch()
            except curses.error:
                # No key was pressed
                if self.waiting and self.meanwhile():
                    return "changed"

                if self.following:
                    return "tick"

                self.draw_status()
                self.window.refresh()
                continue

            names = {
                curses.KEY_UP: "up", curses.KEY_DOWN: "down", curses.KEY_PPAGE: "pgup", curses.KEY_NPAGE: "pgdn",
                curses.KEY_HOME: "home", curses.KEY_END: "end", curses.KEY_ENTER: "enter", curses.KEY_BACKSPACE: "back",
                curses.KEY_LEFT: "left", curses.KEY_RIGHT: "right" if editing else "enter", curses.KEY_RESIZE: "resize",
                curses.KEY_DC: "delete",
                "\n": "enter", "\r": "enter", "\x1b": "esc", "\x7f": "back", "\b": "back",
            }
            return names.get(key, key if isinstance(key, str) else "other")

    def page_key(self, editing=False, live=False):
        """The same for a page without a box over it.

        When another netconfig, an editor or a task changed something
        meanwhile it returns too, so that the page is drawn again as it is
        now. With LIVE that is all the time while tasks go on.
        """
        self.waiting = True
        self.following = live and bool(self.desk.live)

        try:
            key = self.key(editing)
        finally:
            self.waiting = self.following = False

        # The tasks are there on every page
        if key == "v" and not live:
            self.tasks()
            return "changed"

        return key

    def follow_key(self):
        """The same for a box that follows a task: "tick" is for no key."""
        self.following = True

        try:
            return self.key()
        finally:
            self.following = False

    def move(self, key, chosen, count):
        """Return the row after a key that moves, None for another key."""
        page = max(1, self.window.getmaxyx()[0] - 8)
        steps = {"up": -1, "down": 1, "pgup": -page, "pgdn": page, "home": -count, "end": count}

        if key not in steps:
            return None

        return max(0, min(count - 1, chosen + steps[key]))

    def up_to_date(self, kept, make, *args):
        """Return what a page shows, as (news, what MAKE(work, *args) gives).

        To compare all devices with the files takes its time, far too much for
        every line that the cursor moves. So KEPT, from the last time, stays
        when there is one and no task found out anything since.
        """
        # Before the rest: what comes in meanwhile is for the next time
        news = self.desk.news

        if kept and kept[0] == news:
            return kept

        return news, make(self.work, *args)

    def box(self, title, foot, lines, top=0, chosen=None, bad=False):
        """Draw a box in the middle; return its place and its inner height.

        With BAD its frame has the colour of an error.
        """
        self.redraw()
        rows, columns = self.window.getmaxyx()
        width = min(columns - 4, max([24, len(title) + 6, len(foot) + 4] + [text_width(text) + 4 for text, _ in lines]))
        height = min(rows - 2, len(lines) + 4)
        inner = max(1, height - 4)
        first, left = (rows - height) // 2, (columns - width) // 2
        self.covered = (first, first + height)
        edge = self.colours[view.BAD] | curses.A_BOLD if bad else 0

        for row in range(height):
            self.put(first + row, left, " " * width)

        for row in range(1, height - 1):
            self.window.addch(first + row, left, curses.ACS_VLINE, edge)
            self.window.addch(first + row, left + width - 1, curses.ACS_VLINE, edge)

        for row, start, end in ((0, curses.ACS_ULCORNER, curses.ACS_URCORNER), (height - 3, curses.ACS_LTEE, curses.ACS_RTEE), (height - 1, curses.ACS_LLCORNER, curses.ACS_LRCORNER)):
            self.window.hline(first + row, left, curses.ACS_HLINE, width, edge)
            self.window.addch(first + row, left, start, edge)
            self.window.addch(first + row, left + width - 1, end, edge)

        self.put(first, left + 2, f" {title} "[:width - 4], edge | curses.A_REVERSE if bad else curses.A_BOLD)
        self.put(first + height - 2, left + 2, foot[:width - 4])

        for row, (text, colour) in enumerate(lines[top:top + inner]):
            style = self.colours[colour] | (curses.A_REVERSE if top + row == chosen else 0)
            self.put(first + 1 + row, left + 2, text[:width - 4], style)

        return first, left, width, inner

    def show(self, title, lines, confirm=False, answers="", leave="cancel", bad=False):
        """Show lines that can be scrolled; return True for a yes.

        ANSWERS is what to say about other keys than y, like "d deploy, s
        save": then the key is returned. LEAVE is what Esc does then. BAD is
        for lines about an error.
        """
        foot = f"{answers}, Esc {leave}" if answers else "y to confirm, n or Esc to cancel" if confirm else "Enter or Esc closes this" if bad else "Up Down scroll, Esc back"
        keys = [answer.split()[0] for answer in answers.split(", ") if answer]
        lines = [(line, view.PLAIN) if isinstance(line, str) else line for line in lines]
        top = 0

        while True:
            inner = self.box(title, foot, lines, top, bad=bad)[3]
            key = self.key()
            place = self.move(key, top, max(1, len(lines) - inner + 1))

            if place is not None:
                top = place
            elif key in keys:
                return key
            elif confirm and key in ("y", "Y"):
                return True
            elif key in ("n", "N", "q", "esc", "left") or (key == "enter" and not confirm and not keys):
                return False

    def list_box(self, title, foot, options, chosen, apart=None, notes=()):
        """Draw a box with lines to choose from, with room around them.

        The options from the number APART on are of another sort: an empty
        line is before them. NOTES are lines under all of them.
        """
        width = max(text_width(option) for option in options)
        lines = [(f" {cell(option, width)} ", view.PLAIN) for option in options]
        lines += [(f" {note}" if note else "", view.PLAIN) for note in ("", *notes)] if notes else []

        if apart and apart < len(options):
            lines.insert(apart, ("", view.PLAIN))
            chosen += chosen >= apart

        room = max(1, self.window.getmaxyx()[0] - 6)

        # In a low window the lines themselves need it
        if len(lines) + 2 <= room:
            lines = [("", view.PLAIN), *lines, ("", view.PLAIN)]
            chosen += 1

        self.box(title, foot, lines, max(0, min(chosen - room // 2, len(lines) - room)), chosen)

    def choose(self, title, options, chosen=0, keys="", notes=(), apart=None):
        """Let one of some lines be chosen; return its number or None.

        KEYS has a letter for each line that chooses it at once. For NOTES and
        APART see list_box.
        """
        while True:
            self.list_box(title, "Up Down move, Enter choose, Esc cancel", options, chosen, apart, notes)
            key = self.key()
            place = self.move(key, chosen, len(options))

            if place is not None:
                chosen = place
            elif key == "enter":
                return chosen
            elif key in tuple(keys):
                return keys.index(key)
            elif key in ("esc", "left", "q"):
                return None

    def pick(self, title, question, known, value="", only=False, empty=False, other="Type another", none="(empty)", names=None):
        """Let one of the known values be chosen, or type another one.

        ONLY is for when there are no others, EMPTY for when none is fine.
        OTHER and NONE are the texts of these two rows. NAMES is what to show
        for the values, when that is not the values themselves.
        """
        if not known:
            return self.prompt(title, question, value)

        rows = in_columns(known, names) + ([] if only else [other]) + ([none] if empty else [])
        values = [value_of(entry) for entry in known]
        now = values.index(value) if value in values else len(known) if value and not only else 0
        chosen = self.choose(question, rows, now, apart=len(known))

        if chosen is None:
            return None

        if chosen < len(known):
            return values[chosen]

        if empty and chosen == len(rows) - 1:
            return ""

        # What is known already does not have to be typed
        return self.prompt(title, question, "" if value in values else value)

    def mark_many(self, title, known, marked, other=None, wrong=None):
        """Let some of the known values be marked; return them, None for Esc.

        OTHER is the text of the row to type more, WRONG tells what is wrong
        with what was typed.
        """
        rows = dict(zip(map(value_of, known), in_columns(known)))
        rows.update({value: value for value in marked if value not in rows})
        marked = list(marked)
        touched = bool(marked)
        chosen = next((index for index, value in enumerate(rows) if value in marked), 0)

        while True:
            values = list(rows)
            lines = [f"[{'x' if value in marked else ' '}] {rows[value]}" for value in values] + ([f"    {other}..."] if other else [])
            foot = "Space mark, Enter done, Esc cancel" if touched else "Enter choose, Space mark more than one, Esc cancel"
            self.list_box(title, foot, lines, chosen, len(values))
            key = self.key()
            place = self.move(key, chosen, len(lines))

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                return None
            elif key in (" ", "enter") and chosen == len(values):
                for value in self.type_more(title, other, wrong):
                    rows.setdefault(value, value)
                    marked = self.with_mark(marked, value)
                    touched = True
                    chosen = list(rows).index(value)
            elif key == " ":
                value = values[chosen]
                marked = [one for one in marked if one != value] if value in marked else self.with_mark(marked, value)

                # Not on the last row: Enter would ask for more there
                chosen = min(chosen + 1, len(values) - 1)
                touched = True
            elif key == "enter":
                # Who marked nothing means the row
                return marked if touched else [values[chosen]]

    @staticmethod
    def with_mark(marked, value):
        """Return the marks with one more; "all" does not go with others."""
        if value in marked:
            return marked

        return [value] if value in ALONE else [one for one in marked if one not in ALONE] + [value]

    def type_more(self, title, question, wrong):
        """Ask for more values, with commas, until they are right."""
        text = ""
        error = ""

        while True:
            text = self.prompt(title, error or question, text, wrong=bool(error))
            values = [value.strip() for value in (text or "").split(",") if value.strip()]
            error = wrong(",".join(values)) if values and wrong else ""

            if not error:
                return values

    def mark_vlans(self, title, lines, marks, first):
        """Let VLANs be marked; return the marks by id, None for Esc.

        LINES has the text of each VLAN by its id, FIRST is the untagged one
        with the PVID. With the marks that one is returned.
        """
        vids = sorted(lines)
        marks = {vid: mark for vid, mark in marks.items() if vid in lines}
        chosen = 0

        while True:
            tagged = sum(mark == TAGGED for mark in marks.values())
            untagged = [vid for vid, mark in marks.items() if mark == UNTAGGED]
            first = first_untagged(marks, first)
            rows = [(f"[{marks.get(vid, ' ')}] {lines[vid]}".ljust(60) + ("PVID" if vid == first and len(untagged) > 1 else "    "), view.PLAIN) for vid in vids]
            room = max(1, self.window.getmaxyx()[0] - 6)
            top = max(0, min(chosen - room // 2, len(rows) - room))
            self.box(f"{title}: {tagged} tagged", "Space tagged or not, u untagged, a untagged too, Enter done, Esc cancel", rows, top, chosen)
            key = self.key()
            place = self.move(key, chosen, len(rows))
            vid = vids[chosen]

            if place is not None:
                chosen = place
            elif key == " ":
                marks[vid] = None if marks.get(vid) == TAGGED else TAGGED
                marks = {one: mark for one, mark in marks.items() if mark}
                chosen = min(chosen + 1, len(rows) - 1)
            elif key == "a" or key == "u" and len(untagged) > 1 and vid != first:
                # With several untagged ones u gives another one the PVID
                first = vid if key == "u" and vid in untagged else first

                if key == "a" and vid in untagged:
                    del marks[vid]
                else:
                    marks[vid] = UNTAGGED
            elif key == "u" and vid in untagged:
                del marks[vid]
            elif key == "u":
                marks = {one: mark for one, mark in marks.items() if mark == TAGGED and one != vid}
                marks[vid] = UNTAGGED
            elif key == "enter" and marks:
                return marks, first
            elif key in ("esc", "left", "q"):
                return None

    def cursor(self, shown):
        """Show or hide the cursor, where the terminal can do that."""
        try:
            curses.curs_set(shown)
        except curses.error:
            pass

    def prompt(self, title, question, value="", hidden=False, wrong=False):
        """Ask for one line; return None when it was cancelled.

        WRONG is for when the question tells what is wrong with the line.
        """
        self.cursor(1)

        try:
            return self.read_line(title, question, value, hidden, wrong)
        finally:
            self.cursor(0)

    def read_line(self, title, question, value, hidden, wrong):
        """Let a line be edited until Enter or Esc."""
        place = len(value)

        while True:
            shown = "*" * len(value) if hidden else value
            room = max(40, min(70, self.window.getmaxyx()[1] - 10))

            # Of a long line the part around the cursor is shown
            start = max(0, place - (room - 4))
            asked = self.whole([(question.ljust(room), view.BAD if wrong else view.PLAIN)])
            row, column = self.box(title, "Enter to go on, Esc to cancel", [*asked, ("> " + shown[start:start + room - 3], view.PLAIN)], bad=wrong)[:2]

            try:
                self.window.move(row + 1 + len(asked), column + 4 + text_width(shown[start:place]))
            except curses.error:
                # The window is too small for it
                pass

            key = self.key(editing=True)

            if key == "esc":
                return None

            if key == "enter":
                return value

            value, place = edit_line(value, place, key)

    def say(self, text):
        """Show what goes on, in the box that is there for it."""
        if self.is_doing():
            self.doing.say(text)
        else:
            self.note = text

    def let_ask(self):
        """Let another task ask, while its answer is waited for."""
        if self.is_doing():
            # The screen does that as long as it waits
            self.doing.check()
        else:
            self.answer_tasks()

    @contextlib.contextmanager
    def aside(self):
        """Leave the terminal to another program for a while."""
        curses.def_prog_mode()
        curses.endwin()

        try:
            yield
        finally:
            curses.reset_prog_mode()
            self.window.clear()
            self.window.refresh()

    def edit_file(self, name, head):
        """Open a file in the editor of the user."""
        path = self.work.config.path(name)

        if not os.path.exists(path):
            write_private(path, head)

        failed = ""

        with self.aside():
            try:
                subprocess.run([*shlex.split(os.environ.get("EDITOR") or "vi"), path], check=False)
            except OSError as error:
                failed = f"the editor did not start: {error}"

        if failed:
            self.tell_trouble(failed)

        told = len(self.work.config.told)
        self.work.config.load()
        self.work.load_cache()
        self.note = "; ".join(self.work.config.told[told:]) or self.note


class Overview(BackupPages, BusyBox, GridPage, RouterPages, TaskPages, Screen):
    """The first page and the pages behind it."""

    def __init__(self, window, desk):
        super().__init__(window, desk)
        self.note = "; ".join(self.work.config.told)
        self.marks = set()
        self.chosen = 0

        # The switches in each folder, those that are folded, and the row to
        # go to when the rows are others after a command
        self.inside = {}
        self.folded = read_folded()
        self.seek = None

    def targets(self, row):
        """Return the switches a command is for."""
        if self.marks:
            return [name for name in self.work.config.switches if name in self.marks]

        return self.members_of(row)

    def members_of(self, row):
        """Return the switches of a row, none for a VLAN group."""
        if row and row[0] == "switch":
            return [row[1]]

        if row and row[0] == "stack":
            return [switch.name for switch in self.work.config.stacks()[row[1]]]

        return self.work.config.in_folder(row[1]) if row and row[0] == "folder" else []

    def one_of(self, row):
        """Return the switch of a row, also of a stack with only one."""
        members = self.members_of(row)

        if len(members) != 1:
            raise ConfigError("a shell is for one device, choose its row first")

        return members[0]

    def stack_of(self, row):
        """Return the stack of a row, None for a folder or a group."""
        if not row or row[0] in ("folder", "group"):
            return None

        return row[1] if row[0] == "stack" else self.work.config.switches[row[1]].stack

    def changes(self, names, do_it):
        """Show what would change, and with DO_IT do it on a yes."""
        job = self.desk.changes(names)
        job.offer = do_it
        self.open_task(job)

    def move_switch(self, name):
        """Ask for another address and management VLAN, show it and do it."""
        # The questions are about how it is now, so this has to be waited for
        if not self.open_task(self.desk.ask_now(name), back=False):
            return

        state = self.work.states[name]
        now = place_now(state)
        title = f"Move {name}"

        if not now:
            raise SwitchError(f"{name} did not tell which address it has")

        address, gateway, vid = str(now.address), now.gateway, str(now.vid)
        wrong = ""

        while True:
            address = self.prompt(title, wrong or f"The NEW address, as ADDRESS/LENGTH (now {now.address})", address, wrong=bool(wrong))

            if address is None:
                return

            try:
                network = read_target(address, "", vid).address.network
                break
            except ConfigError as error:
                wrong = str(error)

        # The old one does not fit another network
        if gateway and ipaddress.ip_address(gateway) not in network:
            gateway = ""

        gateway = self.pick(title, f"The NEW gateway (now {now.gateway or 'none'})", gateway_entries(self.work, network), gateway, empty=True, none="No gateway, only this network reaches it")
        known = management_entries(self.work, name, state)

        # With 802.1Q off there is no VLAN to choose
        if gateway is not None and known:
            vid = self.pick(title, f"The NEW management VLAN (now {now.vid})", known, vid, only=True)

        if gateway is None or vid is None:
            return

        move = Move(self.work, name, read_target(address, gateway, vid))
        lines, errors = move.check(state)
        shown = [(line, view.WARN if line.startswith("NOTE") else view.PLAIN) for line in lines] + ([("", view.PLAIN)] if lines and errors else []) + [(line, view.BAD) for line in stopped(errors)]

        if errors:
            self.show(f"{name} is NOT moved", shown, bad=True)
            return

        answer = self.show(f"{title}?", shown, answers="m move, S move and save on the device")

        if not answer:
            return

        self.open_task(self.desk.move_now(name, move.target, answer == "S"))

    def save(self, names):
        """Save the settings on switches, on a yes."""
        lines = [(name + ": " + {True: "saved already", False: "not saved, changed: " + ", ".join(differ), None: "not known if it is saved"}[saved], view.PLAIN) for name in names for saved, differ in [self.work.saved(name)]]
        lines += [("", view.PLAIN), ("What each device runs now is what it starts with from then on.", view.PLAIN)]

        if self.show("Save on the device?", lines, confirm=True):
            self.open_task(self.desk.save(names))

    def shell(self, name):
        """Open a shell on a device, and come back when it is over."""
        job = self.desk.shell(name)
        good = self.open_task(job, back=False)
        driver, job.way = job.way, None

        # It can be there in time although the user wanted to stop it
        if not driver or not good:
            self.work.leave(driver)
            return

        try:
            with self.aside():
                print(f"Shell on {name}, exit or Ctrl-D goes back to netconfig", flush=True)

                if not driver.terminal():
                    # What ssh said would be gone with the next page
                    print("\nThe shell ended with an error. Enter goes back to netconfig", flush=True)

                    with contextlib.suppress(EOFError, KeyboardInterrupt):
                        input()
        finally:
            self.work.leave(driver)

        self.note = f"back from {name}. r asks it, when something was changed there"

    def groups(self, stack):
        """Ask for the groups of a stack and write them on every member."""
        members = self.work.config.stacks()[stack]
        config = self.work.config
        known = group_entries(config)
        title = f"Groups of {stack}"

        if known:
            value = self.mark_many(title, known, config.groups_of(members[0]), "A new group", self.wrong_vlan_groups)
        else:
            value = self.type_more(title, "The name of a new group, there is none yet", self.wrong_vlan_groups) or None

        if value is None:
            return

        for group in value:
            if group not in config.groups:
                config.put_vlans(group, [])

        value = ",".join(value)

        # A member that still had an old group would give it to the whole
        # stack, so all of them get the same line
        for switch in members:
            self.work.config.put_switch(switch.name, switch.address, dict(switch.options, groups=value))

    @staticmethod
    def wrong_vlan_groups(text):
        """Return what is wrong with names of VLAN groups, or an empty text."""
        return next(filter(None, map(wrong_group_name, text.split(","))), "")

    def new_group(self, folder):
        """Ask for the name of a new VLAN group, until it is right."""
        name = ""
        wrong = ""

        while True:
            name = self.prompt("New VLAN group" + (f" in {folder}" if folder else ""), wrong or "Its name", name, wrong=bool(wrong))

            if not name or not name.strip():
                return

            wrong = wrong_group_name(name) or (f"There is a VLAN group {name.strip()} already" if group_name(name) in self.work.config.groups else "")

            if not wrong:
                break

        self.work.config.put_vlans(name, [], folder)
        self.open_folder(folder)
        self.seek = ("group", group_name(name))

    @staticmethod
    def wrong_groups(text):
        """Return what is wrong with names of groups, or an empty text."""
        good = all(NAME_RE.match(name) for name in text.split(","))
        return "" if good else "The name of a group has letters, digits and _ . - only"

    def set_folder(self, names, row):
        """Ask for the folder of switches or a VLAN group, or of a folder."""
        config = self.work.config

        # Of a folder itself, not of all in it: the folders below it stay
        moved = row[1] if row and row[0] == "folder" and not self.marks else ""
        group = row[1] if row and row[0] == "group" and not self.marks else ""
        what = moved or group or (self.stack_of(row) if not self.marks else names[0] if len(names) == 1 else f"{len(names)} devices")
        now = {moved.rpartition("/")[0]} if moved else {config.group_folders.get(group, "")} if group else {config.folder_of(config.switches[name].stack) for name in names}
        known = [entry for entry in folder_entries(config) if not moved or not f"{value_of(entry)}/".startswith(moved + "/")]
        question = f"The folder that {what} goes into" if known or moved else "Its name. Levels have a / between them, like A/B/C"
        folder = self.pick(f"Folder of {what}", question, known, now.pop() if len(now) == 1 else "", empty=True, other="A new folder, like A/B/C", none="(none, at the top)", names=folder_names(known))

        if folder is None:
            return

        if moved:
            self.move_folder(moved, f"{folder}/{moved.rpartition('/')[2]}")
        else:
            if group:
                config.put_folders({}, {group: folder})
            else:
                config.put_folder(names, folder)

            self.open_folder(clean_folder(folder))

    def rename_folder(self, old):
        """Ask for another name of a folder, until it is right."""
        upper, _, name = old.rpartition("/")
        wrong = ""

        while True:
            name = self.prompt(f"Rename the folder {old}", wrong or "Its new name, kept here only", name, wrong=bool(wrong))

            if name is None:
                return

            new = f"{upper}/{name}"
            wrong = "The name has no /, o moves the folder into another one" if "/" in name else self.work.config.wrong_folder(old, new) if name.strip() else "A folder needs a name"

            if not wrong:
                break

        self.move_folder(old, new)

    def move_folder(self, old, new):
        """Give a folder another path, and keep it chosen and folded."""
        new = clean_folder(new)
        self.work.config.move_folder(old, new)
        self.folded = {new + folder[len(old):] if f"{folder}/".startswith(old + "/") else folder for folder in self.folded}
        self.open_folder(new.rpartition("/")[0])
        self.seek = ("folder", new)

        if new != old:
            self.note = f"the folder {old} is {new} now"

    def open_folder(self, folder):
        """Open a folder and those it is in, so that what is in it is seen."""
        self.keep_folded({one for one in self.folded if not f"{folder}/".startswith(one + "/")})

    def keep_folded(self, folded):
        """Remember which folders are folded, also for the next start."""
        self.folded = folded

        # Without a place to keep them they are good until the end
        with contextlib.suppress(OSError):
            write_private(folded_path(), json.dumps(sorted(folded)))

    def fold(self, row):
        """Fold the folder of a row; a folded one goes to the one around it."""
        if row[0] == "folder" and row[1] not in self.folded:
            self.keep_folded(self.folded | {row[1]})
            return

        folder = row[1].rpartition("/")[0] if row[0] == "folder" else self.work.config.group_folders.get(row[1]) if row[0] == "group" else self.work.config.folder_of(self.stack_of(row))

        if folder:
            self.seek = ("folder", folder)

    def rename_stack(self, stack):
        """Ask for another name of a stack, until it is right."""
        config = self.work.config

        if not any(switch.options.get("stack") for switch in config.stacks()[stack]):
            raise ConfigError(f"{stack} is a device on its own, not a stack")

        name = stack
        wrong = ""

        while True:
            name = self.prompt(f"Rename the stack {stack}", wrong or "Its new name, kept here only", name, wrong=bool(wrong))

            if name is None:
                return

            name = name.strip()
            wrong = config.wrong_stack_name(stack, name)

            if not wrong:
                break

        config.rename_stack(stack, name)

        if name != stack:
            self.note = f"the stack {stack} is {name} now"

    def rename_switch(self, old):
        """Ask for another name of a switch, until it is right."""
        # A task knows it by the name of now
        self.desk.need_idle()
        name = old
        wrong = ""

        while True:
            name = self.prompt(f"Rename the device {old}", wrong or "Its new name, kept here only: the device itself keeps its own", name, wrong=bool(wrong))

            if name is None:
                return

            name = name.strip()
            wrong = self.work.config.wrong_switch_name(old, name)

            if not wrong:
                break

        if name == old:
            return

        said = []
        self.desk.need_idle()
        self.busy(f"Rename {old} to {name}", "taking along all that is kept of it...", self.work.rename, old, name, said.append)
        self.desk.renamed(old)
        self.marks = {name if one == old else one for one in self.marks}
        self.note = ". ".join(said)

    def ask_stack(self, name):
        """Ask for the stack of a new switch, like st1/2; None for Esc."""
        free = []

        for stack, members in self.work.config.stacks().items():
            # A switch alone has no stack to join, a router neither
            if members[0].options.get("stack") and members[0].kind not in ROUTERS:
                numbers = {switch.member for switch in members}
                free += [(stack, number) for number in range(1, 10) if number not in numbers][:1]

        rows = ["On its own"] + [f"In the stack {stack}, as number {number}" for stack, number in free] + ["In a new stack, or with another number"]
        chosen = self.choose(f"Where is {name}?", rows, apart=len(rows) - 1)

        if chosen is None:
            return None

        if chosen == 0:
            return ""

        if chosen <= len(free):
            return "{}/{}".format(*free[chosen - 1])

        text = self.prompt("Add a device", "The stack and its number there, like st1/2")
        return f"{text.strip()}{'' if '/' in text else '/1'}" if text and text.strip() else None

    def add_switch(self, folder=""):
        """Ask for a new switch in a folder, and find out what kind it is."""
        name = self.prompt("Add a device", "Its name")
        address = (self.prompt("Add a device", f"The address of {name}") or "").strip() if name else ""
        via = self.jump_hosts(name, "") if address else None

        if via is None:
            return

        found = self.find_kind(name, address, via)

        if found is None:
            return

        kind, options = found

        if kind in ROUTERS:
            self.work.config.put_switch(name, address, {"type": kind, "via": via, "folder": folder})

            # A key of ssh may be enough, else the password is asked for
            self.open_task(self.desk.refresh([name]))
            return

        stack = self.ask_stack(name)

        if stack is not None:
            # A stack that is there already has its own folder
            folder = "" if stack.partition("/")[0] in self.work.config.stacks() else folder
            self.work.config.put_switch(name, address, {"type": "" if kind == "omada-es" else kind, "stack": stack, "via": via, **options, "folder": folder})
            self.login(name)

    def find_kind(self, name, address, via):
        """Look what a new switch is; ask only when that is not clear.

        Return its kind and what else its line needs, None for Esc.
        """
        found = self.busy("Add a device", f"looking what {name} is...", detect, name, address, via, stops=True)
        kinds = labels()

        if not found.sure:
            chosen = self.choose(f"What is {name}?", list(kinds.values()), list(kinds).index(found.kind) if found.kind else 0, notes=found.notes)

            if chosen is None:
                return None

            kind = list(kinds)[chosen]

            # What was seen fits the kind that was offered only
            return kind, found.options if kind == found.kind else {}

        self.note = f"{name}: {kinds[found.kind]}"

        if found.odd_certificate:
            if not self.show(f"Trust the certificate of {name}?", ODD_CERTIFICATE, confirm=True):
                self.note = f"{name} was not added"
                return None

            return found.kind, {**found.options, "insecure": "yes"}

        return found.kind, found.options

    def about(self, names, folder=""):
        """Show what is known of switches, and set where they are.

        On the row of a FOLDER the position on the map is that of the folder.
        """
        while True:
            lines = [line for name in names for line in view.info_lines(self.work, name) + [("", view.PLAIN)]][:-1]
            what = names[0] if len(names) == 1 else f"{len(names)} devices"

            key = self.show(f"About {what}", lines, answers="l location" + (" of all of them" if len(names) > 1 else "") + ", p position on the map" + (" of the folder" if folder else ""), leave="back")

            if not key:
                return

            if key == "p":
                self.set_position(names, folder or what, folder)
                continue

            config = self.work.config
            now = {config.switches[name].location for name in names}
            location = self.pick(f"Location of {what}", "Where it is, kept here only", location_entries(config), now.pop() if len(now) == 1 else "", empty=True, other="Another place", none="(none)")

            if location is not None:
                for name in names:
                    config.put_location(name, location)

    def set_position(self, names, what, folder=""):
        """Ask where switches or a folder are, until it is a position."""
        config = self.work.config
        now = {config.folder_positions.get(folder, "")} if folder else {config.switches[name].position for name in names}
        none = "(not on the map)" if folder else "(none of its own: that of its folder)"
        title, value, wrong = f"Position of {what} on the map", now.pop() if len(now) == 1 else "", ""

        while True:
            question = wrong or "A city, or LATITUDE,LONGITUDE in degrees. Kept here only"
            value = self.prompt(title, question, value, wrong=True) if wrong else self.pick(title, question, position_entries(config), value, empty=True, other="A city, or LATITUDE,LONGITUDE", none=none)

            if value is None:
                return

            found = [] if re.match(r"[-0-9]|$", value.strip()) else find_cities(value)

            if found:
                chosen = self.choose(f"Which {value.strip()}?", in_columns([f"{position}  {text}" for position, text in found], [text for _, text in found]))

                if chosen is None:
                    continue

                value = found[chosen][0]

            try:
                if folder:
                    config.put_folder_position(folder, value)
                else:
                    config.put_position(names, value)

                return
            except ConfigError as error:
                wrong = f"{error}" if re.match(r"[-0-9]", value.strip()) else f"No city begins with {value.strip()!r}. One near it will do, or LATITUDE,LONGITUDE"

    def ways(self, name):
        """The ways to a switch: change them, add one, remove one."""
        chosen = 0

        while True:
            switch = self.work.config.switches[name]
            routes = switch.routes
            lines = [f"{'Another way' if number else 'The usual way':<14} {route.text}, waits {route.wait} s" for number, route in enumerate(routes)]
            chosen = self.choose(f"The way to {name}", lines + ["Add another way, tried when these do not answer"], chosen, apart=len(lines))

            if chosen is None:
                return

            if chosen < len(routes):
                routes = self.way(name, routes, chosen)
            else:
                address = self.prompt(f"Another way to {name}", "Its address on that way", switch.address)
                via = self.jump_hosts(name, "") if address else None
                routes = None if via is None else routes + [Route("", address.strip(), via)]

            if routes:
                options = {**switch.options, **write_routes(routes)}
                self.work.config.put_switch(name, routes[0].address, options)

    def way(self, name, routes, number):
        """Change one way to a switch; return all of them, None for Esc."""
        route = routes[number]
        options = [f"Address      {route.address}", f"Jump host    {route.via or 'none, it is reached directly'}", f"Wait         {route.wait} seconds to connect, then the next way is tried"]
        kind = self.choose(f"The way to {name}: {route.text}", options + (["Remove this way"] if number else []), apart=len(options))

        if kind == 0:
            address = self.prompt(f"The way to {name}", "The address", route.address)

            if not address:
                return None

            route.address = address.strip()
        elif kind == 1:
            via = self.jump_hosts(name, route.via)

            if via is None:
                return None

            route.via = via
        elif kind == 2:
            wait = self.prompt(f"The way to {name}", "Seconds to connect before the next way is tried", str(route.wait))

            if not wait:
                return None

            if not wait.isascii() or not wait.isdigit() or int(wait) == 0:
                raise ConfigError("the seconds are a number above 0")

            route.wait = int(wait)
        elif kind == 3:
            routes.pop(number)
        else:
            return None

        return routes

    def jump_hosts(self, name, now):
        """Let the jump hosts be chosen; return them, None for Esc."""
        found = jump_entries(self.work.config, name)
        values = list(found)
        place = self.choose(f"Reach {name} through", list(found.values()) + ["Another one, or several: type it"], values.index(now) if now in values else 0, apart=len(found))

        if place is None or place < len(values):
            return None if place is None else values[place]

        typed = self.prompt(f"Reach {name} through", "[USER@]JUMP[:PORT], several with commas in the order they are passed", now)
        return typed.strip() if typed else None

    def logins(self, name):
        """The menu of the passwords; NAME is None when the row is no switch."""
        keys = []

        if name:
            keys += [("s", f"s  change the user and the password for {name}"), ("c", f"c  clear the password for {name}")]

        if self.work.logins.exists:
            keys += [("m", "m  change the master password"), ("x", "x  clear the master password, and all saved logins with it")]

        if not keys:
            self.show("Logins", ["no logins are saved, choose a device first"])
            return

        notes = ["This is what netconfig logs in with. The device itself keeps its password."] if name else []
        chosen = self.choose("Logins", [text for _, text in keys], keys="".join(one for one, _ in keys), notes=notes)

        if chosen is None:
            return

        key = keys[chosen][0]

        # A task may be about to use them
        self.desk.need_idle(name if key in ("s", "c") else None)

        if key == "s":
            self.login(name)
        elif key == "c":
            found = self.busy("Logins", f"clearing the password for {name}...", self.work.forget, [name])
            self.note = f"{name}: the password is cleared" if found else f"{name}: no password was saved"
        elif key == "m":
            left = self.busy("Logins", "changing the master password...", self.work.change_master)
            self.note = "the master password is changed" + (f", but {len(left)} backups still have the old one" if left else ", for the backups too")
        elif self.show("Clear the master password?", ["All saved device logins are removed with it.", "They have to be typed again.", "", "The encrypted backups stay, and still need this password to be opened."], confirm=True):
            self.busy("Logins", "clearing the saved logins...", self.work.clear_master)
            self.note = "the master password and all saved logins are cleared"

    def login(self, name):
        """Ask for the login of a switch, and try it."""
        # First, so that the user and the password come after each other
        self.unlock()
        switch = self.work.config.switches[name]
        user = user_of(switch)

        if not getattr(driver_of(switch), "NO_USER", False):
            user = self.prompt(f"Login of {name}", f"{name}: the user to log in as", user)

        if user and len(user.split()) == 1:
            self.open_task(self.desk.log_in(name, user.strip()))

    def import_one(self, name):
        """Take the VLANs and ports of a switch into the files."""
        router = self.work.config.switches[name].kind in ROUTERS
        known = group_entries(self.work.config)
        now = (self.work.config.switches[name].groups or [""])[0]
        question = "The VLAN group its VLANs go into" + ("" if known else ", a new one" + (" (empty: no VLANs)" if router else ""))
        group = "" if self.work.config.switches[name].kind == "linux" else self.pick(f"Import {name}", question, known, now, empty=router, other="A new group", none="None, import no VLANs")

        if group is None or (not group and not router):
            return

        self.open_task(self.desk.import_one(name, group))

    def copy_from(self, name):
        """Give a switch the VLANs and ports of another one, on a yes."""
        known = self.work.copy_sources(name)

        if not known:
            raise ConfigError("there is no other switch to copy from, or this is none with ports to copy to")

        source = self.pick(f"Copy to {name}", f"The switch whose VLANs and ports {name} gets", known, only=True)

        if source is None:
            return

        many = self.work.copy_several(source, name)
        several = False

        if many:
            notes = [f"port {port}: untagged in VLAN {number_list({line.vid, *line.also})}, its PVID is {line.vid}" for port, line in many.items()]
            chosen = self.choose(f"Ports of {source} that are untagged in several VLANs", [f"Follow the PVID       {name} has them untagged in that VLAN only", "Keep all the VLANs    untagged in all of them, and the same PVID"], notes=notes)

            if chosen is None:
                return

            several = chosen == 1

        lines = [(text, view.note_colour(text)) for text in self.work.copy_plan(source, name, several)[2]]
        missed = next((text.removeprefix("[warn] ") for text, _ in lines[:1] if text.startswith("[warn] NOT copied, set")), "")

        if self.show(f"Copy {source} to {name}, in the files only?", lines, confirm=True):
            self.work.copy_ports(source, name, several)
            self.note = f"{name} has the ports of {source} in the files: Enter or t changes them, u deploys them" + (f". {missed}" if missed else "")

    def edit(self, name=None):
        """Ask which file to edit; NAME is the device that is chosen now."""
        files = [
            ("s  the devices", "switches.conf", SWITCHES_HEAD),
            ("v  the VLAN groups", "vlans.conf", VLANS_HEAD),
            ("p  the ports", "ports.conf", PORTS_HEAD),
            ("n  the networks", "networks.conf", head_of("networks.conf")),
            ("i  the interfaces of Linux hosts", "interfaces.conf", ""),
            ("w  the WiFi networks and radios", "wifi.conf", head_of("wifi.conf")),
            ("g  WireGuard", "wireguard.conf", head_of("wireguard.conf")),
            ("f  the firewall", "firewall.conf", ""),
            ("a  the names for addresses", "addresses.conf", head_of("addresses.conf")),
            ("r  the names for services", "services.conf", head_of("services.conf")),
            ("t  the names for times", "times.conf", head_of("times.conf")),
        ]
        chosen = self.choose("Edit", [text for text, _, _ in files], keys="".join(text[0] for text, _, _ in files))

        if chosen is None:
            return

        file, head = files[chosen][1:]

        if file in OWN_INTRO:
            self.edit_own(file, name)
        else:
            self.edit_file(file, head)

    def edit_own(self, file, name):
        """Ask whose file to edit, where every device has one of its own."""
        heads = {place: head for place, head in self.work.config.heads().items() if owner_of(place)[0] == file}
        places = list(heads)

        if not places:
            self.note = "there is no Linux host yet: a adds one"
            return

        rows = [owner_of(place)[1] or "The groups, for several devices" for place in places]
        now = place_of(file, name) if name else ""
        chosen = self.choose("Edit the file of", rows, places.index(now) if now in places else 0)

        if chosen is not None:
            self.edit_file(places[chosen], heads[places[chosen]])

    def ports(self, stack):
        """The page with the ports of a stack."""
        chosen = 0
        marks = set()
        kept = None

        # Another netconfig can take it away meanwhile
        while stack in self.work.config.stacks():
            kept = self.up_to_date(kept, view.port_rows, stack)
            head, rows = kept[1]
            chosen = max(0, min(chosen, len(rows) - 1))
            members = [switch.name for switch in self.work.config.stacks()[stack]]
            unsaved = [name for name in members if self.work.saved(name)[0] is False]
            waiting = sum(row[0] == "port" and row[3] == view.WARN for row in rows)
            title = f"{stack}: {len(rows)} ports" + (f", {len(marks)} marked" if marks else "") + (f", {waiting} not on the device yet: u deploys" if waiting else "")
            title += f", NOT SAVED: {', '.join(unsaved)}, S saves" if unsaved else ""
            self.list_page(title, "Enter choose VLANs, Space mark, t grid, d description, p show changes, u deploy, S save, s shell, Esc back", head, rows, chosen, marks)
            self.note = ""
            key = self.page_key()
            place = self.move(key, chosen, len(rows))

            # Any other key can change what the rows say
            kept = kept if place is not None else None

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                return
            elif key in ("p", "u"):
                self.guard(self.changes, members, key == "u")
            elif key == "S":
                self.guard(self.save, members)
            elif key == "s" and rows:
                # A row without a port has the name of its switch alone
                one = rows[chosen][1]
                self.guard(self.shell, one[0] if rows[chosen][0] == "port" else one)
            elif key == "t":
                self.guard(self.grid, stack)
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
        """Let the VLANs of ports be chosen, the same for all of them."""
        line = self.work.config.ports.get(row)
        title = f"Port {row[1]} of {row[0]}" if keys == [row] else f"{len(keys)} marked ports"
        options = [
            "All VLANs tagged                 to a switch, a router or a server",
            "All VLANs tagged, one untagged   the same, with a VLAN for the rest",
            "Chosen VLANs tagged              you mark which, and those untagged",
            "One VLAN only, untagged          to a computer, a printer, a camera",
            "Leave the port as it is          netconfig does not change it",
        ]
        every, every_and_one, some, one, leave = range(len(options))
        now = every

        if line and line.use == "access":
            now = one
        elif line and line.use == "trunk":
            now = some if line.tagged is not None else every_and_one if line.vid else every

        # One VLAN only would take the others off
        now = some if now == one and line.also else now

        kind = self.choose(title, options, now)

        if kind is None:
            return

        groups = self.work.config.vlans_of(self.work.config.switches[row[0]])

        if kind != leave and not groups:
            raise ConfigError("the device has no VLANs from a group yet: in the overview I imports them from a device, g chooses the group")

        vlans = {1: GroupVlan(1, "", ""), **groups}
        vids = sorted(vlans)
        lines = {vid: f"{vid:>4}  {vlans[vid].name or '-':<11} {vlans[vid].description}" for vid in vids}

        if kind == every:
            use = "tagged"
        elif kind == leave:
            use = "-"
        elif kind == some:
            state = self.work.states[row[0]]
            first = line.vid if line and line.use != "-" else state.pvids.get(row[1], 0)
            chosen = self.mark_vlans(title, lines, port_after(row[1], line, state, groups), first)

            if chosen is None:
                return

            marks, first = chosen
            tagged = tuple(vid for vid in vids if marks.get(vid) == TAGGED)
            also = tuple(vid for vid in vids if marks.get(vid) == UNTAGGED and vid != first)
            use = (Port("trunk", first, "", tagged, also) if tagged else Port("access", first, "", None, also)).text
        else:
            place = self.choose(f"{title}: the untagged VLAN", list(lines.values()), vids.index(line.vid) if line and line.vid in vids else 0)

            if place is None:
                return

            also = tuple(vid for vid in line.also if vid != vids[place]) if line and kind == every_and_one and now == kind else ()
            use = Port("trunk" if kind == every_and_one else "access", vids[place], "", None, also).text

        for name, number in keys:
            line = self.work.config.ports.get((name, number))
            self.work.config.put_port(name, number, use, line.description if line else "")

    def vlans(self, group):
        """The page with the VLANs of a group."""
        chosen = 0

        while group in self.work.config.groups:
            head, rows = view.vlan_rows(self.work, group)
            chosen = max(0, min(chosen, len(rows) - 1))
            self.list_page(f"VLAN group {group}: {len(rows)} VLANs", "d description, Enter name and description, a add, Esc back (e in the overview removes)", head, rows, chosen, None)
            self.note = ""
            key = self.page_key()
            place = self.move(key, chosen, len(rows)) if rows else None

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q"):
                return
            elif key == "a":
                self.guard(self.vlan, group, None)
            elif key == "d" and rows:
                self.guard(self.vlan_text, group, rows[chosen][1])
            elif key == "enter" and rows:
                self.guard(self.vlan, group, rows[chosen][1])

    def vlan_text(self, group, vid):
        """Ask for the description of a VLAN."""
        vlan = self.work.config.groups[group][vid]
        text = self.prompt(f"VLAN {vid} {vlan.name}".rstrip(), "Its description, kept here only", vlan.description)

        if text is not None:
            self.work.config.put_vlans(group, [GroupVlan(vid, vlan.name, text.strip())])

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
        name = self.prompt(f"VLAN {vid}", "Its name on the device: 10 letters, digits and _ at most", old.name)
        text = self.prompt(f"VLAN {vid}", "Its description, kept here only", old.description) if name is not None else None

        if text is None:
            return

        if len(name.split()) > 1:
            raise ConfigError("a VLAN name has no spaces")

        self.work.config.put_vlans(group, [GroupVlan(vid, name.strip(), text.strip())])

    def guard(self, what, *args):
        """Do something and show what went wrong."""
        try:
            what(*args)
        except Stopped as error:
            # The user wanted that, so it is no error
            self.note = str(error)
        except (ConfigError, SwitchError) as error:
            self.tell_trouble(str(error))

    def command(self, key, row):
        """Do what a key of the overview says."""
        names = self.targets(row)
        stack = self.stack_of(row)

        if key == "r" and names:
            self.desk.refresh(names)
        elif key == "R" and self.work.config.switches:
            self.desk.refresh(list(self.work.config.switches))
        elif key == "esc":
            self.stop_asking()
        elif key in ("p", "u") and names:
            self.changes(names, key == "u")
        elif key == "f" and names:
            self.open_task(self.desk.files(names))
        elif key == "S" and names:
            self.save(names)
        elif key == "s" and row:
            self.shell(self.one_of(row))
        elif key == "b":
            self.backups(names or None)
        elif key == "B":
            self.make_backups(list(self.work.config.switches))
        elif key == "t" and stack:
            self.grid(stack)
        elif key == "g" and stack:
            self.groups(stack)
        elif key == "o" and row:
            self.set_folder(names, row)
        elif key == "left" and row:
            self.fold(row)
        elif key == "N" and row and row[0] == "folder":
            self.rename_folder(row[1])
        elif key == "N" and row and row[0] == "switch":
            self.rename_switch(row[1])
        elif key == "N" and stack:
            self.rename_stack(stack)
        elif key == "n":
            self.new_group(row[1] if row and row[0] == "folder" else "")
        elif key == "I" and row and row[0] == "switch":
            self.import_one(row[1])
        elif key == "C" and row and row[0] == "switch":
            self.copy_from(row[1])
        elif key == "a":
            self.add_switch(row[1] if row and row[0] == "folder" else "")
        elif key == "i" and names:
            self.about(names, row[1] if row and row[0] == "folder" and not self.marks else "")
        elif key == "m" and row and row[0] == "switch":
            self.move_switch(row[1])
        elif key == "w" and row and row[0] == "switch":
            self.ways(row[1])
        elif key == "l":
            self.logins(row[1] if row and row[0] == "switch" else None)
        elif key == "e":
            self.edit(row[1] if row and row[0] == "switch" else None)
        elif key == "?":
            self.show("Keys", KEYS.splitlines())
        elif key == "enter" and row:
            if row[0] == "group":
                self.vlans(row[1])
            elif row[0] == "folder":
                self.keep_folded(self.folded ^ {row[1]})
            elif row[0] == "switch" and self.work.config.switches[row[1]].kind in ROUTERS:
                self.device(row[1])
            else:
                self.ports(stack)
        elif key == " " and row and row[0] != "group":
            found = set(self.members_of(row))
            self.marks = self.marks - found if found <= self.marks else self.marks | found
            self.chosen += 1

    def loop(self):
        """Show the overview until the user quits."""
        kept = None

        while True:
            before, kept = kept, self.up_to_date(kept, view.overview)
            head, rows = kept[1]
            rows = view.without_folded(rows, self.folded)

            if kept is not before:
                self.inside = {name: [switch.name for switch in members] for kind, name, _, members in self.work.config.tree() if kind == "folder"}

            self.chosen = next((index for index, row in enumerate(rows) if row[:2] == self.seek), self.chosen)
            self.seek = None
            self.marks &= set(self.work.config.switches)
            self.chosen = max(0, min(self.chosen, len(rows) - 1))
            title = f"netconfig: {len(self.work.config.switches)} devices" + (f", {len(self.marks)} marked" if self.marks else "")

            if not rows and not self.note:
                self.note = "no devices yet: a adds one, ? shows the keys"

            self.list_page(title, "Enter open, r ask, p changes, f files, u deploy, S save, s shell, b backups, t grid, g groups, o folder, i info, I import, a add, l logins, e edit, ? help, q quit", head, rows, self.chosen, self.marks)
            self.note = ""
            key = self.page_key()
            place = self.move(key, self.chosen, len(rows)) if rows else None

            # Any other key can change what the rows say, but not a mark, nor
            # what is folded
            row = rows[self.chosen] if rows else None
            folds = key == "left" or (key == "enter" and row and row[0] == "folder")
            kept = kept if place is not None or key == " " or folds else None

            if place is not None:
                self.chosen = place
            elif key in ("q", "Q"):
                if self.may_quit():
                    self.busy("Quit", "ending what goes on at the devices...", finish, self.desk)
                    return 0
            else:
                # A switch that got into another folder is on another row
                self.seek = row[:2] if row and key == "o" else None
                self.guard(self.command, key, row)


def folded_path():
    """Return the path of the file with the folders that are folded."""
    return os.path.join(state_dir(), "folded.json")


def read_folded():
    """Return the folders that were folded the last time."""
    try:
        with open(folded_path(), encoding="utf-8") as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return set()

    return {folder for folder in found if isinstance(folder, str)} if isinstance(found, list) else set()


def run(work):
    """Start the full screen."""
    # A lone Esc should not wait for the rest of a key sequence for long
    os.environ.setdefault("ESCDELAY", "50")

    # A question for a password waits for as long as it takes
    desk = Desk(work=work, answer_s=float("inf"))
    trouble = []
    patience = GOODBYE_S
    desk.trouble = trouble.append

    try:
        result = curses.wrapper(lambda window: Overview(window, desk).loop())

        # That was waited for already, with a box
        patience = 0
        return result
    finally:
        finish(desk, patience)

        # Not before the screen is gone, it would be drawn over
        for text in trouble:
            tell(text)


def tell(text):
    """Write a line to the terminal, when that is still there."""
    try:
        print(text, file=sys.stderr, flush=True)
    except OSError:
        pass


def finish(desk, patience=GOODBYE_S):
    """Let what goes on at the switches come to its end.

    That is for when the terminal was closed, or Ctrl-C was pressed: a switch
    shall not be left in the middle of a change. Another Ctrl-C ends it. What
    only looks gets PATIENCE in seconds to end.
    """
    until = time.monotonic() + patience
    told = None

    while desk.live:
        for job in desk.live:
            # What only looks, and what did not begin yet
            if job.stops:
                with contextlib.suppress(ConfigError):
                    desk.stop(job.number)

        changing = next((job for job in desk.live if job.kind not in LOOKING), None)

        if not changing and time.monotonic() > until:
            return

        if changing and changing is not told:
            told = changing
            tell(f"netconfig: waiting until this is over: {changing.title} (Ctrl-C does not wait)")

        time.sleep(0.05)
