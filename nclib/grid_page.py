"""The page with the grid of ports and VLANs, a part of the full screen."""

import curses

from . import view
from .grid import NEXT, WORDS, Grid
from .model import TAGGED, UNTAGGED, ConfigError
from .view import cell

# The room of the VLANs, left of the ports
SIDE = 17

FOOT = "Space T, U or empty, or t u Del, a U too, Enter set, p changes, Esc back"
MARK_KEYS = {"t": TAGGED, "u": UNTAGGED, "back": None, "delete": None, "-": None}


class GridPage:
    """This page. The screen itself is in ui.py."""

    def grid(self, stack):
        """Let the VLANs of all ports of a stack be marked in one table."""
        grid = Grid(self.work, stack)
        row = column = 0

        while True:
            if not grid.columns:
                raise ConfigError(f"{', '.join(grid.unknown)} was never asked, r in the overview asks it")

            row = max(0, min(row, len(grid.vids) - 1))
            column = max(0, min(column, len(grid.columns) - 1))
            self.draw_grid(grid, row, column)
            self.note = ""
            key = self.page_key(editing=True)
            place = None if key in ("home", "end") else self.move(key, row, len(grid.vids))
            sideways = {"left": column - 1, "right": column + 1, "home": 0, "end": len(grid.columns) - 1}

            if place is not None:
                row = place
            elif key in sideways:
                column = sideways[key]
            elif key == "a":
                self.guard(self.mark_cell, grid.columns[column], grid.vids[row], UNTAGGED, True)
            elif key == " " or key in MARK_KEYS:
                one, vid = grid.columns[column], grid.vids[row]
                mark = NEXT[one.marks.get(vid)] if key == " " else MARK_KEYS[key]
                self.guard(self.mark_cell, one, vid, mark)
            elif key == "enter":
                self.guard(self.write_grid, grid)
                grid = self.newer_grid(grid)
            elif key == "p" and grid.changed:
                self.note = "Enter sets what is marked first"
            elif key == "p":
                self.guard(self.changes, [switch.name for switch in self.work.config.stacks()[stack]], True)
                grid = self.newer_grid(grid)
            elif key == "changed":
                grid = self.newer_grid(grid)
            elif key in ("esc", "q"):
                if self.leave_grid(grid):
                    return

                grid = self.newer_grid(grid)

    def mark_cell(self, column, vid, mark, too=False):
        """Mark a cell, and tell what else that changed."""
        self.note = column.put(vid, mark, too)

    def write_grid(self, grid):
        """Write what is marked into the files."""
        count = len(grid.changed)

        if not count:
            self.note = "nothing is marked that is not set already"
            return

        notes = grid.write(self.work)
        self.note = f"{count} port{'' if count == 1 else 's'} set, p shows the changes and deploys them"

        if notes:
            self.show("Set, but note", notes)

    def newer_grid(self, grid):
        """Return the grid as the files and the switches are now.

        What was marked and not set yet stays marked, where it still fits.
        """
        newer = Grid(self.work, grid.stack)
        lost = newer.take_over(grid)

        if lost:
            self.note = f"port {', '.join(lost)} was changed by somebody else meanwhile: look, and mark it once more"

        return newer

    def leave_grid(self, grid):
        """Tell whether the page can be left; what is marked is asked about."""
        count = len(grid.changed)

        if not count:
            return True

        chosen = self.choose(f"{count} port{'' if count == 1 else 's'} marked, but not set", ["Set", "Throw it away", "Go on marking"])

        if chosen != 0:
            return chosen == 1

        try:
            self.write_grid(grid)
        except ConfigError as error:
            self.note = str(error)
            return False

        return True

    def draw_grid(self, grid, row, column):
        """Draw the grid around the cell that is chosen."""
        self.backdrop = lambda: self.draw_grid(grid, row, column)
        count = len(grid.changed)
        self.frame(f"VLANs of {grid.stack}" + (f": {count} port{'' if count == 1 else 's'} not set yet, Enter sets" if count else ""), FOOT)
        height, width = self.window.getmaxyx()
        wide = max([4] + [len(one.label) + 1 for one in grid.columns])
        fit = max(1, (width - 4 - SIDE) // wide)
        left = max(0, min(column - fit // 2, len(grid.columns) - fit))
        room = max(1, height - 8)
        top = max(0, min(row - room // 2, len(grid.vids) - room))
        self.put(1, 2, "PORT", curses.A_BOLD)
        self.put(2, 2, "PVID now")

        for index, one in enumerate(grid.columns[left:left + fit]):
            place = 2 + SIDE + index * wide
            colour = view.BAD if one.conflict() or one.wrong else view.WARN if one.changed else view.PLAIN
            self.put(1, place, one.label.rjust(wide), self.colours[colour] | (curses.A_REVERSE if left + index == column else curses.A_BOLD))
            self.put(2, place, str(one.pvid).rjust(wide))

        for line, vid in enumerate(grid.vids[top:top + room]):
            name = f"{vid:>4} {cell(grid.vlans[vid][0] or '-', SIDE - 6)}"
            self.put(3 + line, 2, name, curses.A_REVERSE if top + line == row else 0)

            for index, one in enumerate(grid.columns[left:left + fit]):
                text, colour = cell_look(one, vid)
                chosen = top + line == row and left + index == column
                self.put(3 + line, 2 + SIDE + index * wide, text.rjust(wide), self.colours[colour] | (curses.A_REVERSE if chosen else 0))

        words, colour = cell_words(grid, grid.columns[column], grid.vids[row])
        self.put(height - 5, 2, (self.note or words)[:width - 4], 0 if self.note else self.colours[colour])


def cell_look(column, vid):
    """Return what a cell shows and its colour.

    A star is for what is not set yet. Yellow is not on the switch yet, there
    a - is a VLAN that the port leaves.
    """
    mark = column.mark(vid)
    star = "*" if mark != (column.was.get(vid) or column.fixed.get(vid)) else ""
    waits = mark != column.now.get(vid)
    return (mark or ("-" if star or waits else "")) + star, view.WARN if star or waits else view.GOOD if mark == UNTAGGED else view.PLAIN


def cell_words(grid, column, vid):
    """Return a cell in words, for the line under the grid, and its colour."""
    name, description, _ = grid.vlans[vid]
    now, mark = column.now.get(vid), column.mark(vid)
    text = " ".join(part for part in (f"VLAN {vid}", name, f"({description})" if description else "") if part)
    text += f", port {column.port} of {column.switch}"
    text += f" ({column.line.description})" if column.line and column.line.description else ""
    text += f": {WORDS[now]}" + (f" now, then {WORDS[mark]}" if now != mark else "")
    text += f", VLAN {column.first} has the PVID" if mark == UNTAGGED and len(column.untagged) > 1 else ""
    wrong = column.conflict() or ("" if column.changed else column.wrong)

    if wrong:
        return wrong, view.BAD

    # A port in the grid can be locked, or one VLAN of it
    locked = column.why_not(vid)
    return (f"{text}. {locked}", view.PLAIN) if locked else (text, view.WARN if now != mark or column.changed else view.PLAIN)
