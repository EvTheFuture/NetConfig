#!/usr/bin/env python3
"""Tests of what a page looks like in a terminal: python3 tests/test_page.py"""

import fcntl
import json
import os
import pty
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
ROWS, COLUMNS = 24, 80
WAIT_S = 20

# Draws a full list with one status after the other, and writes what is then
# in the terminal to a file. A line of the frame is written as -
DRAW = """
import curses
import json
import sys
sys.path.insert(0, sys.argv[1])
from nclib import view
from nclib.config import Config
from nclib.desk import Desk
from nclib.ui import Overview
from nclib.work import Work


def text_of(window):
    def cell(row, column):
        found = window.inch(row, column)
        return "-" if found == curses.ACS_HLINE else chr(found & curses.A_CHARTEXT)

    rows, columns = window.getmaxyx()
    return ["".join(cell(row, column) for column in range(1, columns - 1)) for row in range(rows)]


def main(window):
    screen = Overview(window, Desk(work=Work(Config(), lambda *_: "")))
    rows = [("switch", f"sw{n}", f"row {n}", view.GOOD, f"reason {n}") for n in range(40)]
    pages = []

    for status in json.loads(sys.argv[3]):
        screen.status = lambda: (status, view.WARN)

        if pages:
            screen.draw_status()
        else:
            screen.list_page("title", "the keys", "HEAD", rows, 39)

        pages.append(text_of(window))

    return pages


pages = curses.wrapper(main)

with open(sys.argv[2], "w") as file:
    json.dump(pages, file)
"""


class PageTest(unittest.TestCase):
    """A list with the frame, the status of the tasks and the keys."""

    def draw(self, *statuses):
        """Return the rows of the terminal after each status."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        result = os.path.join(folder.name, "pages")
        here, there = pty.openpty()
        fcntl.ioctl(there, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
        env = {key: value for key, value in os.environ.items() if key not in ("LINES", "COLUMNS")}
        env.update(TERM="xterm", NETCONFIG_DIR=os.path.join(folder.name, "conf"), NETCONFIG_STATE=os.path.join(folder.name, "state"))
        program = subprocess.Popen([sys.executable, "-c", DRAW, os.path.dirname(HERE), result, json.dumps(statuses)], stdin=there, stdout=there, stderr=subprocess.PIPE, env=env)
        os.close(there)
        self.addCleanup(os.close, here)

        # A terminal that nobody reads would stop the program when it is full
        threading.Thread(target=self.read_all, args=(here,), daemon=True).start()

        try:
            error = program.communicate(timeout=WAIT_S)[1]
        finally:
            program.kill()

        self.assertEqual(program.returncode, 0, error.decode())

        with open(result, encoding="utf-8") as file:
            return json.load(file)

    @staticmethod
    def read_all(terminal):
        """Read what the program writes, until it is over."""
        try:
            while os.read(terminal, 4096):
                pass
        except OSError:
            # The other end is closed
            pass

    def test_status_has_its_own_line(self):
        long = "asking sw1 for something " * 8
        pages = self.draw("", "asking sw1", long, "short", "")
        status = [page[-3].strip() for page in pages]
        self.assertEqual(status[:2] + status[3:], ["", "asking sw1, v shows it", "short, v shows it", ""])
        self.assertTrue(status[2].startswith("asking sw1 for something asking"))
        self.assertTrue(status[2].endswith(", v shows it"))

        for page in pages:
            self.assertEqual(page[-4], "-" * (COLUMNS - 2))
            self.assertEqual(page[-2].strip(), "the keys")
            self.assertEqual(page[-1], "-" * (COLUMNS - 2))

            # The last row of the list and its reason are both in sight
            self.assertEqual(page[-6].strip(), "[ ] row 39")
            self.assertEqual(page[-5].strip(), "reason 39")


if __name__ == "__main__":
    unittest.main()
