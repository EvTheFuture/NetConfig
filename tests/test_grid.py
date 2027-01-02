#!/usr/bin/env python3
"""Tests of the grid of ports and VLANs: python3 tests/test_grid.py"""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from test_lists import Script  # noqa: E402

from nclib import view  # noqa: E402
from nclib.config import Config, GroupVlan  # noqa: E402
from nclib.grid import Grid  # noqa: E402
from nclib.grid_page import cell_look, cell_words  # noqa: E402
from nclib.model import ConfigError, State, Vlan  # noqa: E402
from nclib.work import Work  # noqa: E402


class GridScript(Script):
    """The screen, with the last page kept as text."""

    def __init__(self, work):
        super().__init__(work)
        self.colours = dict.fromkeys((view.PLAIN, view.GOOD, view.WARN, view.BAD), 0)
        self.title = ""
        self.page = {}

    def page_key(self, editing=False):
        """Return the next key."""
        return self.keys.pop(0)

    def frame(self, title, foot):
        """Begin a new page."""
        self.title = title
        self.page = {}

    def put(self, row, column, text, style=0):
        """Keep a text of the page."""
        line = self.page.get(row, "").ljust(column)
        self.page[row] = line[:column] + text + line[column + len(text):]


class GridTest(unittest.TestCase):
    """A stack of two switches with four ports each."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.config = Config()
        self.config.put_vlans("home", [GroupVlan(20, "lan", ""), GroupVlan(30, "guest", "Visitors"), GroupVlan(40, "iot", "")])
        self.config.put_switch("sw1", "10.0.0.1", {"stack": "st1/1", "groups": "home"})
        self.config.put_switch("sw2", "10.0.0.2", {"stack": "st1/2", "groups": "home"})
        self.work = Work(self.config, lambda *_: "")

        for name in ("sw1", "sw2"):
            vlans = {1: Vlan(1, "VLAN1", {1: "U", 2: "U", 4: "U"}), 20: Vlan(20, "lan", {1: "T"}), 99: Vlan(99, "old", {3: "U"})}
            self.work.states[name] = State(ports=[1, 2, 3, 4], lag_ports=[4], links={1: "1G"}, pvids={1: 1, 2: 1, 3: 99, 4: 1}, vlans=vlans)
            self.work.asked[name] = 0

        self.screen = GridScript(self.work)

    def column(self, name="sw1", port=1):
        """Return a port of a new grid."""
        return next(one for one in Grid(self.work, "st1").columns if one.key == (name, port))

    def write(self, *changes):
        """Write marks, each (switch, port, marks); return the notes."""
        grid = Grid(self.work, "st1")

        for column in grid.columns:
            for name, port, marks in changes:
                if column.key == (name, port):
                    column.marks = marks

        return grid.write(self.work)

    def use(self, name, port):
        """Return what ports.conf says of a port."""
        return self.config.ports[name, port].text

    def test_one_untagged_vlan(self):
        one = self.column(port=2)
        self.assertEqual(one.marks, {1: "U"})
        self.assertIn("VLAN 1 is taken off", one.put(30, "U"))
        self.assertEqual(one.marks, {30: "U"})

        # Space passes U on the way to nothing, so the first comes back
        self.assertIn("VLAN 1 is untagged again", one.put(30, None))
        self.assertEqual(one.marks, {1: "U"})
        self.assertFalse(one.changed)

        # From one to the next, and back by hand
        one.put(30, "U")
        one.put(40, "U")
        self.assertEqual(one.marks, {40: "U"})
        one.put(30, "U")
        self.assertEqual(one.marks, {30: "U"})

        # What was tagged on purpose is not made untagged
        one.put(40, "T")
        one.put(30, "T")
        self.assertEqual(one.marks, {30: "T", 40: "T"})

    def test_several_untagged_vlans(self):
        self.config.put_port("sw1", 1, "access=40+20", "Door")
        grid = Grid(self.work, "st1")
        one = grid.columns[0]
        self.assertEqual((one.marks, one.first, one.changed), ({20: "U", 40: "U"}, 40, False))

        # One more, and none of the others is lost
        self.assertIn("VLAN 40 has the PVID", one.put(30, "U"))
        self.assertEqual((one.marks, one.use), ({20: "U", 30: "U", 40: "U"}, "access=40+20,30"))

        # Once more gives it the PVID
        one.put(30, "U")
        self.assertEqual(one.use, "access=30+20,40")
        self.assertIn("VLAN 20 has the PVID now", one.put(30, None))
        one.put(30, "T")
        self.assertEqual(grid.write(self.work), [])
        self.assertEqual(self.use("sw1", 1), "tagged=30/untagged=20+40")

        # On an ordinary port only when that is wanted
        two = Grid(self.work, "st1").columns[1]
        two.put(20, "U", True)
        self.assertEqual(two.use, "access=1+20")
        two.put(20, None)
        self.assertFalse(two.changed)

        # All tagged stays that
        self.config.put_port("sw1", 1, "trunk=20+30", "")
        one = self.column()
        self.assertEqual((one.marks, one.use), ({20: "U", 30: "U", 40: "T"}, "trunk=20+30"))

        # Only the PVID is another one
        one.put(30, "U")
        self.assertTrue(one.changed)
        self.assertEqual(one.use, "trunk=30+20")

    def test_what_is_written(self):
        self.config.put_port("sw1", 1, "tagged", "Cable")
        self.config.put_port("sw1", 2, "-", "Desk")
        self.assertEqual(self.write(("sw1", 1, {20: "T", 30: "U", 40: "T"}), ("sw1", 2, {30: "U"}), ("sw2", 1, {1: "U", 20: "T", 30: "T"})), [])
        self.assertEqual((self.use("sw1", 1), self.use("sw1", 2), self.use("sw2", 1)), ("trunk=30", "access=30", "tagged=20,30/untagged=1"))
        self.assertEqual((self.config.ports["sw1", 1].description, self.config.ports["sw1", 2].description), ("Cable", "Desk"))

        # All tagged stays all, until one is taken away
        self.write(("sw1", 1, {1: "U", 20: "T", 30: "T", 40: "T"}))
        self.assertEqual(self.use("sw1", 1), "trunk")
        self.write(("sw1", 1, {20: "T", 30: "T", 40: "T"}))
        self.assertEqual(self.use("sw1", 1), "tagged")
        self.assertIn("added to the group later", self.write(("sw1", 1, {20: "T", 40: "T"}))[0])
        self.assertEqual(self.use("sw1", 1), "tagged=20,40")

        # What was not touched has no line still
        self.assertNotIn(("sw2", 2), self.config.ports)

    def test_what_cannot_be_written(self):
        text = self.config.lines("ports.conf")

        for marks, words in (({}, "in no VLAN"), ({50: "T"}, "in no group")):
            with self.assertRaisesRegex(ConfigError, words):
                self.write(("sw1", 1, marks), ("sw1", 2, {30: "U"}))

        self.assertEqual(self.config.lines("ports.conf"), text)

    def test_cells_that_are_locked(self):
        with self.assertRaisesRegex(ConfigError, "LAG"):
            self.column(port=4).put(20, "T")

        with self.assertRaisesRegex(ConfigError, "VLAN 99 is in no group"):
            self.column(port=1).put(99, "T")

        # It stays untagged there, so it cannot be untagged elsewhere too
        with self.assertRaisesRegex(ConfigError, "untagged in VLAN 99"):
            self.column(port=3).put(20, "U")

        self.column(port=3).put(20, "T")

        with self.assertRaisesRegex(ConfigError, "untagged in VLAN 99, which is in no group"):
            self.write(("sw1", 3, {20: "U"}))

        # Without a group there is nothing to mark
        self.config.put_switch("sw1", "10.0.0.1", {})

        with self.assertRaisesRegex(ConfigError, "no VLANs from a group"):
            Grid(self.work, "sw1").columns[0].put(1, None)

    def test_a_port_that_somebody_else_changed(self):
        old = Grid(self.work, "st1")
        old.columns[0].put(30, "T")
        old.columns[1].put(30, "U")
        self.config.put_port("sw1", 2, "access=40", "")
        new = Grid(self.work, "st1")
        self.assertEqual(new.take_over(old), ["1/2"])
        self.assertEqual((new.columns[0].marks, new.columns[1].marks), ({1: "U", 20: "T", 30: "T"}, {40: "U"}))

    def test_a_deploy_that_would_be_refused(self):
        self.assertIn("could not be reached", self.write(("sw1", 1, {20: "T"}))[0])

    def test_how_a_cell_looks(self):
        self.config.put_port("sw1", 1, "access=20", "")
        one = self.column()
        self.assertEqual([cell_look(one, vid) for vid in (1, 20, 30)], [("-", view.WARN), ("U", view.WARN), ("", view.PLAIN)])
        one.put(30, "T")
        self.assertEqual(cell_look(one, 30), ("T*", view.WARN))
        words = cell_words(Grid(self.work, "st1"), one, 30)[0]
        self.assertEqual(words, "VLAN 30 guest (Visitors), port 1 of sw1: no member now, then tagged")

    def press(self, *keys):
        """Open the grid and press keys, all of them have to be used."""
        self.screen.keys = list(keys)
        self.screen.guard(self.screen.grid, "st1")
        self.assertEqual(self.screen.keys, [])

    def test_the_page(self):
        # Port 1/2: VLAN 30 gets T, then U, and is set
        self.press("right", "down", "down", " ", " ", "enter", "esc")
        self.assertEqual(self.use("sw1", 2), "access=30")
        self.assertIn(" 1/1 1/2 1/3 1/4 2/1 2/2 2/3 2/4", self.screen.page[1])
        self.assertEqual(self.screen.page[3].split(), ["1", "VLAN1", "U", "-", "U", "U", "U", "U"])

        # Leaving asks about what is not set
        self.press("end", "left", "left", "down", "u", "esc", "esc", "down", "u", "esc", "down", "enter")
        self.assertNotIn(("sw2", 2), self.config.ports)
        self.press("end", "left", "left", "down", "u", "esc", "enter")
        self.assertEqual(self.use("sw2", 2), "access=20")

        # What cannot be set does not get lost by leaving
        self.press("right", "down", "down", "delete", "esc", "enter", "enter", "u", "esc")
        self.assertEqual(self.use("sw1", 2), "access=30")

    def test_a_page_without_ports(self):
        self.work.states.clear()
        self.press("enter")
        self.assertIn("never asked", self.screen.note)


if __name__ == "__main__":
    unittest.main()
