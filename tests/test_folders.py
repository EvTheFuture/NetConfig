#!/usr/bin/env python3
"""Tests of the folders that switches are shown in: python3 tests/test_folders.py"""

import json
import os
import sys
import tempfile
import unicodedata
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_lists  # noqa: E402
import test_web  # noqa: E402

from nclib import ui, view  # noqa: E402
from nclib.cli import names_of  # noqa: E402
from nclib.config import Config, GroupVlan  # noqa: E402
from nclib.model import ConfigError  # noqa: E402
from nclib.work import Work  # noqa: E402

SWITCHES = """\
# A comment stays
loose  10.0.0.9
sw10   10.0.0.10  folder="Norway/Oslo 10/Switches"
sw2    10.0.0.2   stack=st1/2
sw1    10.0.0.1   stack=st1/1 folder="Norway/Oslo 2/Switches"
ap1    10.0.0.5   type=openwrt folder="Norway/Oslo 2"
gw     10.0.0.6   type=linux folder=Denmark
"""


class Case(unittest.TestCase):
    """Switches in folders, and a screen with the keys from a list."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(directory.name, "config")
        os.environ["NETCONFIG_STATE"] = os.path.join(directory.name, "state")
        self.write(SWITCHES)
        self.config = Config()
        self.work = Work(self.config, lambda title, question: self.fail(question))
        self.screen = test_lists.Script(self.work)

    @staticmethod
    def write(text):
        """Write switches.conf as an editor would."""
        os.makedirs(os.environ["NETCONFIG_DIR"], exist_ok=True)

        with open(os.path.join(os.environ["NETCONFIG_DIR"], "switches.conf"), "w", encoding="utf-8") as handle:
            handle.write(text)

    def rows(self):
        """Return the rows as they are shown."""
        return view.without_folded(view.overview(self.work)[1], self.screen.folded)

    def row(self, key):
        """Return the row of a switch, a stack or a folder."""
        return next(row for row in self.rows() if row[1] == key)

    def press(self, key, row, *keys):
        """Press a key on a row, and the others in the boxes after it."""
        self.screen.keys = list(keys)
        self.screen.command(key, self.row(row))
        self.assertEqual(self.screen.keys, [])


class Folders(Case):
    """In the files, the overview and the full screen."""

    def test_order(self):
        self.assertEqual([(kind, name, level) for kind, name, level, _ in self.config.tree()], [
            ("stack", "loose", 0),
            ("folder", "Denmark", 0),
            ("stack", "gw", 1),
            ("folder", "Norway", 0),
            ("folder", "Norway/Oslo 2", 1),
            ("stack", "ap1", 2),
            ("folder", "Norway/Oslo 2/Switches", 2),
            ("stack", "st1", 3),
            ("folder", "Norway/Oslo 10", 1),
            ("folder", "Norway/Oslo 10/Switches", 2),
            ("stack", "sw10", 3),
        ])

    def test_names(self):
        """A folder on the command line is all in it."""
        self.assertEqual(names_of(self.config, ["Norway/Oslo 2"]), ["sw2", "sw1", "ap1"])
        self.assertEqual(names_of(self.config, ["Norway/", "ap1"]), ["sw10", "sw2", "sw1", "ap1"])

        # A switch goes first, a / at the end is for the folder
        self.config.put_folder(["ap1"], "gw")
        self.assertEqual(names_of(self.config, ["gw"]), ["gw"])
        self.assertEqual(names_of(self.config, ["gw/"]), ["ap1"])

        # Only whole levels, and nothing at all is never all of them
        for wrong in ("Nor", "Norway/Oslo", "Oslo 2", "/", ""):
            with self.assertRaisesRegex(ConfigError, "no device, stack or folder"):
                names_of(self.config, [wrong])

    def test_members_of_a_stack_share_it(self):
        self.assertEqual(self.config.folder_of("st1"), "Norway/Oslo 2/Switches")
        self.config.put_folder(["sw2"], " Sweden //  Main   hall / ")
        self.assertEqual({self.config.switches[name].folder for name in ("sw1", "sw2")}, {"Sweden/Main hall"})
        self.write("sw1 10.0.0.1 stack=st1/1 folder=A\nsw2 10.0.0.2 stack=st1/2 folder=B\n")

        with self.assertRaisesRegex(ConfigError, "st1 is in two folders, A and B"):
            Config()

    def test_needs_quotes(self):
        self.write("sw1 10.0.0.1 location=Attic folder=Main hall\n")

        with self.assertRaisesRegex(ConfigError, 'folder="'):
            Config()

    def test_move(self):
        self.config.move_folder("Norway/Oslo 2", "Sweden/North/Oslo 2")
        self.assertEqual(self.config.folder_of("st1"), "Sweden/North/Oslo 2/Switches")
        self.assertEqual(self.config.folder_of("ap1"), "Sweden/North/Oslo 2")
        self.assertEqual(self.config.folder_of("sw10"), "Norway/Oslo 10/Switches")
        self.assertEqual(self.config.lines("switches.conf")[0], "# A comment stays")

        for new, words in (("Sweden/North", "already"), ("Norway/Oslo 10/x", "into itself"), (" / ", "needs a name")):
            with self.assertRaisesRegex(ConfigError, words):
                self.config.move_folder("Norway/Oslo 10", new)

        with self.assertRaisesRegex(ConfigError, "no folder"):
            self.config.move_folder("Norway/Oslo 2", "x")

    def vlans(self, text):
        """Write vlans.conf and read it."""
        with open(self.config.path("vlans.conf"), "w", encoding="utf-8") as handle:
            handle.write(text)

        self.config.sync()
        self.assertEqual(self.config.broken, "")

    def test_vlan_groups(self):
        self.vlans('# Mine\n[far]  folder="Norway/Oslo 2"\n20 lan\n\n[home]\n30 guests\n')
        self.config.put_switch("loose", "10.0.0.9", {"groups": "home"})

        # In a folder it comes after the devices and before the next folder
        names = [row[1] for row in self.rows()]
        self.assertEqual(names[names.index("ap1"):][:3], ["ap1", "far", "Norway/Oslo 2/Switches"])
        self.assertEqual(names[-1], "home")
        self.assertIn("4 devices, 1 VLAN group", self.row("Norway")[2])

        # The lines of VLANs, comments and the others stay when it is moved
        self.press("o", "far", "end", "enter")
        self.assertEqual(self.config.lines("vlans.conf"), ["# Mine", "[far]", "20 lan", "", "[home]", "30 guests"])
        self.press("o", "home", "end", "up", "enter", "VLANs / Main hall")
        self.assertEqual(self.config.lines("vlans.conf")[4:], ['[home] folder="VLANs/Main hall"', "30 guests"])
        self.assertEqual(self.config.groups_of(self.config.switches["loose"]), ["home"])
        self.config.put_vlans("home", [GroupVlan(40, "iot", "")])
        self.assertEqual(sorted(self.config.groups["home"]), [30, 40])
        self.assertEqual(Config().group_folders, {"home": "VLANs/Main hall"})

        # A folder with groups only: no devices for a command, and no mark
        row = self.row("VLANs")
        self.assertIn(" 1 VLAN group", row[2])
        self.assertNotIn("device", row[2])
        self.assertEqual(self.screen.targets(row), [])
        self.screen.inside = {"VLANs": []}
        self.assertFalse(self.screen.is_marked("folder", "VLANs", set()))

        # It is renamed and moved as others, also together with devices
        self.press("N", "VLANs", "Nets")
        self.assertEqual(self.config.group_folders["home"], "Nets/Main hall")
        self.press("n", "Norway", "new")
        self.config.move_folder("Norway", "NO")
        self.assertEqual(Config().group_folders, {"home": "Nets/Main hall", "new": "NO"})
        self.assertEqual(Config().folder_of("ap1"), "NO/Oslo 2")

        # Folded with the rest, and Left goes to its folder
        self.press("left", "new")
        self.assertEqual(self.screen.seek, ("folder", "NO"))
        self.press("left", "NO")
        self.assertNotIn("new", [row[1] for row in self.rows()])
        self.assertIn("far", [row[1] for row in self.rows()])

    def test_names_of_vlan_groups(self):
        # The wrong name can be changed in the box, with the reason over it
        self.press("n", "Denmark", "My group", "SE/Älvängen")
        self.assertEqual(self.screen.boxes[-1][1][1], "My group")
        self.assertIn("letters, digits", self.screen.boxes[-1][1][0])
        self.assertEqual(self.config.group_folders, {"SE/Älvängen": "Denmark"})
        self.press("n", "loose", "SE/Älvängen", "บ้าน/ชั้น-2")
        self.assertIn("already", self.screen.boxes[-1][1][0])

        # It is the same with the ring and the dots as signs of their own
        self.press("g", "ap1", "home", " ", "enter")
        self.config.put_vlans(unicodedata.normalize("NFD", "SE/Älvängen"), [GroupVlan(20, "lan", "")])
        self.assertEqual(list(self.config.groups), ["SE/Älvängen", "บ้าน/ชั้น-2"])
        again = Config()
        self.assertEqual(list(again.vlans_of(again.switches["ap1"])), [20])
        self.assertEqual(again.lines("vlans.conf")[-4:], ["[SE/Älvängen] folder=Denmark", "20      lan", "", "[บ้าน/ชั้น-2]"])

        # The columns stay below each other
        head, rows = view.overview(self.work)

        for row in rows:
            if row[0] == "group":
                self.assertEqual(view.text_width(row[2][:row[2].index(" VLANs for") - 1]), head.index("ADDRESS"))

        for wrong in ("", "/", "/a", "a/", "a//b", "a b", "a,b", "a]", "-a", "a/-b", 'a"', "a#"):
            with self.assertRaisesRegex(ConfigError, "does not fit"):
                self.config.put_vlans(wrong, [])

    def test_wrong_group_line(self):
        for line in ("[home", "[home] x", "[home] folder=A B", "[ho me]", "[home] folder=A folder=B"):
            self.write("")

            with open(self.config.path("vlans.conf"), "w", encoding="utf-8") as handle:
                handle.write(line + "\n")

            with self.assertRaisesRegex(ConfigError, "vlans.conf line 1: expected"):
                Config()

    def test_overview(self):
        head, rows = view.overview(self.work)
        place = head.index("ADDRESS")

        for name, switch in self.config.switches.items():
            text = next(row[2] for row in rows if row[:2] == ("switch", name))
            self.assertEqual(text.index(switch.address), place, text)

        self.assertIn("4 devices, 4 to look at", self.row("Norway")[2])
        self.work.failed["sw1"] = "no answer"
        self.assertEqual(self.row("Norway")[3], view.BAD)
        self.assertEqual(self.row("Norway/Oslo 10")[3], view.WARN)

        # Nothing is different where there are none
        self.write("sw1 10.0.0.1\n")
        self.config.sync()
        self.assertTrue(view.overview(self.work)[0].startswith(f"{'DEVICE':<16} ADDRESS"))

    def test_fold(self):
        self.press("enter", "Norway/Oslo 2")
        self.assertEqual([row[1] for row in self.rows()], ["loose", "Denmark", "gw", "Norway", "Norway/Oslo 2", "Norway/Oslo 10", "Norway/Oslo 10/Switches", "sw10"])
        self.assertIn("+ Oslo 2", self.row("Norway/Oslo 2")[2])

        # It is so the next time too, and a broken file is no trouble
        self.assertEqual(ui.read_folded(), {"Norway/Oslo 2"})
        self.press("enter", "Norway/Oslo 2")
        self.assertEqual(ui.read_folded(), set())

        for text in ("{", "3", json.dumps([["x"], "A"])):
            with open(ui.folded_path(), "w", encoding="utf-8") as handle:
                handle.write(text)

            self.assertEqual(ui.read_folded(), {"A"} if "A" in text else set())

    def test_left(self):
        self.press("left", "sw1")
        self.assertEqual(self.screen.seek, ("folder", "Norway/Oslo 2/Switches"))
        self.press("left", "Norway/Oslo 2/Switches")
        self.assertEqual(self.screen.folded, {"Norway/Oslo 2/Switches"})
        self.press("left", "Norway/Oslo 2/Switches")
        self.assertEqual(self.screen.seek, ("folder", "Norway/Oslo 2"))
        self.screen.seek = None
        self.press("left", "loose")
        self.assertIsNone(self.screen.seek)

    def test_marks(self):
        self.press(" ", "Norway/Oslo 2")
        self.assertEqual(self.screen.marks, {"sw1", "sw2", "ap1"})
        self.screen.inside = {"Norway/Oslo 2": ["sw2", "sw1", "ap1"], "Norway": ["sw10", "sw2", "sw1", "ap1"]}
        self.assertTrue(self.screen.is_marked("folder", "Norway/Oslo 2", self.screen.marks))
        self.assertFalse(self.screen.is_marked("folder", "Norway", self.screen.marks))
        self.press(" ", "Norway/Oslo 2")
        self.assertEqual(self.screen.marks, set())
        self.assertEqual(self.screen.targets(self.row("Norway")), ["sw10", "sw2", "sw1", "ap1"])

    def test_choose_folder(self):
        # The first one of the list, a new one, and none
        self.press("o", "loose", "home", "enter")
        self.assertEqual(self.config.folder_of("loose"), "Denmark")
        self.press("o", "loose", "end", "up", "enter", "Sweden/Stockholm/Routers")
        self.assertEqual(self.config.folder_of("loose"), "Sweden/Stockholm/Routers")
        self.press("o", "loose", "end", "enter")
        self.assertEqual(self.config.folder_of("loose"), "")

        # The marked ones go first, wherever the cursor is. It gets opened
        self.screen.marks = {"gw", "sw2"}
        self.screen.folded = {"Norway", "Norway/Oslo 10"}
        self.press("o", "Norway", "end", "up", "enter", "Norway/Oslo 2")
        self.assertEqual({self.config.folder_of(name) for name in ("gw", "st1")}, {"Norway/Oslo 2"})
        self.assertEqual(self.config.folder_of("sw10"), "Norway/Oslo 10/Switches")
        self.assertEqual(self.screen.folded, {"Norway/Oslo 10"})

    def test_folder_keys(self):
        self.screen.folded = {"Norway/Oslo 2/Switches"}
        self.press("o", "Norway/Oslo 2", "home", "enter")

        # It was not offered to go into itself. The levels are moved in, the
        # numbers are below each other, and the other choices stand apart
        self.assertEqual(self.screen.boxes[-1][1], [
            "",
            " Denmark            1 device",
            " Norway             4 devices",
            "     Oslo 10        1 device",
            "         Switches   1 device",
            "",
            " A new folder, like A/B/C",
            " (none, at the top)",
            "",
        ])
        self.assertEqual(self.config.folder_of("st1"), "Denmark/Oslo 2/Switches")
        self.assertEqual(self.screen.folded, {"Denmark/Oslo 2/Switches"})
        self.assertEqual(self.screen.seek, ("folder", "Denmark/Oslo 2"))

        # Another name, until it is right
        self.press("N", "Denmark/Oslo 2", "a/b", "", "Odense")
        self.assertEqual(self.config.folder_of("ap1"), "Denmark/Odense")
        self.press("N", "Denmark", "Norway", "esc", None)
        self.assertIn("already", self.screen.boxes[-2][0])
        self.assertEqual(self.config.folder_of("ap1"), "Denmark/Odense")


class Arrange(Case):
    """New folders, merged, moved and removed ones, and their order."""

    def names(self, kind="folder"):
        """Return the paths of all folders, in their order."""
        return [name for one, name, _, _ in Config().tree() if one == kind]

    def file(self):
        """Return the lines of folders.conf that are not comments."""
        return [line for line in self.config.lines("folders.conf") if not line.startswith("#")]

    def page(self, row, *keys):
        """Open the page of the folders on a row, and press keys there."""
        self.screen.keys = [*keys, "q"]
        self.screen.list_page = lambda title, foot, head, rows, chosen, marks: self.pages.append((title, [line[2] for line in rows], chosen))
        self.pages = []
        self.screen.command("O", (*row, "", "", "") if row else None)
        self.assertEqual(self.screen.keys, [])

    def test_empty(self):
        self.config.add_folder(" Sweden / Main  hall ")
        self.assertEqual(self.file(), ['"Sweden/Main hall"'])
        self.assertEqual(self.names()[-2:], ["Sweden", "Sweden/Main hall"])
        self.assertIn(" empty", self.row("Sweden")[2])

        for wrong, words in (("Sweden", "already"), ("/", "needs a name")):
            with self.assertRaisesRegex(ConfigError, words):
                self.config.add_folder(wrong)

        # One stays when the last device goes, and when it is moved
        self.config.put_folder(["gw"], "Sweden/Main hall")
        self.assertIn("Denmark", self.names())
        self.config.move_folder("Sweden/Main hall", "Attic")
        self.assertEqual(self.names(), ["Attic", "Denmark", "Norway", "Norway/Oslo 2", "Norway/Oslo 2/Switches", "Norway/Oslo 10", "Norway/Oslo 10/Switches", "Sweden"])
        self.assertEqual(self.config.folder_of("gw"), "Attic")

    def test_merge(self):
        self.config.add_folder("Noway/Oslo 2/Spare")
        self.config.put_vlans("home", [], "Noway/Oslo 2")
        self.config.put_folder(["gw"], "Noway")
        self.config.put_folder_position("Noway", "1,2")
        before = {name: self.config.lines(name) for name in ("switches.conf", "vlans.conf", "folders.conf")}

        with self.assertRaisesRegex(ConfigError, "a folder Norway already"):
            self.config.move_folder("Noway", "Norway")

        self.config.move_folder("Noway", "Norway", merge=True)
        self.assertNotIn("Noway", self.names())
        self.assertIn("Norway/Oslo 2/Spare", self.names())
        self.assertEqual(self.config.folder_of("gw"), "Norway")
        self.assertEqual(self.config.group_folders, {"home": "Norway/Oslo 2"})

        # The one that stays had no position
        self.assertEqual(self.config.folder_positions, {"Norway": "1,2"})
        self.config.undo_folders()
        self.assertEqual({name: self.config.lines(name) for name in before}, before)
        self.assertEqual(Config().folder_of("gw"), "Noway")

        with self.assertRaisesRegex(ConfigError, "no change"):
            self.config.undo_folders()

        # It is not taken back over the change of somebody else
        self.config.move_folder("Noway", "Norway", merge=True)
        self.config.put_switch("later", "10.0.0.30", {})

        with self.assertRaisesRegex(ConfigError, "something else"):
            self.config.undo_folders()

        self.assertIn("later", self.config.switches)

    def test_remove(self):
        self.config.add_folder("Switches/Old")
        self.config.remove_folder("Norway/Oslo 2")
        self.assertEqual(self.config.folder_of("ap1"), "Norway")
        self.assertEqual(self.config.folder_of("st1"), "Norway/Switches")
        self.config.remove_folder("Norway")

        # The two with the same name became one
        self.assertEqual(self.names(), ["Denmark", "Oslo 10", "Oslo 10/Switches", "Switches", "Switches/Old"])
        self.assertEqual(self.config.folder_of("ap1"), "")
        self.config.remove_folder("Switches/Old")
        self.config.remove_folder("Switches")
        self.assertEqual(self.names(), ["Denmark", "Oslo 10", "Oslo 10/Switches"])
        self.assertEqual(self.file(), [])

        # The folder above stays, although nothing is left in it
        self.config.add_folder("A/B")
        self.config.remove_folder("A/B")
        self.assertIn("A", self.names())

    def test_order(self):
        self.config.add_folder("Attic")
        self.config.shift_folder("Norway", -1)
        self.assertEqual([name for name in self.names() if "/" not in name], ["Attic", "Norway", "Denmark"])
        self.config.shift_folder("Norway", -5)
        self.config.add_folder("Basement")
        self.assertEqual([name for name in self.names() if "/" not in name], ["Norway", "Attic", "Denmark", "Basement"])

        # A name keeps its place, and the order by name needs no numbers
        self.config.move_folder("Norway", "Zoo")
        self.assertEqual(self.names()[0], "Zoo")
        self.config.shift_folder("Zoo", 9)
        self.config.shift_folder("Basement", -1)
        self.assertEqual(self.file(), ["Attic"] + ["Basement"])

    def test_page(self):
        self.page(None, "n", "Norwya/Oslo 3", "left", "n", "VLANs")
        self.assertIn("Norwya/Oslo 3/VLANs", self.names())

        # The misspelled one gets the name of the right one
        self.page(("folder", "Norwya"), "N", "a/b", "Norway", "down", "enter", "Norway", "enter")
        self.assertIn("already", self.screen.boxes[-1][0])
        self.assertNotIn("Norwya", self.names())
        self.assertIn("Norway/Oslo 3/VLANs", self.names())

        # Back to two of them, and merged from the list. Undo is for the last
        self.page(("folder", "Norway"), "z", "z", "enter")
        self.assertIn("Norwya", self.names())
        self.assertIn("no change", self.screen.boxes[-1][1][0])
        self.page(("folder", "Norwya"), "m", "down", "enter")
        self.assertNotIn("Norwya", self.names())

    def test_marked(self):
        self.config.put_vlans("home", [])
        self.page(("stack", "loose"), " ", "end", " ", "home", "o", "home", "enter")
        self.assertEqual((self.config.folder_of("loose"), self.config.group_folders["home"]), ("Denmark", "Denmark"))

        # On the first row the marked ones go to the top
        self.page(("stack", "loose"), " ", "home", "o", "enter")
        self.assertEqual(self.config.folder_of("loose"), "")

        # What is in a marked folder goes along, and is not moved on its own
        self.page(("folder", "Norway/Oslo 2"), " ", " ", "home", "o", "home", "enter")
        self.assertEqual((self.config.folder_of("ap1"), self.config.folder_of("st1")), ("Denmark/Oslo 2", "Denmark/Oslo 2/Switches"))

        # Removed on a yes, an empty one at once
        self.page(("folder", "Denmark/Oslo 2"), "D", "n")
        self.page(("folder", "Denmark/Oslo 2"), "D", "y")
        self.assertEqual(self.config.folder_of("ap1"), "Denmark")
        self.config.add_folder("Empty")
        self.page(("folder", "Empty"), "D")
        self.assertNotIn("Empty", self.names())


class Page(test_web.Web, unittest.TestCase):
    """The same over the web page."""

    write = staticmethod(Case.write)

    def setUp(self):
        Case.setUp(self)
        self.serve()

    def test_folders(self):
        self.page.login()
        tree = self.good("/api/state")["tree"]
        self.assertEqual(tree[3], {"kind": "folder", "name": "Norway", "level": 0, "members": ["ap1", "sw1", "sw2", "sw10"], "position": ""})
        self.good("/api/folder", {"names": ["sw1", "loose"], "folder": "Sweden / Hall  1\n"})
        config = Config()
        self.assertEqual([config.folder_of(name) for name in ("st1", "loose")], ["Sweden/Hall 1"] * 2)
        self.good("/api/foldername", {"folder": "Sweden", "new": "Norway/Oslo 2/Sweden"})
        self.assertEqual(Config().folder_of("loose"), "Norway/Oslo 2/Sweden/Hall 1")
        self.bad(409, "already", "/api/foldername", {"folder": "Norway", "new": "Denmark"})
        self.bad(409, "no folder", "/api/foldername", {"folder": "Sweden", "new": "x"})

        # Empty ones, two that become one, their order, and all of it back
        self.good("/api/newfolder", {"folder": "Denmrak / Spare"})
        self.bad(409, "already", "/api/newfolder", {"folder": "Denmrak"})
        self.good("/api/foldername", {"folder": "Denmrak", "new": "Denmark", "merge": True})
        self.assertIn("Denmark/Spare", Config().folders())
        self.assertNotIn("Denmrak", Config().folders())
        self.good("/api/undofolders", {})
        self.bad(409, "no change", "/api/undofolders", {})
        self.assertIn("Denmrak", Config().folders())
        self.good("/api/shiftfolder", {"folder": "Norway", "by": -1})
        self.assertEqual([one["name"] for one in self.good("/api/state")["tree"] if one["kind"] == "folder" and not one["level"]], ["Denmark", "Norway", "Denmrak"])
        self.bad(400, "up is", "/api/shiftfolder", {"folder": "Norway", "by": 3})
        self.good("/api/dropfolder", {"folder": "Denmrak"})
        self.assertIn("Spare", Config().folders())
        self.assertNotIn("Denmrak", Config().folders())
        self.bad(400, "no device", "/api/folder", {"names": [], "folder": "x"})
        self.good("/api/add", {"name": "new", "address": "10.0.0.20", "kind": "linux", "folder": "Denmark/Hosts"})
        self.good("/api/group", {"group": "home", "folder": "Denmark"})
        self.assertEqual(self.good("/api/state")["groups"][0]["folder"], "Denmark")
        self.good("/api/groupfolder", {"group": "home", "folder": "Denmark/VLANs"})
        self.assertEqual(Config().group_folders, {"home": "Denmark/VLANs"})
        self.good("/api/group", {"group": "SE/Älvängen"})
        self.good("/api/groups", {"stack": "loose", "groups": ["SE/Älvängen"]})
        self.assertEqual(Config().switches["loose"].groups, ["SE/Älvängen"])
        self.bad(400, "does not fit", "/api/groups", {"stack": "loose", "groups": ["a//b"]})
        self.bad(404, "no such group", "/api/groupfolder", {"group": "x", "folder": "A"})
        row = next(one for one in self.good("/api/state")["switches"] if one["name"] == "new")
        self.assertEqual(row["folder"], "Denmark/Hosts")


if __name__ == "__main__":
    unittest.main()
