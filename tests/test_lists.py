#!/usr/bin/env python3
"""Tests of the lists to choose from, without a terminal: python3 tests/test_lists.py"""

import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from nclib import view  # noqa: E402
from nclib.config import Config, GroupVlan  # noqa: E402
from nclib.desk import Desk  # noqa: E402
from nclib.known import closed, suggest, takes_many, value_of  # noqa: E402
from nclib.lines import KINDS, Line, read_line  # noqa: E402
from nclib.model import ConfigError, State, Vlan  # noqa: E402
from nclib.pages import menu_of  # noqa: E402
from nclib.ui import Overview  # noqa: E402
from nclib.work import Work  # noqa: E402


class Window:
    """A window of which only the size is asked."""

    def getmaxyx(self):
        """Return the size of a usual terminal."""
        return 24, 80


class Script(Overview):
    """The screen, with the keys from a list and the boxes kept as text."""

    def __init__(self, work):
        self.window = Window()
        self.work = work
        self.desk = Desk(work=work)
        self.followed = None
        self.backdrop = None
        self.waiting = False
        self.news = 0
        self.note = self.noted = self.trouble = ""
        self.marks = set()
        self.inside = {}
        self.folded = set()
        self.chosen = 0
        self.seek = None
        self.keys = []
        self.boxes = []

    def key(self, editing=False):
        """Return the next key; a text is typed in one step."""
        return self.keys.pop(0)

    def box(self, title, foot, lines, top=0, chosen=None, bad=False):
        """Keep what a box shows."""
        self.boxes.append((title, [text.rstrip() for text, _ in lines]))
        return 0, 0, 0, 20

    def prompt(self, title, question, value="", hidden=False, wrong=False):
        """Take the next key as the text."""
        self.boxes.append((title, [question, value]))
        return self.keys.pop(0)

    def follow_key(self):
        """Press nothing while a task goes on."""
        time.sleep(0.02)
        return "tick"

    def ask(self, title, question):
        """Ask for a password like the work does."""
        return self.work.ask(title, question)

    def flush(self):
        """Leave the keys of the list."""

    def still(self):
        """There is no page to keep."""


class ListsTest(unittest.TestCase):
    """The lists."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.config = Config()
        self.config.put_switch("ap1", "10.0.0.5", {"type": "openwrt"})
        self.config.put_switch("ap2", "10.0.0.6", {"type": "openwrt"})
        self.config.put_switch("sw1", "10.0.0.1", {"stack": "st1/1"})
        self.work = Work(self.config, lambda *_: "")
        self.screen = Script(self.work)

    def run_keys(self, what, *args, keys):
        """Do something with these keys, all of them have to be used."""
        self.screen.keys = list(keys)
        result = what(*args)
        self.assertEqual(self.screen.keys, [])
        return result

    def groups(self, name="ap1"):
        """Return the groups of a switch."""
        return self.config.switches[name].groups

    def test_groups(self):
        self.config.put_vlans("home", [GroupVlan(20, "lan", "")])
        choose = self.screen.groups

        # With one group Enter is enough, and Space and Enter does the same
        self.run_keys(choose, "ap1", keys=["enter"])
        self.assertEqual(self.groups(), ["home"])
        self.assertEqual(self.screen.boxes[-1], ("Groups of ap1", ["", " [ ] home   1 VLAN", "", "     A new group...", ""]))
        self.run_keys(choose, "ap2", keys=[" ", "enter"])
        self.assertEqual(self.groups("ap2"), ["home"])

        # Nothing marked is no group, Esc changes nothing
        self.run_keys(choose, "ap2", keys=[" ", "esc"])
        self.assertEqual(self.groups("ap2"), ["home"])
        self.run_keys(choose, "ap2", keys=[" ", "enter"])
        self.assertEqual(self.groups("ap2"), [])

        # A new one is made at once, a wrong name is asked for again
        self.run_keys(choose, "ap1", keys=["down", "enter", "my guests", "guests", "enter"])
        self.assertEqual(self.groups(), ["home", "guests"])
        self.assertEqual(self.config.groups["guests"], {})

    def test_first_group(self):
        self.run_keys(self.screen.groups, "ap1", keys=["home"])
        self.assertEqual(self.groups(), ["home"])

    def test_firewall(self):
        """The groups of rules, and who gets a new line."""
        self.config.put_switch("vm1", "10.0.0.7", {"type": "linux"})
        self.run_keys(self.screen.fw_groups, "vm1", keys=["servers"])
        self.assertEqual(self.config.switches["vm1"].fw, ["servers"])
        self.run_keys(self.screen.fw_groups, "ap1", keys=["enter"])
        self.assertEqual(self.config.switches["ap1"].fw, ["servers"])
        self.assertIn(" [ ] servers   0 lines, for vm1", self.screen.boxes[-1][1])
        self.assertEqual([self.run_keys(self.screen.which_group, "vm1", "rule", keys=keys) for keys in (["enter"], ["down", "enter"], ["esc"])], ["", "servers", None])
        self.assertEqual(self.run_keys(self.screen.which_group, "ap2", "rule", keys=[]), "")

        # Its name gets the group, an address has neither
        line = Line("rule", "", {})
        self.run_keys(self.screen.edit_field, "vm1", line, None, True, "servers", keys=["ssh"])
        self.assertEqual(line.key, "[servers]/rule/ssh")
        line = Line("address", "", {})
        self.run_keys(self.screen.edit_field, "vm1", line, None, True, "", keys=["web"])
        self.assertEqual(line.key, "web")

    def test_menus(self):
        self.assertEqual([kind for kind, _, _ in menu_of("linux")], ["interface", "tunnel", "zone", "forward", "rule", "nat", "mark", "address", "service", "time", "fwgroups"])
        self.assertIn("ssid", [kind for kind, _, _ in menu_of("openwrt")])

    def test_names_for_the_firewall(self):
        self.work.config.put(read_line("services.conf", "web is=tcp/80,tcp/443", "test"))
        self.work.config.put(read_line("times.conf", "worktime is=mon-fri/08:00-17:00", "test"))

        for key, name in (("service", "@web"), ("time", "@worktime")):
            field = KINDS["rule"].field(key)
            line = Line("rule", "gw/rule/x", {})
            self.assertTrue(takes_many(line, field))
            known = [value_of(entry) for entry in suggest(self.work, "gw", line, field, lambda kind: [])]
            self.assertEqual(known[0], name)
            self.assertEqual([value for value in known if field.wrong(value)], [])

            # A name is not offered for itself
            line = Line(key, name[1:], {})
            known = [value_of(entry) for entry in suggest(self.work, "gw", line, KINDS[key].field("is"), lambda kind: [])]
            self.assertNotIn(name, known)
            self.assertEqual([value for value in known if KINDS[key].field("is").wrong(value)], [])

    def test_stack(self):
        self.assertEqual(self.run_keys(self.screen.ask_stack, "sw2", keys=["enter"]), "")
        self.assertEqual(self.run_keys(self.screen.ask_stack, "sw2", keys=["down", "enter"]), "st1/2")
        self.assertEqual(self.run_keys(self.screen.ask_stack, "sw2", keys=["end", "enter", "st2"]), "st2/1")
        self.assertIsNone(self.run_keys(self.screen.ask_stack, "sw2", keys=["esc"]))

    def test_rename_a_stack(self):
        rename = self.screen.rename_stack
        self.config.put_switch("sw2", "10.0.0.2", {"stack": "st1/2", "location": "Attic, rack 2"})
        self.config.put_switch("sw3", "10.0.0.3", {"stack": "st2/1"})
        before = "\n".join(self.config.lines("switches.conf"))

        # Esc and the same name change nothing
        self.run_keys(rename, "st1", keys=[None])
        self.run_keys(rename, "st1", keys=["st1"])
        self.assertEqual("\n".join(self.config.lines("switches.conf")), before)

        # What is wrong or taken is asked for again: a stack, a switch in it,
        # and a switch on its own
        self.run_keys(rename, "st1", keys=["my stack", "", "st2", "sw1", "ap1", " attic "])
        self.assertEqual([lines[0] for _, lines in self.screen.boxes[-5:]], [
            "The name of a stack has letters, digits and _ . - only", "The name of a stack has letters, digits and _ . - only",
            "There is a stack st2 already", "sw1 is the name of a device", "ap1 is the name of a device"])

        # Only the name is another one, on every member
        self.assertEqual("\n".join(self.config.lines("switches.conf")), before.replace("st1/", "attic/"))
        self.assertEqual([switch.name for switch in Config().stacks()["attic"]], ["sw1", "sw2"])
        self.assertIn("attic", self.screen.note)

        # The key is for the row of the stack, that of a switch renames the switch
        self.run_keys(self.screen.command, "N", ("stack", "attic"), keys=["st1"])
        self.assertIn("st1", self.config.stacks())

        # A switch on its own has no stack to rename
        with self.assertRaisesRegex(ConfigError, "on its own"):
            rename("ap1")

        with self.assertRaisesRegex(ConfigError, "on its own"):
            self.config.rename_stack("ap1", "new")

    def test_location(self):
        about = self.screen.about

        # The first place has to be typed, then it is in the list
        self.run_keys(about, ["ap1"], keys=["l", 'Attic,  "rack" \\2', "esc"])
        self.assertEqual(self.config.switches["ap1"].location, 'Attic, "rack" \\2')
        self.run_keys(about, ["ap2", "sw1"], keys=["l", "enter", "esc"])
        self.assertEqual(self.config.switches["sw1"].location, 'Attic, "rack" \\2')
        self.assertEqual(self.config.switches["sw1"].options["stack"], "st1/1")

        # Esc changes nothing, the last row removes it
        self.run_keys(about, ["ap1"], keys=["l", "esc", "l", "end", "enter", "esc"])
        self.assertEqual(self.config.switches["ap1"].location, "")
        self.assertNotEqual(self.config.switches["ap2"].location, "")

        # Another change of the line keeps it
        self.config.put_switch("ap2", "10.0.0.7", self.config.switches["ap2"].options)
        self.assertEqual(Config().switches["ap2"].location, 'Attic, "rack" \\2')

    def test_location_column(self):
        self.assertNotIn("LOCATION", view.overview(self.work)[0])
        self.config.put_location("sw1", "Källare")
        self.config.put_location("ap1", "ชั้นใต้ดิน")
        self.config.put_location("ap2", "A place with a name that is long")
        head, rows = view.overview(self.work)
        place = head.index("NOTES")
        texts = {row[1]: row[2] for row in rows if row[0] == "switch"}

        for text in texts.values():
            self.assertEqual(view.text_width(text[:text.index("never asked")]), place)

    def test_location_without_quotes(self):
        with open(self.config.path("switches.conf"), "a", encoding="utf-8") as handle:
            handle.write("ap3 10.0.0.8 location=Attic rack\n")

        with self.assertRaisesRegex(ConfigError, "needs quotes"):
            Config()

    def test_letters(self):
        self.assertEqual(self.run_keys(self.screen.choose, "Edit", ["s  one", "v  two"], 0, "sv", keys=["v"]), 1)

    def test_all_stands_alone(self):
        mark = self.screen.mark_many
        known = ["all  every one", "ap1", "ap2"]
        self.assertEqual(self.run_keys(mark, "On", known, ["all"], keys=["down", " ", " ", "enter"]), ["ap1", "ap2"])
        self.assertEqual(self.run_keys(mark, "On", known, ["ap1", "ap2"], keys=["home", " ", "enter"]), ["all"])

        # A value that is in no list stays
        self.assertEqual(self.run_keys(mark, "Port", ["22  ssh"], ["8000-8010"], keys=["home", " ", "enter"]), ["8000-8010", "22"])

    def test_fields(self):
        self.config.put_vlans("home", [GroupVlan(20, "lan", "")])
        self.config.put_switch("ap1", "10.0.0.5", {"type": "openwrt", "groups": "home"})
        line = Line("ssid", "guest", {"on": "ap1"})
        fields = KINDS["ssid"]
        self.run_keys(self.screen.edit_field, "ap1", line, fields.field("vlan"), False, keys=["enter"])
        self.run_keys(self.screen.edit_field, "ap1", line, fields.field("on"), False, keys=["down", " ", "enter"])
        self.run_keys(self.screen.edit_field, "ap1", line, fields.field("bands"), False, keys=[" ", " ", "enter"])
        self.assertEqual(line.options, {"vlan": "20", "on": "ap1,ap2", "bands": "2g,5g"})

        # The last row of a field that is not needed empties it
        self.run_keys(self.screen.edit_field, "ap1", line, fields.field("vlan"), False, keys=["end", "enter"])
        self.assertEqual(line["vlan"], "")

    def test_every_value_fits(self):
        """All that is offered has to be taken by the check of its field."""
        self.config.put_vlans("home", [GroupVlan(20, "lan", "")])
        self.config.put_switch("ap1", "10.0.0.5", {"type": "openwrt", "groups": "home"})

        for file, text in (
            ("networks.conf", "ap1/lan vlan=20 address=10.0.20.1/24"),
            ("networks.conf", "ap2/lan vlan=20 address=10.0.20.2/24"),
            ("wifi.conf", "ap2/5g country=SE"),
            ("wireguard.conf", "vpn/ap1 address=10.0.99.1/24"),
            ("wireguard.conf", "vpn/ap2 address=10.0.99.2/24"),
            ("firewall.conf", "ap1/zone/lan networks=lan input=accept output=accept forward=accept"),
        ):
            self.config.put(read_line(file, text, "test"))

        radio = ["radio0", "wifi-device", {"band": "5g"}]
        bridge = ["br", "device", {"name": "br-lan", "type": "bridge"}]
        self.work.states["ap1"] = State(ports=["lan1", "lan2"], vlans={20: Vlan(20), 77: Vlan(77)}, uci={"wireless": [radio], "network": [bridge]})
        names = {"tunnel": "vpn/ap1", "radio": "ap1/radio0"}
        offered = {}

        for kind, about in KINDS.items():
            line = Line(kind, names.get(kind, "ap1/x"), {})

            for field in about.fields:
                known = [value_of(entry) for entry in suggest(self.work, "ap1", line, field, lambda _: [])]
                offered[kind, field.key] = known
                self.assertEqual(len(known), len(set(known)), field.key)

                for value in known:
                    self.assertEqual(field.wrong(value), "", (kind, field.key, value))

                if known and takes_many(line, field) and not closed(line, field):
                    self.assertEqual(field.wrong(",".join(value for value in known if value != "any")), "", field.key)

        self.assertEqual(offered["ssid", "vlan"], ["20", "77"])
        self.assertEqual(offered["network", "device"], ["lan1", "lan2", "br-lan"])
        self.assertEqual(offered["network", "gateway"], ["10.0.20.2"])
        self.assertEqual(offered["radio", "channel"][:2], ["auto", "36"])
        self.assertEqual(offered["radio", "country"].count("SE"), 1)
        self.assertEqual(offered["tunnel", "routes"], ["10.0.20.0/24"])
        self.assertEqual(offered["tunnel", "via"], ["ap1", "ap2"])
        self.assertEqual(offered["rule", "from"], ["router", "lan", "any"])

    def test_mark_several_untagged_vlans(self):
        self.screen.keys = ["u", "down", "a", "down", "u", "u", "enter"]
        marks, first = self.screen.mark_vlans("Port 1", {20: "lan", 30: "guest", 40: "iot"}, {}, 0)
        self.assertEqual((marks, first), ({20: "U", 30: "U", 40: "U"}, 40))
        self.assertIn("PVID", self.screen.boxes[-1][1][2])

        # With one of them u moves it
        self.screen.keys = ["u", "down", "u", "enter"]
        self.assertEqual(self.screen.mark_vlans("Port 1", {20: "lan", 30: "guest"}, {}, 0), ({30: "U"}, 30))


if __name__ == "__main__":
    unittest.main()
