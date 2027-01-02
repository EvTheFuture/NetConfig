#!/usr/bin/env python3
"""Tests against stand-ins for switches: python3 tests/test_all.py"""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from fake_switch import FakeSwitch  # noqa: E402

from nclib import cli, view  # noqa: E402
from nclib.config import Config, GroupVlan, move_old_files  # noqa: E402
from nclib.logins import AESGCM, Logins, WrongMaster  # noqa: E402
from nclib.model import ConfigError, LoginError, LoginUnclear, NoMaster, SwitchError  # noqa: E402
from nclib.ui import edit_line  # noqa: E402
from nclib.work import Work  # noqa: E402

EXTRA = list(range(20, 32)) + list(range(50, 60))


def configured():
    """Return a switch like one that was set up by hand."""
    vlans = {1: ("VLAN1", {})}

    for vid in EXTRA:
        vlans[vid] = (f"VLAN{vid}", {port: "T" for port in (1, 2, 3, 4, 7, 8, 9, 10)})

    vlans[20][1].update({5: "U", 6: "U"})
    return FakeSwitch("sw1", vlans, {5: 20, 6: 20})


def fresh():
    """Return a switch that has its management VLAN only."""
    return FakeSwitch("sw2", {1: ("VLAN1", {port: "U" for port in range(1, 11)}), 20: ("VLAN20", {9: "T", 10: "T"})})


class Case(unittest.TestCase):
    """Two switches of one stack and an empty directory for the files."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.old, self.new = configured(), fresh()
        self.addCleanup(self.old.server.server_close)
        self.addCleanup(self.new.server.server_close)
        self.config = Config()
        self.config.put_switch("sw1", self.old.address, {"stack": "st1/1"})
        self.config.put_switch("sw2", self.new.address, {"stack": "st1/2"})
        self.password = "Secret-12345"
        self.master = ""
        self.asked = []
        self.work = Work(self.config, self.answer)
        self.said = []

    def answer(self, _, question):
        """Answer a question for a password."""
        self.asked.append(question)
        return self.master if "aster password" in question else self.password

    def again(self):
        """Start the program again."""
        self.asked = []
        self.work = Work(self.config, self.answer)

    def texts(self, name):
        """Return the steps of a switch after asking it."""
        self.work.refresh(name)
        return [step.text for step in self.work.plan(name).steps]

    def apply(self, name, save=True):
        """Make the changes of a switch."""
        self.work.apply(name, self.texts(name), self.said.append, save)

    def write(self, name, text):
        """Write one of the files."""
        with open(self.config.path(name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_info(self):
        self.config.put_location("sw1", "Attic, rack 2")
        self.assertIn(("  never asked (r in the overview asks it)", "warn"), view.info_lines(self.work, "sw1"))
        self.work.refresh("sw1")

        # It is known the next time too
        self.again()
        text = "\n".join(line for line, _ in view.info_lines(self.work, "sw1"))

        for words in ("Attic, rack 2", "ES210X-M2", "EXAMPLE1", "02-00-00-00-00-01", "10, 1 with a link"):
            self.assertIn(words, text)

        self.assertNotIn("Gateway", text)

    def test_import_changes_nothing(self):
        odd = self.work.import_switch("sw1", "home")
        self.assertEqual(odd, [])
        self.assertEqual(sorted(self.config.groups["home"]), EXTRA)
        uses = {port: line.text for (name, port), line in self.config.ports.items() if name == "sw1"}
        self.assertEqual(uses, {1: "tagged", 2: "tagged", 3: "tagged", 4: "tagged", 5: "access=20", 6: "access=20", 7: "tagged", 8: "tagged", 9: "tagged", 10: "tagged"})
        self.assertEqual(self.texts("sw1"), [])
        self.assertEqual(self.old.writes, [])

    def test_group_reaches_the_other_switch(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 9, "trunk", "Cable to sw1")
        self.config.put_port("sw2", 2, "access=22", "Printer")
        self.apply("sw2")
        self.assertEqual(sorted(self.new.vlans), [1] + EXTRA)
        self.assertEqual(self.new.vlans[50], ("VLAN50", {9: "T"}))
        self.assertEqual(self.new.vlans[22][1], {2: "U", 9: "T"})
        self.assertEqual(self.new.vlans[1][1], {port: "U" for port in range(1, 11) if port != 2})
        self.assertEqual(self.new.pvids[2], 22)
        self.assertEqual(self.new.saved, 1)
        self.assertEqual(self.texts("sw2"), [])
        self.assertEqual(self.old.writes, [])
        self.assertIn("sw2: checked and saved", self.said)
        backups = os.listdir(os.path.join(os.environ["NETCONFIG_STATE"], "backup"))
        self.assertEqual(len(backups), 2)

    def test_tagged_only_trunk(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 9, "trunk=none", "")
        self.apply("sw2")
        self.assertNotIn(9, self.new.vlans[1][1])
        self.assertEqual({vid for vid, vlan in self.new.vlans.items() if vlan[1].get(9) == "T"}, set(EXTRA))
        self.assertEqual(self.new.pvids[9], 1)

    def test_joins_before_it_leaves(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 2, "access=22", "")
        texts = self.texts("sw2")
        joined = next(index for index, text in enumerate(texts) if text.startswith("VLAN 22"))
        self.assertLess(joined, texts.index("port 2: PVID 1 to 22"))
        self.assertEqual(texts[-1], "VLAN 1: port 2 no member")

    def test_not_saved_when_not_taken(self):
        self.work.import_switch("sw1", "home")
        self.new.ignore_writes = True

        with self.assertRaisesRegex(SwitchError, "NOTHING WAS SAVED"):
            self.apply("sw2")

        self.assertEqual(self.new.saved, 0)
        self.assertEqual(len(self.new.writes), 1)

    def test_not_saved_when_lost(self):
        self.work.import_switch("sw1", "home")
        self.new.lose_after = 3

        with self.assertRaisesRegex(SwitchError, "NOTHING WAS SAVED"):
            self.apply("sw2")

        self.assertEqual(self.new.saved, 0)

    def test_no_backup_no_change(self):
        self.work.import_switch("sw1", "home")
        self.new.no_backup = True

        with self.assertRaisesRegex(SwitchError, "nothing was changed"):
            self.apply("sw2")

        self.assertEqual(self.new.writes, [])

    def test_changed_since_shown(self):
        self.work.import_switch("sw1", "home")
        texts = self.texts("sw2")
        self.new.vlans[21] = ("VLAN21", {})

        with self.assertRaisesRegex(SwitchError, "nothing was done"):
            self.work.apply("sw2", texts, self.said.append)

        self.assertEqual(self.new.writes, [])

    def test_management_vlan_is_not_cut(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 9, "access=22", "")
        self.config.put_port("sw2", 10, "access=22", "")
        self.work.refresh("sw2")
        self.assertIn("could not be reached", self.work.plan("sw2").errors[0])

    def test_vlan_outside_the_groups_stays(self):
        self.work.import_switch("sw1", "home")
        self.new.vlans[300] = ("other", {3: "T"})
        self.apply("sw2")
        self.assertEqual(self.new.vlans[300], ("other", {3: "T"}))
        self.assertIn("VLAN 300 is in no group", self.work.plan("sw2").warnings[0])

    def test_too_many_vlans(self):
        self.config.put_vlans("big", [GroupVlan(vid, "", "") for vid in range(300, 332)])
        self.config.put_switch("sw2", self.new.address, {"groups": "big"})
        self.work.refresh("sw2")
        self.assertIn("at most", self.work.plan("sw2").errors[0])

    def test_wrong_password_once(self):
        self.password = "wrong"

        with self.assertRaises(LoginError):
            self.work.refresh("sw1")

        self.assertEqual(self.old.logins, 1)

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_logins_are_remembered(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.work.refresh("sw2")
        self.assertEqual(len([one for one in self.asked if "password for the user" in one]), 2)
        path = self.config.path("logins.enc")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

        with open(path, "rb") as handle:
            data = handle.read()

        for secret in (self.password, self.master, "admin", "sw1"):
            self.assertNotIn(secret.encode(), data)

        self.again()
        self.work.refresh("sw1")
        self.work.refresh("sw2")
        self.assertEqual(len(self.asked), 1)

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_changed_password_is_asked_and_saved(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.again()
        self.old.password = self.password = "Another-12345"
        self.old.logins = 0
        self.assertRaises(LoginError, self.work.refresh, "sw1")
        self.assertEqual(self.old.logins, 1)
        self.work.refresh("sw1")
        self.again()
        self.work.refresh("sw1")
        self.assertEqual(len(self.asked), 1)

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_saved_login_stays_when_unclear(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.old.user, self.old.refusal, self.old.refusal_code = "nobody", b"Error 404: Not Found", 404
        self.assertRaises(LoginUnclear, self.work.refresh, "sw1")
        self.old.user = "admin"
        self.asked = []
        self.work.refresh("sw1")
        self.assertEqual(self.asked, [])

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_wrong_master(self):
        path = self.config.path("logins.enc")
        logins = Logins(path)
        logins.create("correct horse")
        logins.put("sw1", "admin", self.password)
        self.assertRaises(WrongMaster, Logins(path).open, "wrong horse")
        answers = iter(["wrong horse", ""])
        work = Work(self.config, lambda _, question: next(answers))
        self.assertRaises(NoMaster, work.open_logins)

        with open(path, encoding="ascii") as handle:
            text = handle.read()

        # One changed character of the salt is noticed too
        place = text.index('"salt": "') + 9
        self.write("logins.enc", text[:place] + ("A" if text[place] != "A" else "B") + text[place + 1:])
        self.assertRaises(WrongMaster, Logins(path).open, "correct horse")

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_wrong_master_asks_no_switch_password(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        path = self.config.path("logins.enc")

        with open(path, "rb") as handle:
            before = handle.read()

        self.again()
        answers = iter(["wrong horse", "", "wrong horse", "", "wrong horse", "correct horse"])
        self.work.ask = lambda _, question: (self.asked.append(question), next(answers))[1]

        # Not for what reads, and not for a backup, which would be open then
        self.assertRaises(NoMaster, self.work.refresh, "sw1")
        self.assertRaises(NoMaster, self.work.take_backups, ["sw1"], self.said.append)
        self.assertEqual(self.work.backups.list(), [])

        # The right one still opens what was saved
        self.work.refresh("sw1")
        self.assertEqual(len(self.asked), 6)
        self.assertTrue(all("aster password" in question for question in self.asked))
        self.assertIn("Wrong", self.asked[1])

        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), before)

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_command_stops_without_the_master(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.again()
        self.master = ""
        self.assertRaises(NoMaster, cli.refresh, self.work, ["sw1", "sw2"])
        self.assertEqual(len(self.asked), 1)

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_new_master_and_forget(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.work.refresh("sw2")
        self.master = "battery staple"
        self.work.change_master()
        path = self.config.path("logins.enc")
        self.assertRaises(WrongMaster, Logins(path).open, "correct horse")
        self.assertEqual(self.work.logins.forget(["sw1", "nobody"]), ["sw1"])
        logins = Logins(path)
        logins.open("battery staple")
        self.assertEqual(list(logins.entries), ["sw2"])

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_clear(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.work.refresh("sw2")
        self.assertEqual(self.work.forget(["sw1"]), ["sw1"])
        self.asked = []
        self.work.refresh("sw1")
        self.work.refresh("sw2")
        self.assertEqual(self.asked, ["sw1: password for the user admin"])
        self.work.clear_master()
        self.assertFalse(self.work.logins.exists)
        self.asked = []
        self.work.refresh("sw2")
        self.assertIn("Choose a master password", self.asked[0])
        self.assertEqual(len(self.asked), 3)

    def test_clear_without_saved_logins(self):
        self.work.refresh("sw1")
        self.assertEqual(self.work.forget(["sw1"]), [])
        self.asked = []
        self.work.refresh("sw1")
        self.assertEqual(self.asked[-1].split(" (")[0], "sw1: password for the user admin")

    @unittest.skipUnless(AESGCM, "needs py3-cryptography")
    def test_two_at_once_keep_both(self):
        path = self.config.path("logins.enc")
        one, two = Logins(path), Logins(path)
        one.create("correct horse")
        two.open("correct horse")
        one.put("sw1", "admin", "a")
        two.put("sw2", "admin", "b")
        self.assertEqual(sorted(two.entries), ["sw1", "sw2"])

    def test_refused_with_an_http_error(self):
        self.password = "wrong"
        self.old.refusal_code = 404

        # With the reason in the answer, and with none
        for refusal, kind in ((b'{"error_code": 7401}', LoginError), (b"Error 404: Not Found", LoginUnclear)):
            self.old.refusal = refusal
            self.asked = []
            self.assertRaises(kind, self.work.refresh, "sw1")
            self.assertRaises(kind, self.work.refresh, "sw1")
            questions = [one for one in self.asked if "password for the user" in one]
            self.assertEqual(questions, ["sw1: password for the user admin"] * 2 if AESGCM else questions)

    def test_wrong_login_is_counted(self):
        self.password = "wrong"
        self.old.refusal = b'{"error_code": 7416, "result": {"attempt": 2, "wait_time": 0}}'

        # It is asked for each time, never sent again by itself
        for _ in range(2):
            self.asked = []

            with self.assertRaisesRegex(LoginError, "tried as admin, 3 tries left"):
                self.work.refresh("sw1")

            self.assertIn("sw1: password for the user admin", self.asked[-1])

        self.old.refusal = b'{"error_code": 7416, "result": {"attempt": 5, "wait_time": 60}}'

        with self.assertRaisesRegex(LoginUnclear, "wait 60 seconds"):
            self.work.refresh("sw1")

    def test_every_switch_has_its_own_password(self):
        self.new.password = "Other-12345"
        words = {"sw1": "Secret-12345", "sw2": "Other-12345"}
        self.work.ask = lambda _, question: words.get(question.split(":")[0], "")
        self.work.refresh("sw1")
        self.work.refresh("sw2")
        self.assertEqual((self.old.logins, self.new.logins), (1, 1))

    def test_other_user(self):
        self.old.user = "somebody"
        self.assertRaises(LoginError, self.work.refresh, "sw1")
        self.work.new_login("sw1", "somebody")
        self.work.refresh("sw1")
        self.assertEqual(self.config.switches["sw1"].stack, "st1")

    def test_nothing_saved_without_a_master(self):
        self.work.refresh("sw1")
        self.assertFalse(os.path.exists(self.config.path("logins.enc")))

    def test_edit_line(self):
        for value, place, keys, wanted in (
            ("cable", 5, ["left", "left", "X"], ("cabXle", 4)),
            ("cable", 5, ["home", "delete", "right", "back"], ("ble", 0)),
            ("cable", 0, ["left", "back", "end", "right", "delete", "s"], ("cables", 6)),
            ("cable", 3, ["\x0b"], ("cab", 3)),
            ("cable", 3, ["\x15"], ("", 0)),
            ("cable", 3, ["up", "\t", "resize"], ("cable", 3)),
            # A letter with a mark over it: passed and deleted as one
            ("ae\u0301b", 4, ["left", "left"], ("ae\u0301b", 1)),
            ("ae\u0301b", 1, ["delete"], ("ab", 1)),
        ):
            with self.subTest(value=value, keys=keys):
                for key in keys:
                    value, place = edit_line(value, place, key)

                self.assertEqual((value, place), wanted)

    def test_files_keep_comments(self):
        self.config.put_vlans("home", [GroupVlan(130, "lan", "Clients")])
        self.write("vlans.conf", "# mine\n[home]\n# clients\n130 lan Clients\n\n[lab]\n140 lab\n")
        self.config.load()
        self.config.put_vlans("home", [GroupVlan(130, "lan", "All clients"), GroupVlan(131, "", "Spare")])

        with open(self.config.path("vlans.conf"), encoding="utf-8") as handle:
            text = handle.read()

        self.assertEqual(text, "# mine\n[home]\n# clients\n130     lan         All clients\n131     -           Spare\n\n[lab]\n140 lab\n")

    def test_wrong_lines(self):
        for name, text in (
            ("switches.conf", "one\n"),
            ("switches.conf", "sw1 10.0.0.1 groups=none\n"),
            ("switches.conf", "sw1 10.0.0.1 colour=red\n"),
            ("switches.conf", "sw1 10.0.0.1 stack=a/1\nsw2 10.0.0.2 stack=a/1\n"),
            ("vlans.conf", "10 lan\n"),
            ("vlans.conf", "[a]\n4095 lan\n"),
            ("ports.conf", "sw1/1 both\n"),
            ("ports.conf", "sw1/1 access\n"),
            ("ports.conf", "sw1/1 tagged=\n"),
            ("ports.conf", "sw1/1 tagged=20,\n"),
            ("ports.conf", "sw1/1 tagged=30-20\n"),
            ("ports.conf", "sw1/1 tagged=20/30\n"),
            ("ports.conf", "sw1/1 tagged=20-30/untagged=25\n"),
            ("ports.conf", "nobody/1 trunk\n"),
        ):
            with self.subTest(text=text):
                with open(self.config.path(name), encoding="utf-8") if os.path.exists(self.config.path(name)) else open(os.devnull, encoding="utf-8") as handle:
                    before = handle.read()

                self.write(name, text)
                self.assertRaises(ConfigError, self.config.load)
                self.write(name, before)

    def test_wrong_change_is_taken_back(self):
        self.assertRaises(ConfigError, self.config.put_port, "sw1", 1, "both", "")
        self.assertRaises(ConfigError, self.config.put_switch, "sw1", self.old.address, {"groups": "none"})
        self.assertEqual(self.config.switches["sw1"].groups, [])

    def test_old_files_are_taken_over(self):
        for name in ("NETCONFIG_DIR", "NETCONFIG_STATE"):
            os.environ[name] = os.path.join(self.dir.name, name, "netconfig")
            os.makedirs(os.path.join(self.dir.name, name, "switchctl"))

        with open(os.path.join(self.dir.name, "NETCONFIG_DIR", "switchctl", "vlans.conf"), "w", encoding="utf-8") as handle:
            handle.write("[home]\n30 lan\n")

        self.assertEqual(len(move_old_files()), 2)
        self.assertEqual(list(Config().groups["home"]), [30])
        self.assertEqual(move_old_files(), [])

    def test_unsaved_is_noticed(self):
        self.work.import_switch("sw1", "home")
        self.assertEqual(self.work.saved("sw1"), (None, []))

        # A change on the web page, and a link that comes up
        self.old.igmp = "0"
        self.old.links[3] = "1000Mbps"
        self.work.refresh("sw1")
        self.assertEqual(self.work.saved("sw1"), (False, ["IGMP snooping"]))
        rows = {row[1]: row for row in view.overview(self.work)[1]}
        self.assertIn("NOT SAVED on the device: IGMP snooping", rows["sw1"][4])
        self.assertEqual(rows["sw1"][3], view.WARN)

        # It is still known after a restart of the program
        self.again()
        self.assertEqual(self.work.saved("sw1")[0], False)
        self.work.save("sw1")
        self.assertEqual((self.work.saved("sw1"), self.old.saved), ((True, []), 1))
        self.old.vlans[21] = ("other", {})
        self.work.refresh("sw1")
        self.assertEqual(self.work.saved("sw1"), (False, ["VLANs"]))

    def test_deploy_without_saving(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 9, "tagged", "")
        self.apply("sw2", save=False)
        self.assertEqual((self.new.saved, self.texts("sw2")), (0, []))
        self.assertEqual(self.work.saved("sw2"), (False, ["VLANs"]))
        self.assertIn("NOT saved", self.said[-1])
        self.work.save("sw2")
        self.assertEqual((self.new.saved, self.work.saved("sw2")), (1, (True, [])))

    def test_deploy_and_save_and_a_stop(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 9, "tagged", "")
        self.apply("sw2")
        self.assertEqual((self.new.saved, self.work.saved("sw2")), (1, (True, [])))
        self.config.put_port("sw2", 3, "access=22", "")
        self.config.put_port("sw2", 4, "access=22", "")
        self.new.lose_after = len(self.new.writes) + 2
        self.assertRaises(SwitchError, self.apply, "sw2")
        self.new.lose_after = None
        self.work.refresh("sw2")
        self.assertEqual((self.new.saved, self.work.saved("sw2")[0]), (1, False))

    def test_port_rows_show_what_waits(self):
        self.work.import_switch("sw1", "home")
        self.work.refresh("sw2")
        self.config.put_port("sw2", 9, "tagged", "Cable")
        self.config.put_port("sw2", 2, "access=22", "")
        rows = {row[1]: row for row in view.port_rows(self.work, "st1")[1]}
        self.assertIn("all tagged ", rows["sw2", 9][2])
        self.assertTrue(rows["sw2", 9][2].endswith("U 1 T 20  ->  T 20-31,50-59"))
        self.assertEqual(rows["sw2", 9][3], view.WARN)
        self.assertIn("U 1  ->  U 22", rows["sw2", 2][2])
        self.assertIn("and PVID 22", rows["sw2", 2][4])
        self.assertNotIn("->", rows["sw1", 9][2])
        self.apply("sw2")
        rows = {row[1]: row for row in view.port_rows(self.work, "st1")[1]}
        self.assertEqual([key for key, row in rows.items() if "->" in row[2] or row[3] == view.WARN], [])
        self.assertTrue(rows["sw2", 9][2].endswith(" T 20-31,50-59"))

    def test_chosen_vlans(self):
        self.work.import_switch("sw1", "home")
        self.config.put_port("sw2", 9, "tagged=20,22-24", "Server")
        self.config.put_port("sw2", 3, "tagged=30,31/untagged=20", "Access point")
        self.assertEqual(self.config.ports["sw2", 3].text, "tagged=30-31/untagged=20")
        self.apply("sw2")

        def marks(port):
            return {vid: vlan[1][port] for vid, vlan in self.new.vlans.items() if port in vlan[1]}

        self.assertEqual(marks(9), {20: "T", 22: "T", 23: "T", 24: "T"})
        self.assertEqual(marks(3), {20: "U", 30: "T", 31: "T"})
        self.assertEqual(self.new.pvids[3], 20)

        # Another VLAN of the group does not come to these ports by itself
        self.config.put_vlans("home", [GroupVlan(70, "", "")])
        self.apply("sw2")
        self.assertEqual(marks(9), {20: "T", 22: "T", 23: "T", 24: "T"})

        # An import finds the same
        for port in (3, 9):
            self.config.put_port("sw2", port, "-", "")

        lines = [line for line in self.config.lines("ports.conf") if not line.startswith("sw2/")]
        self.config.store("ports.conf", lines)
        self.assertEqual(self.work.import_switch("sw2", "home"), [])
        self.assertEqual(self.config.ports["sw2", 9].text, "tagged=20,22-24")
        self.assertEqual(self.config.ports["sw2", 3].text, "tagged=30-31/untagged=20")

        self.config.put_port("sw2", 9, "tagged=20,99", "")
        self.assertIn("VLAN 99 tagged, in no group", self.work.plan("sw2").errors[0])

    def test_tagged_needs_a_group(self):
        self.config.put_port("sw2", 9, "tagged", "")
        self.work.refresh("sw2")
        self.assertIn("no VLANs from a group", self.work.plan("sw2").errors[0])
        self.assertEqual(self.config.ports["sw2", 9].text, "tagged")

    def test_views(self):
        self.work.import_switch("sw1", "home")
        self.work.refresh("sw2")
        _, rows = view.overview(self.work)
        self.assertEqual([row[0] for row in rows], ["stack", "switch", "switch", "group"])
        self.assertIn("20 ports", rows[0][2])
        self.assertIn("21 VLANs missing", rows[2][2])
        self.assertEqual(len(view.port_rows(self.work, "st1")[1]), 20)
        self.assertIn("2/10", view.table_lines(self.work, "st1")[2])


if __name__ == "__main__":
    unittest.main()
