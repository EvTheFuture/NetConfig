#!/usr/bin/env python3
"""Tests against a stand-in for a Netgear switch: python3 tests/test_netgear.py"""

import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from fake_netgear import FakeNetgear  # noqa: E402

from fake_switch import FakeSwitch  # noqa: E402

from nclib import webswitch  # noqa: E402
from nclib.config import Config, GroupVlan, parse_use  # noqa: E402
from nclib.drivers.netgear_gs import ports_in  # noqa: E402
from nclib.drivers.omada_es import OmadaEs  # noqa: E402
from nclib.model import ConfigError, LoginError, LoginUnclear, Stopped, SwitchError  # noqa: E402
from nclib.ui import Overview  # noqa: E402
from nclib.work import Work, fitting_name  # noqa: E402


class Case(unittest.TestCase):
    """One switch and an empty directory for the files."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.switch = FakeNetgear()
        self.addCleanup(self.switch.server.server_close)
        self.config = Config()
        self.config.put_vlans("home", [GroupVlan(20, "lan", ""), GroupVlan(30, "guest", "")])
        self.config.put_switch("gs1", self.switch.address, {"type": "netgear-gs", "groups": "home"})
        self.password = "Secret-12345"
        self.asked = []
        self.work = Work(self.config, self.answer)
        self.said = []

    def answer(self, _, question):
        """Answer a question for a password."""
        self.asked.append(question)
        return "" if "aster password" in question else self.password

    def texts(self):
        """Return the steps after asking the switch."""
        self.work.refresh("gs1")
        return [step.text for step in self.work.plan("gs1").steps]

    def apply(self, save=False):
        """Make the changes."""
        self.work.apply("gs1", self.texts(), self.said.append, save)

    def test_read(self):
        state = self.work.refresh("gs1")
        self.assertEqual((state.model, state.firmware, state.hostname, state.management_vlan), ("GS108Tv2", "5.4.2.30", "closet", 1))
        self.assertEqual(state.info, {"MAC address": "02:00:00:00:00:02", "Serial number": "EXAMPLE2", "Boot version": "B5.4.0.1", "IP address": "10.0.0.8", "Subnet mask": "255.255.255.0"})
        self.assertEqual(state.ports, list(range(1, 9)))
        self.assertEqual({port: link for port, link in state.links.items() if link}, {1: "1Gbps", 3: "100M half"})
        self.assertEqual(state.vlans[1].ports, {port: "U" for port in range(1, 9)})
        self.assertEqual(state.vlans[1].lags, {lag: "U" for lag in range(1, 5)})
        self.assertEqual((state.vlans[2].name, state.vlans[2].ports), ("Voice_VLAN", {}))
        self.assertEqual(state.settings["port settings"][1], ["", "Enable", "Auto", "Enable", "1518"])
        self.assertEqual(self.switch.writes, [])
        self.assertIn("gs1: password", self.asked[-1])
        self.assertNotIn("user", self.asked[-1])

    def test_deploy(self):
        self.switch.priorities[2] = 5
        self.config.put_port("gs1", 1, "trunk", "")
        self.config.put_port("gs1", 2, "access=20", "")
        self.config.put_port("gs1", 8, "tagged", "")
        self.apply()
        self.assertEqual(self.switch.vlans[20], ["lan", "Static", {1: "T", 2: "U", 8: "T"}])
        self.assertEqual(self.switch.vlans[30], ["guest", "Static", {1: "T", 8: "T"}])
        lags = {("lag", lag): "U" for lag in range(1, 5)}
        self.assertEqual(self.switch.vlans[1][2], {**{port: "U" for port in (1, 3, 4, 5, 6, 7)}, **lags})
        self.assertEqual(self.switch.pvids, {**{port: 1 for port in range(1, 9)}, 2: 20})
        self.assertEqual(self.switch.priorities[2], 5)
        self.assertEqual(self.switch.saved, 0)
        self.assertEqual(self.texts(), [])

        # The two that every one of them has are no reason for a warning
        self.assertEqual(self.work.plan("gs1").warnings, [])
        self.assertEqual(self.work.saved("gs1")[0], False)
        self.work.save("gs1")
        self.assertEqual(self.switch.saved, 1)
        self.assertEqual(self.work.saved("gs1")[0], True)

    def test_rename(self):
        self.switch.vlans[20] = ["old", "Static", {3: "T"}]
        self.switch.vlans[30] = ["guest", "Static", {}]
        self.assertEqual(self.texts(), ["VLAN 20: name old to lan"])
        self.apply()
        self.assertEqual(self.switch.vlans[20], ["lan", "Static", {3: "T"}])

    def test_names_of_the_factory_stay(self):
        self.config.put_vlans("home", [GroupVlan(1, "mgmt", ""), GroupVlan(2, "servers", "")])
        self.config.put_port("gs1", 4, "access=2", "")
        self.apply()
        self.assertEqual(self.switch.vlans[2], ["Voice VLAN", "Default", {4: "U"}])
        self.assertEqual(self.texts(), [])

    def test_import(self):
        self.switch.vlans[20] = ["lan", "Static", {1: "T", 2: "U"}]
        self.switch.vlans[40] = ["my cams", "Static", {1: "T"}]
        self.switch.vlans[1][2].pop(2)
        self.switch.pvids[2] = 20
        self.config.put_vlans("other", [GroupVlan(20, "lan", "")])
        self.config.put_switch("gs1", self.switch.address, {"type": "netgear-gs"})
        self.assertEqual(self.work.import_switch("gs1", "other"), [])
        self.assertEqual({vid: vlan.name for vid, vlan in self.config.groups["other"].items()}, {20: "lan", 40: "my_cams"})
        self.assertEqual(self.config.ports["gs1", 2].text, "access=20")
        self.assertEqual(self.texts(), [])
        self.assertEqual(self.switch.writes, [])

    def test_not_taken(self):
        self.config.put_port("gs1", 2, "access=20", "")

        for page, words in (("vlan_cfg", "did not take VLAN 20 lan"), ("members", "did not take the ports of VLAN 20"), ("qnp_port_cfg_rw", "did not take PVID 20 for port 2")):
            with self.subTest(page):
                self.switch.ignore = (page,)

                with self.assertRaisesRegex(SwitchError, words + ".*NOTHING WAS SAVED"):
                    self.apply(save=True)

                # It never leaves its old VLAN before it is in the new one
                self.assertIn(2, self.switch.vlans[1][2])
                self.assertEqual(self.switch.saved, 0)

    def test_lag(self):
        self.switch.lag_ports = "g5,g6"
        self.config.put_port("gs1", 5, "access=20", "")
        self.work.refresh("gs1")
        self.assertEqual(self.work.states["gs1"].lag_ports, [5, 6])
        self.assertIn("port 5 is in a LAG", self.work.plan("gs1").errors[0])

    def test_ids(self):
        self.config.put_vlans("home", [GroupVlan(4094, "high", "")])
        self.work.refresh("gs1")
        self.assertEqual(self.work.plan("gs1").errors, ["VLAN 4094: the switch takes ids up to 4093"])

    def test_login(self):
        self.password = "wrong"

        with self.assertRaisesRegex(LoginError, "wrong password"):
            self.work.refresh("gs1")

        self.switch.login_error = "Maximum number of sessions"

        with self.assertRaises(LoginUnclear):
            self.work.refresh("gs1")

        # Each time once, a retry could lock it
        self.assertEqual(self.switch.logins, 2)

    def test_backup(self):
        self.assertEqual(self.work.take_backups(["gs1"], self.said.append), {})
        _, data = self.work.open_backup(self.work.backups.list(["gs1"])[0])
        self.assertEqual(data, self.switch.config_file)
        self.assertNotIn("gave no file", "".join(self.said))

    def test_backup_without_a_file(self):
        self.switch.config_file = b""
        self.config.put_port("gs1", 2, "access=20", "")
        self.apply()
        self.assertIn("the switch gave no file", "".join(self.said))
        self.assertEqual(self.switch.pvids[2], 20)

    def test_add_in_the_text_ui(self):
        screen = Overview.__new__(Overview)
        screen.work = self.work
        asked = []
        texts = {"Its name": "gs2", "The address of gs2": self.switch.address}
        screen.say = self.said.append
        screen.prompt = lambda title, question, *_: asked.append(question) or texts[question]
        screen.jump_hosts = lambda *_: ""
        screen.ask_stack = lambda *_: ""
        screen.refresh_all = lambda names: [self.work.refresh(name) for name in names]
        screen.add_switch()
        self.assertEqual(self.config.switches["gs2"].kind, "netgear-gs")
        self.assertEqual(self.work.states["gs2"].model, "GS108Tv2")
        self.assertIn("Netgear", self.said[-1])

        # There is no user to ask for
        self.assertEqual(asked, list(texts))

    def replaced(self, **vlans):
        """Return an Omada switch in the files that gets the ports of gs1."""
        everyone = {port: "U" for port in range(1, 11)}
        new = FakeSwitch("sw1", vlans.get("vlans") or {1: ("VLAN1", everyone)})
        new.management = 1
        new.links = {10: "1Gbps"}
        self.addCleanup(new.server.server_close)
        self.switch.vlans[20] = ["lan", "Static", {1: "T", 2: "U"}]
        self.switch.vlans[30] = ["guest_network_1", "Static", {1: "T", 3: "T"}]
        self.switch.vlans[1][2].pop(2)
        self.switch.vlans[1][2].pop(3)
        self.switch.pvids[2] = 20
        self.config.put_vlans("old", [])
        self.config.put_switch("gs1", self.switch.address, {"type": "netgear-gs"})
        self.config.put_switch("sw1", new.address, {})
        self.work.refresh("sw1")
        return new

    def test_copy_to_an_omada(self):
        new = self.replaced()

        with self.assertRaisesRegex(ConfigError, "no VLANs in the files yet"):
            self.work.copy_plan("gs1", "sw1")

        self.work.import_switch("gs1", "old")
        self.config.put_port("gs1", 2, "access=20", "Printer")
        groups, ports, lines, own = self.work.copy_plan("gs1", "sw1")
        self.assertEqual((groups, [(vlan.vid, vlan.name) for vlan in own]), (["sw1"], [(20, "lan"), (30, "guest_netw")]))
        self.assertEqual([port[1:] for port in ports[:4]], [(1, "trunk", ""), (2, "access=20", "Printer"), (3, "tagged=30", ""), (4, "access=1", "")])
        self.assertIn("VLAN 30: new in the VLAN group sw1, only for sw1, as guest_netw (guest_network_1 does not fit)", lines)
        self.assertNotIn(("sw1", 1), self.config.ports)
        self.work.copy_ports("gs1", "sw1")
        self.assertEqual(self.config.groups["old"][30].name, "guest_network_1")

        # What has to be different is changed in the files
        self.config.put_vlans("sw1", [GroupVlan(30, "guest", "")])
        self.config.put_port("sw1", 9, "tagged", "")
        self.config.put_port("sw1", 10, "access=1", "")
        self.work.refresh("sw1")
        self.work.apply("sw1", [step.text for step in self.work.plan("sw1").steps], self.said.append, True)
        self.assertEqual(new.vlans[20], ("lan", {1: "T", 2: "U", 9: "T"}))
        self.assertEqual(new.vlans[30], ("guest", {1: "T", 3: "T", 9: "T"}))
        self.assertEqual(new.vlans[1][1], {port: "U" for port in (1, 4, 5, 6, 7, 8, 10)})
        self.assertEqual(new.pvids[2], 20)
        self.assertEqual(self.switch.writes, [])

    def test_copy_ports_with_more_than_one_untagged_vlan(self):
        self.replaced()

        # Port 2 was left in VLAN 1 too, port 3 as well with tagged ones, port 5
        # has another PVID, and port 6 is in no VLAN
        self.switch.vlans[1][2].update({2: "U", 3: "U"})
        self.switch.vlans[20][2].update({3: "U", 5: "U"})
        self.switch.pvids[3] = 20
        self.switch.vlans[1][2].pop(5)
        self.switch.vlans[1][2].pop(6)
        self.assertEqual(self.work.import_switch("gs1", "old"), [6])
        self.assertEqual(self.config.ports["gs1", 2].text, "access=20+1")
        self.assertEqual(self.work.import_notes[0], "port 5: access=20, its PVID is 1, it becomes 20")
        self.assertEqual(self.work.import_notes[-1], "port 6: NOT in the files, it is in no VLAN")

        # One that was imported before these were taken
        for port in (2, 3, 5):
            self.config.put_port("gs1", port, "-", "")

        _, ports, lines, _ = self.work.copy_plan("gs1", "sw1")
        self.assertEqual({port: use for _, port, use, _ in ports if port in (2, 3, 5, 6)}, {2: "access=20", 3: "trunk=20", 5: "access=20"})
        self.assertEqual(lines[0], "[warn] NOT copied, set it by hand: port 6")
        self.assertIn("[warn] port 2: it is untagged in VLAN 1,20, with PVID 20: only VLAN 20 there, 1 is left out", lines)
        self.assertIn("[warn] port 5: its PVID is 1, it becomes 20", lines)
        self.assertIn("[warn] port 6: NOT copied, it is in no VLAN", lines)

    def test_copy_ports_go_by_the_pvid(self):
        self.replaced()

        # Untagged in several, none of them VLAN 1, and an ordinary one
        self.switch.vlans[40] = ["cameras", "Static", {2: "U", 4: "U", 5: "U"}]
        self.switch.vlans[30][2].update({2: "U", 4: "U"})

        for port in (2, 4, 5):
            self.switch.vlans[1][2].pop(port, None)
            self.switch.pvids[port] = 40

        self.work.import_switch("gs1", "old")
        self.assertEqual({port: self.config.ports["gs1", port].text for port in (2, 4, 5)}, {2: "access=40+20,30", 4: "access=40+30", 5: "access=40"})
        self.assertEqual(self.work.import_notes, [])
        self.config.put_port("gs1", 2, "-", "Door")
        _, ports, lines, _ = self.work.copy_plan("gs1", "sw1")
        self.assertIn(("sw1", 2, "access=40", "Door"), ports)
        self.assertIn("[warn] port 2: it is untagged in VLAN 20,30,40, with PVID 40: only VLAN 40 there, 20,30 is left out", lines)
        self.work.copy_ports("gs1", "sw1")
        self.work.refresh("sw1")
        self.assertIn("port 2: PVID 1 to 40", [step.text for step in self.work.plan("sw1").steps])

        # The source itself has nothing to change
        self.assertEqual([step.text for step in self.work.plan("gs1").steps if "port 2" in step.text or "port 4" in step.text], [])

    def test_copy_ports_with_all_their_untagged_vlans(self):
        new = self.replaced()
        self.switch.vlans[30][2].update({2: "U"})
        self.work.import_switch("gs1", "old")
        self.assertEqual({port: line.text for port, line in self.work.copy_several("gs1", "sw1").items()}, {2: "access=20+30"})
        screen = Overview.__new__(Overview)
        screen.work = self.work
        screen.pick = lambda *_, **__: "gs1"
        asked = []
        screen.choose = lambda title, options, chosen=0, keys="", notes=(): (asked.append(notes), 1)[1]
        screen.show = lambda *_, **__: True
        screen.copy_from("sw1")
        self.assertEqual(asked, [["port 2: untagged in VLAN 20,30, its PVID is 20"]])
        self.assertEqual(self.config.ports["sw1", 2].text, "access=20+30")
        self.work.refresh("sw1")
        self.work.apply("sw1", [step.text for step in self.work.plan("sw1").steps], self.said.append, False)
        self.assertEqual((new.vlans[20][1][2], new.vlans[30][1][2], new.pvids[2]), ("U", "U", 20))
        self.assertNotIn(2, new.vlans[1][1])
        self.assertEqual(self.work.plan("sw1").steps, [])

    def test_deploy_several_untagged_vlans(self):
        self.config.put_port("gs1", 2, "access=30+20", "")
        self.apply()
        self.assertEqual((self.switch.vlans[20][2][2], self.switch.vlans[30][2][2], self.switch.pvids[2]), ("U", "U", 30))
        self.assertNotIn(2, self.switch.vlans[1][2])
        self.assertEqual(self.texts(), [])

    def test_the_use_of_a_port(self):
        for text in ("access=20", "access=20+30,40", "trunk", "trunk=1+20", "trunk=20+1,30", "tagged", "tagged=20/untagged=30+40-42", "tagged=20"):
            self.assertEqual(parse_use(text, "here").text, text)

        for text in ("access=20+20", "access=20+", "tagged=20/untagged=30+20", "tagged=20/untagged=", "-=20+30", "access=+20"):
            with self.assertRaises(ConfigError):
                parse_use(text, "here")

    def test_copy_ports_that_take_tagged_frames_only(self):
        self.replaced()
        self.switch.vlans[1][2].update({2: "U", 3: "U"})
        self.switch.vlans[20][2].update({3: "T", 5: "U"})
        self.switch.vlans[1][2].pop(5)
        self.switch.pvids[5] = 20
        self.switch.tagged_only = (1, 3, 6)
        self.work.import_switch("gs1", "old")

        # The files have the switch as it is
        self.assertEqual(self.config.ports["gs1", 1].text, "trunk")
        _, ports, lines, _ = self.work.copy_plan("gs1", "sw1")
        self.assertEqual({port: use for _, port, use, _ in ports}, {1: "tagged", 2: "access=20", 3: "tagged", 4: "access=1", 5: "access=20", 7: "access=1", 8: "access=1"})
        self.assertIn("[warn] port 1: it takes tagged frames only, so untagged in VLAN 1 is left out", lines)
        self.assertIn("[warn] port 6: NOT copied, it takes tagged frames only and has no tagged VLAN, so nothing gets in there", lines)

        # What was changed in the files counts
        self.config.put_port("gs1", 1, "access=30", "Desk")
        self.assertIn(("sw1", 1, "access=30", "Desk"), self.work.copy_plan("gs1", "sw1")[1])

    def test_copy_from_an_omada_goes_by_the_pvid(self):
        everyone = {port: "U" for port in range(1, 11)}
        new = self.replaced(vlans={1: ("VLAN1", dict(everyone)), 20: ("lan", {2: "U"})})
        new.pvids[2] = 20
        self.work.import_switch("sw1", "omada")
        self.assertEqual(self.config.ports["sw1", 2].text, "access=20+1")
        _, ports, _, _ = self.work.copy_plan("sw1", "gs1")
        self.assertIn(("gs1", 2, "access=20", ""), ports)

    def test_only_the_pvid_is_wrong(self):
        self.replaced()
        self.switch.pvids[2] = 1
        self.config.put_switch("gs1", self.switch.address, {"type": "netgear-gs", "groups": "old"})
        self.config.put_vlans("old", [GroupVlan(20, "lan", ""), GroupVlan(30, "guest_network_1", "")])
        self.config.put_port("gs1", 2, "access=20", "")
        self.assertEqual(self.texts(), ["port 2: PVID 1 to 20"])

    def test_copy_with_other_groups(self):
        self.replaced()
        self.work.import_switch("gs1", "old")

        # Its own group has all of them, with other names, and one more
        self.config.put_vlans("mine", [GroupVlan(20, "a", ""), GroupVlan(30, "b", ""), GroupVlan(50, "c", "")])
        self.config.put_switch("sw1", self.config.switches["sw1"].address, {"groups": "mine"})
        groups, ports, *_ = self.work.copy_plan("gs1", "sw1")
        self.assertEqual((groups, ports[0]), ([], ("sw1", 1, "tagged=20,30/untagged=1", "")))

        # One is missing there, and the other has another name. Who else is in
        # the group gets nothing
        self.config.put_vlans("less", [GroupVlan(20, "a", "")])
        self.config.put_switch("sw1", self.config.switches["sw1"].address, {"groups": "less"})

        self.config.put_port("sw1", 10, "tagged", "")
        lines = self.work.copy_plan("gs1", "sw1")[2]
        self.assertIn("VLAN 20: stays a, on gs1 it is lan", lines)
        self.assertIn("port 10  stays tagged, so it gets the new VLANs too", lines)

        for _ in range(2):
            self.work.copy_ports("gs1", "sw1")
            self.assertEqual(self.config.switches["sw1"].groups, ["less", "sw1"])
            self.assertEqual({vid: vlan.name for vid, vlan in self.config.vlans_of(self.config.switches["sw1"]).items()}, {20: "a", 30: "guest_netw"})

        self.assertEqual(sorted(self.config.groups["less"]), [20])

    def test_fitting_name(self):
        wrong = OmadaEs.check_name
        self.assertEqual(fitting_name("Switch_Management", wrong, set()), "Switch_Man")
        self.assertEqual(fitting_name("Switch_Management", wrong, {"Switch_Man"}), "Switch_Ma2")
        self.assertEqual(fitting_name("a-b", wrong, set()), "a_b")
        self.assertEqual(fitting_name("lan", wrong, {"lan"}), "lan")

    def test_copy_in_the_text_ui(self):
        self.replaced()
        self.work.import_switch("gs1", "old")
        screen = Overview.__new__(Overview)
        screen.work = self.work
        shown = []
        screen.pick = lambda title, question, known, **_: known[0]
        screen.show = lambda title, lines, **_: shown.append(lines) or len(shown) > 1
        screen.copy_from("sw1")
        self.assertNotIn(("sw1", 2), self.config.ports)
        screen.copy_from("sw1")
        self.assertEqual(self.config.ports["sw1", 2].text, "access=20")

    def test_other_headings(self):
        for old, new in (("PVID Configured  (1 to 4093)", "PVID (1 to 4093)"), ("Interface", "<table><tr><td>Port</td></tr></table>")):
            self.switch.other[old] = new

        self.assertEqual(self.work.refresh("gs1").pvids, {port: 1 for port in range(1, 9)})

    def test_page_as_text(self):
        self.switch.other[".vlanId"] = ".otherId"
        state = self.work.refresh("gs1")
        self.assertEqual({vid: vlan.name for vid, vlan in state.vlans.items()}, {1: "Default", 2: "Voice_VLAN", 3: "Auto-Video"})
        self.assertEqual(state.facts["builtin"], [1, 2, 3])

    def test_unexpected_page_is_kept(self):
        self.switch.other[">g"] = ">x"
        self.switch.other[".vlanId"] = ".otherId"
        self.switch.other["VALUE=\"Default\""] = "VALUE=\"?\""

        with self.assertRaisesRegex(SwitchError, "not as expected.*pages/gs1.txt") as caught:
            self.work.refresh("gs1")

        with open(str(caught.exception).rpartition(" is in ")[2], encoding="utf-8") as handle:
            text = handle.read()

        self.assertIn("===== /switching/dot1q/vlan_cfg.html", text)
        self.assertNotIn("10.0.0.8", text)
        self.assertNotIn(self.password, text)

    def slow(self, path, seconds):
        """Make the switch slow with one page."""
        answer = self.switch.answer

        def late(handler, form):
            if handler.path == path:
                time.sleep(seconds)

            answer(handler, form)

        self.switch.answer = late

    def test_waiting_is_told_and_can_be_stopped(self):
        self.slow("/switching/dot1q/vlan_port_cfg_rw.html", 3)
        told = []

        def stop(name, doing):
            told.append((name, doing))

            if doing.startswith("VLAN"):
                raise Stopped(doing)

        self.work.patience = stop
        start = time.monotonic()

        with self.assertRaisesRegex(Stopped, "stopped while asking for VLAN 2, 2 of 3"):
            self.work.refresh("gs1")

        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual({name for name, _ in told}, {"gs1"})

        with open(os.path.join(self.dir.name, "state", "pages", "gs1-times.txt"), encoding="utf-8") as handle:
            text = handle.read()

        self.assertIn("GET /switching/dot1q/vlan_cfg.html", text)
        self.assertNotIn(self.switch.address, text)

        # Nothing holds the switch any more
        self.work.patience = lambda *_: None
        self.switch.answer = type(self.switch).answer.__get__(self.switch)
        self.assertEqual(sorted(self.work.refresh("gs1").vlans), [1, 2, 3])

    def test_a_form_goes_out_in_one_piece(self):
        sent = []
        real = webswitch.QuickSocket.sendall

        def sendall(sock, data, *rest):
            sent.append(bytes(data))
            return real(sock, data, *rest)

        with mock.patch.object(webswitch.QuickSocket, "sendall", sendall):
            self.work.refresh("gs1")

        # One piece for each request, with the form after the headers
        self.assertTrue(all(one.startswith((b"GET ", b"POST ")) for one in sent))
        self.assertTrue(all(one.partition(b"\r\n\r\n")[2] for one in sent if one.startswith(b"POST ")))

    def test_silent(self):
        self.slow("/switching/dot1q/vlan_port_cfg_rw.html", 3)
        self.work.patience = lambda *_: None

        with mock.patch.object(webswitch.WebSwitch, "limit_s", 0.5), self.assertRaisesRegex(SwitchError, "no answer for VLAN 2, 2 of 3"):
            self.work.refresh("gs1")

    def test_a_change_cannot_be_stopped(self):
        self.config.put_port("gs1", 2, "access=20", "")
        texts = self.texts()
        self.slow("/switching/dot1q/vlan_cfg.html", 0.3)
        self.work.patience = mock.Mock(side_effect=Stopped)
        self.work.apply("gs1", texts, self.said.append, False)
        self.assertEqual(self.switch.pvids[2], 20)
        self.work.patience.assert_not_called()

    def test_ports_in(self):
        self.assertEqual(ports_in("g1, g3-g5"), {1, 3, 4, 5})
        self.assertEqual(ports_in("g1 g2;"), {1, 2})
        self.assertEqual(ports_in("ch1"), set())


if __name__ == "__main__":
    unittest.main()
