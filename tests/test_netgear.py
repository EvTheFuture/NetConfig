#!/usr/bin/env python3
"""Tests against a stand-in for a Netgear switch: python3 tests/test_netgear.py"""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from fake_netgear import FakeNetgear  # noqa: E402

from nclib.config import Config, GroupVlan  # noqa: E402
from nclib.drivers.netgear_gs import ports_in  # noqa: E402
from nclib.model import LoginError, LoginUnclear, SwitchError  # noqa: E402
from nclib.ui import Overview  # noqa: E402
from nclib.work import Work  # noqa: E402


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
        screen.choose = lambda title, rows: next(index for index, text in enumerate(rows) if "Netgear" in text)
        screen.prompt = lambda title, question, *_: asked.append(question) or texts[question]
        screen.jump_hosts = lambda *_: ""
        screen.ask_stack = lambda *_: ""
        screen.refresh_all = lambda names: [self.work.refresh(name) for name in names]
        screen.add_switch()
        self.assertEqual(self.config.switches["gs2"].kind, "netgear-gs")
        self.assertEqual(self.work.states["gs2"].model, "GS108Tv2")

        # There is no user to ask for
        self.assertEqual(asked, list(texts))

    def test_ports_in(self):
        self.assertEqual(ports_in("g1, g3-g5"), {1, 3, 4, 5})
        self.assertEqual(ports_in("g1 g2;"), {1, 2})
        self.assertEqual(ports_in("ch1"), set())


if __name__ == "__main__":
    unittest.main()
