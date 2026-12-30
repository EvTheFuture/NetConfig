#!/usr/bin/env python3
"""Tests of a new switch and its move to another place: python3 tests/test_move.py"""

import contextlib
import io
import os
import socket
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_web  # noqa: E402

from nclib import cli, move  # noqa: E402
from nclib.config import Config, GroupVlan, Switch  # noqa: E402
from nclib.drivers.omada_es import OmadaEs  # noqa: E402
from nclib.model import ConfigError, SwitchError  # noqa: E402
from nclib.move import Move, read_target  # noqa: E402

ROUTES = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
"""


def route(interface, network, gateway="0.0.0.0", length=24, metric=0):
    """Return a line as the kernel has it."""
    words = [int.from_bytes(bytes(int(part) for part in address.split(".")), "little") for address in (network, gateway)]
    mask = int.from_bytes(((1 << length) - 1 << 32 - length).to_bytes(4, "big"), "little")
    return f"{interface} {words[0]:08X} {words[1]:08X} 0001 0 0 {metric} {mask:08X} 0 0 0\n"


class Quick:
    """The two switches of the other tests, and nobody waits."""

    answer = test_all.Case.answer
    again = test_all.Case.again
    texts = test_all.Case.texts

    def quick(self):
        """Make all waits short."""
        for one, name, value in ((Move, "look_s", 0.05), (Move, "address_s", 1), (Move, "plug_s", 5), (OmadaEs, "look_s", 0.01), (OmadaEs, "restart_s", 1)):
            patch = mock.patch.object(one, name, value)
            patch.start()
            self.addCleanup(patch.stop)


class NewSwitch(Quick, unittest.TestCase):
    """802.1Q VLAN is off on a switch that was never configured."""

    def setUp(self):
        test_all.Case.setUp(self)
        self.quick()
        self.new.enabled = False
        self.config.put_vlans("lab", [GroupVlan(20, "mgmt", ""), GroupVlan(30, "iot", "")])
        self.config.put_switch("sw2", self.new.address, {"stack": "st1/2", "groups": "lab"})
        self.config.put_ports([("sw2", 9, "trunk", "")])
        self.again()

    def test_turned_on_in_the_plan(self):
        texts = self.texts("sw2")
        self.assertIn("802.1Q VLAN", texts[0])
        self.assertEqual(self.work.plan("sw2").errors, [])
        self.assertTrue(any(text.startswith("VLAN 20 mgmt: new") for text in texts))
        self.work.apply("sw2", texts, self.said.append)
        self.assertTrue(self.new.enabled)
        self.assertEqual(self.new.writes[0][0], "/qvlan/vlan_switch_status")
        self.assertEqual(self.new.vlans[20], ("mgmt", {9: "T"}))
        self.assertEqual(self.texts("sw2"), [])
        self.assertEqual(self.new.saved, 0)

    def test_not_as_expected_after_it(self):
        self.new.after_enable = {1: "U"}
        texts = self.texts("sw2")

        with self.assertRaisesRegex(SwitchError, "look at the changes again"):
            self.work.apply("sw2", texts, self.said.append)

        # Only that one was done
        self.assertEqual(len(self.new.writes), 1)

    def test_switch_without_groups(self):
        self.work.refresh("sw2")
        errors = Move(self.work, "sw2", read_target("127.0.0.7/8", "", 20)).check(self.work.states["sw2"])[1]
        self.assertIn("802.1Q VLAN is off", errors[0])


class MoveTest(Quick, unittest.TestCase):
    """Another address and another management VLAN."""

    def setUp(self):
        test_all.Case.setUp(self)
        self.quick()
        self.new.management = 1
        self.new.place.update({"ip_address": "127.0.0.1", "subnet_mask": "255.0.0.0"})
        self.new.vlans[20][1][3] = "U"
        self.new.pvids[3] = 20
        self.new.here = 1
        self.port = self.new.server.server_port
        self.addCleanup(lambda: self.new.server.server_close())

    def move(self, address="127.0.0.7/8", vid=20, gateway="127.0.0.9", save=False):
        """Move the switch."""
        Move(self.work, "sw2", read_target(address, gateway, vid)).run(self.said.append, save)

    def plug_when_told(self, vid):
        """Move the cable as soon as it is said."""
        def tell(text):
            self.said.append(text)

            if "MOVE THE CABLE" in text:
                self.new.plug(vid)

        return tell

    def test_both_in_one_go(self):
        self.work.refresh("sw2")
        self.work.save("sw2")
        mover = Move(self.work, "sw2", read_target("127.0.0.7/8", "127.0.0.9", 20))
        lines, errors = mover.check(self.work.states["sw2"])
        self.assertEqual(errors, [])
        self.assertIn("address: 127.0.0.1/8 to 127.0.0.7/8", lines)
        self.assertIn("management VLAN: 1 to 20 (port 3 untagged, port 9-10 tagged)", lines)
        self.assertIn("port 3.", "\n".join(lines))
        mover.run(self.plug_when_told(20), False)
        self.assertEqual([path for path, _ in self.new.writes], ["/system_summary/ip_settings_status", "/qvlan/management_vlan_status"])
        self.assertEqual(self.new.place, {"dhcp_settings": "0", "auto_dns": "0", "ip_address": "127.0.0.7", "subnet_mask": "255.0.0.0", "default_gateway": "127.0.0.9", "dns_server": "0.0.0.0"})
        self.assertEqual(Config().switches["sw2"].address, f"127.0.0.7:{self.port}")
        self.assertEqual(Config().switches["sw2"].options["stack"], "st1/2")
        self.assertEqual(self.new.saved, 1)
        self.assertEqual(self.work.saved("sw2"), (False, ["management VLAN"]))
        self.assertIn("NOT saved", self.said[-1])
        self.assertEqual(self.work.route, "auto")

    def test_save_only_when_it_is_there(self):
        # The computer is in both VLANs, so nothing has to be told
        self.new.here = None
        self.move(save=True)
        self.assertEqual(self.new.saved, 1)
        self.assertEqual(self.work.saved("sw2"), (True, []))
        self.assertNotIn("CABLE", " ".join(self.said))

    def through_another(self):
        """Reach it through another computer, at its two places only."""
        self.new.here = None
        self.new.seen = {("127.0.0.1", 1), ("127.0.0.7", 20)}
        patch = mock.patch.object(move, "way_to", lambda _: ("eth0", "192.0.2.1", 0))
        patch.start()
        self.addCleanup(patch.stop)

    def test_without_contact_in_between(self):
        self.through_another()
        self.move(save=True)

        # The stand-in has a thread for each request, so any can be first
        self.assertEqual({path for path, _ in self.new.writes}, {"/qvlan/management_vlan_status", "/system_summary/ip_settings_status"})
        self.assertEqual((self.new.management, self.new.saved), (20, 1))
        self.assertEqual(Config().switches["sw2"].address, f"127.0.0.7:{self.port}")

    def test_the_progress(self):
        self.through_another()
        seen = []

        def watch(one):
            seen.append((one.now, one.looking, one.work.reading))

        self.work.refresh("sw2")
        mover = Move(self.work, "sw2", read_target("127.0.0.7/8", "", 20))
        mover.run(self.said.append, True, watch)
        self.assertEqual(mover.now, len(mover.steps) - 1)
        self.assertEqual(len(mover.seconds), len(mover.steps))
        self.assertEqual(sorted({now for now, _, _ in seen}), list(range(-1, len(mover.steps))))
        self.assertEqual({mover.steps[now] for now, looking, _ in seen if looking}, {"find it at 127.0.0.7 in VLAN 20"})
        self.assertFalse(self.work.reading)
        self.assertEqual(move.step_lines(["one", "two", "three"], 1, [3.7, 2])[0][0], "[ ok ] one      3 s")

    def test_stop_looking(self):
        self.through_another()
        self.new.seen = {("127.0.0.1", 1)}

        # Only the looking can be stopped, so a true answer before is ignored
        with self.assertRaisesRegex(SwitchError, "you stopped looking.*power off and on"):
            Move(self.work, "sw2", read_target("127.0.0.7/8", "", 20)).run(self.said.append, True, lambda _: True)

        self.assertEqual(len(self.new.writes), 2)

    def test_the_vlan_is_sent_first(self):
        driver = self.work.connect("sw2")
        self.addCleanup(self.work.leave, driver)
        sent = []

        with mock.patch.object(driver, "at_once", lambda requests, *_: sent.append(requests) or [b'{"error_code": 0}'] * 2):
            driver.set_place("127.0.0.7", "255.0.0.0", "0.0.0.0", 20)

        # First it is only asked
        self.assertEqual([body for _, body in sent[0]], [None, None])
        self.assertEqual([path for path, _ in sent[1]], ["/qvlan/management_vlan_status", "/system_summary/ip_settings_status"])

    def test_they_arrive_together(self):
        got = []

        with socket.create_server(("127.0.0.1", 0)) as server:
            def listen():
                both = [server.accept()[0] for _ in range(2)]
                early = [one.recv(4096) for one in both]
                last = [one.recv(4096) for one in both]
                got.extend(zip(early, last))

                for one in both:
                    one.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    one.close()

            thread = threading.Thread(target=listen, daemon=True)
            thread.start()
            driver = OmadaEs(Switch("sw9", "127.0.0.1:%d" % server.getsockname()[1], {}))
            self.assertEqual(driver.at_once([("/one", b"first"), ("/two", b"second")]), [b"ok", b"ok"])
            thread.join(5)

        # All but the last byte of both was there before
        self.assertEqual([(early.split()[1], early[-4:], last) for early, last in got], [(b"/one", b"firs", b"t"), (b"/two", b"econ", b"d")])

    def test_not_taken_at_once(self):
        self.through_another()
        self.new.ignore_places = True

        with self.assertRaisesRegex(SwitchError, "answers at 127.0.0.1 again"):
            self.move(save=True)

        self.assertEqual(Config().switches["sw2"].address, self.new.address)
        self.assertEqual(self.new.saved, 0)

    def test_not_found_afterwards(self):
        self.through_another()
        self.new.seen = {("127.0.0.1", 1)}

        with mock.patch.object(Move, "plug_s", 0.3), self.assertRaisesRegex(SwitchError, "power off and on"):
            self.move(save=True)

        self.assertEqual(Config().switches["sw2"].address, self.new.address)
        self.assertEqual(self.new.saved, 0)

    def test_only_one_session(self):
        self.new.here = None
        self.new.one_session = True
        self.move(save=True)
        self.assertEqual((self.new.management, self.new.saved), (20, 1))
        self.assertFalse(self.new.session)

    def test_nobody_moves_the_cable(self):
        with mock.patch.object(Move, "plug_s", 0.3), self.assertRaisesRegex(SwitchError, "NOTHING WAS SAVED"):
            self.move(save=True)

        self.assertEqual(self.new.saved, 0)

        # Later it is found where the file says
        self.new.plug(20)
        self.work.refresh("sw2")
        self.assertEqual(self.work.states["sw2"].management_vlan, 20)

    def test_the_address_is_not_taken(self):
        self.new.ignore_places = True

        with self.assertRaisesRegex(SwitchError, "still at 127.0.0.1"):
            self.move()

        self.assertEqual(self.new.management, 1)
        self.assertEqual(Config().switches["sw2"].address, self.new.address)

    def test_go_on_after_half_of_it(self):
        # The computer has no address there
        self.new.here = 5

        with self.assertRaisesRegex(SwitchError, "do the move again"):
            self.move()

        self.assertEqual(Config().switches["sw2"].address, f"127.0.0.7:{self.port}")
        self.assertEqual(self.new.management, 1)
        self.new.plug(None)
        self.move(save=True)
        self.assertEqual(self.new.management, 20)

    def test_what_is_refused(self):
        state = self.work.refresh("sw2")

        def errors(address, vid, gateway=""):
            return " ".join(Move(self.work, "sw2", read_target(address, gateway, vid)).check(state)[1])

        self.assertIn("already", errors("127.0.0.1/8", 1))
        self.assertIn("not on the switch", errors("127.0.0.7/8", 77))
        state.vlans[20].ports.clear()
        self.assertIn("no port", errors("127.0.0.7/8", 20))

        for address, gateway in (("127.0.0.7", ""), ("10.0.0.0/24", ""), ("10.0.0.255/24", ""), ("foo/24", ""), ("10.0.0.5/24", "10.0.1.1"), ("10.0.0.5/24", "10.0.0.5"), ("10.0.0.5/24", "foo")):
            with self.assertRaises(ConfigError):
                read_target(address, gateway, 1)

    def test_the_address_is_in_use(self):
        self.new.here = None

        with mock.patch.object(move, "answers", lambda *_: True), self.assertRaisesRegex(SwitchError, "something answers"):
            self.move()

        self.assertEqual(self.new.writes, [])

    def test_what_the_computer_needs(self):
        path = os.path.join(self.dir.name, "routes")
        target = read_target("10.0.20.5/24", "", 20)

        def needs(*lines):
            with open(path, "w", encoding="ascii") as handle:
                handle.write(ROUTES + "".join(lines))

            with mock.patch.object(move, "ROUTE_TABLE", path):
                return "\n".join(move.wrong_way(self.work, "10.0.0.1", target))

        near = route("eth0", "10.0.0.0")
        self.assertIn("doas ip addr add 10.0.20.250/24 dev eth0", needs(near))
        self.assertIn("doas ip addr add 10.0.20.250/24 dev eth0", needs(near, route("wlan0", "0.0.0.0", "192.0.2.1", 0)))
        self.assertEqual(needs(near, route("eth0", "10.0.20.0")), "")

        # The new network is on another interface already
        text = needs(near, route("wlan0", "10.0.20.0"))
        self.assertIn("doas ip addr add 10.0.20.250/32 dev eth0", text)
        self.assertIn("doas ip route add 10.0.20.5/32 dev eth0 src 10.0.20.250", text)
        self.assertEqual(needs(near, route("wlan0", "10.0.20.0"), route("eth0", "10.0.20.5", length=32)), "")
        self.assertEqual(needs(route("eth0", "0.0.0.0", "192.0.2.1", 0)), "")

    def test_the_command(self):
        self.new.here = None
        words = ["netconfig", "sw2", "--move", "127.0.0.7/8", "--vlan", "20", "--save"]
        shown = io.StringIO()

        with mock.patch.object(sys, "argv", words), mock.patch.object(cli, "ask", self.answer), mock.patch("builtins.input", lambda _: "yes"), contextlib.redirect_stdout(shown):
            self.assertEqual(cli.main(), 0, shown.getvalue())

        self.assertIn("checked and saved", shown.getvalue())
        self.assertEqual(self.new.management, 20)


class MoveOnThePage(Quick, test_web.Web, unittest.TestCase):
    """The same on the web page."""

    def setUp(self):
        MoveTest.setUp(self)
        self.serve()
        self.answers = {"aster password": "", "password for": "Secret-12345"}

    def test_move(self):
        self.new.here = None
        self.page.login()
        self.bad(409, "not asked yet", "/api/place?name=sw2")
        self.job("/api/refresh", {"names": ["sw2"]})
        found = self.good("/api/place?name=sw2")
        self.assertEqual((found["address"], found["vlan"]), ("127.0.0.1/8", "1"))
        self.assertIn({"value": "20", "text": "VLAN20       port 3 untagged, port 9-10 tagged"}, found["vlans"])
        self.bad(409, "length", "/api/place", {"name": "sw2", "address": "127.0.0.7", "gateway": "", "vlan": "20"})
        shown = self.job("/api/place", {"name": "sw2", "address": "127.0.0.7/8", "gateway": "", "vlan": "20"})
        self.assertTrue(shown["ready"] and shown["move"])
        self.assertEqual(self.new.writes, [])
        done = self.job("/api/deploy", {"job": shown["id"], "save": True, "password": test_web.WORD})
        self.assertIn("checked and saved", self.text(done))
        self.assertEqual(self.new.management, 20)


if __name__ == "__main__":
    unittest.main()
