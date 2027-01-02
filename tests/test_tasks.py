#!/usr/bin/env python3
"""Tests of the tasks in the background: python3 tests/test_tasks.py"""

import os
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_move  # noqa: E402
from test_lists import Script  # noqa: E402

from nclib import ui, view  # noqa: E402
from nclib.config import GroupVlan  # noqa: E402
from nclib.desk import Desk  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.model import ConfigError  # noqa: E402
from nclib.move import read_target  # noqa: E402
from nclib.routes import free_port  # noqa: E402

WAIT_S = 15


class Tasks(test_move.Quick, unittest.TestCase):
    """The two switches of the other tests, asked by tasks."""

    def setUp(self):
        test_all.Case.setUp(self)
        self.quick()
        self.desk = Desk(work=self.work)
        self.gate = threading.Event()
        self.addCleanup(self.gate.set)

    def close_gate(self, fake, part=""):
        """Let a switch answer nothing with PART in it until the gate opens."""
        answer = fake.answer

        def late(handler, *args):
            if part in handler.path:
                self.gate.wait(WAIT_S)

            return answer(handler, *args)

        fake.answer = late

    def until(self, what):
        """Wait until something is true."""
        end = time.monotonic() + WAIT_S

        while not what():
            self.assertLess(time.monotonic(), end, "it took too long")
            time.sleep(0.01)

    def end(self, job, state="done"):
        """Answer what a task asks, until it is over."""
        def over():
            for one in self.desk.live:
                question = one.question

                # Of another task it can be the one that this waits for
                if question:
                    self.desk.answer(one.number, self.answer(*question))

            return not job.running

        self.until(over)
        self.assertEqual(job.state, state, job.lines)
        self.work.sync()
        return job

    def ready(self):
        """Make a change for each switch, and return what shows them."""
        self.config.put_vlans("home", [GroupVlan(90, "iot", "")])

        for name in ("sw1", "sw2"):
            switch = self.config.switches[name]
            self.config.put_switch(name, switch.address, dict(switch.options, groups="home"))

        job = self.end(self.desk.changes(["sw1", "sw2"]))
        self.assertTrue(job.ready)
        return job

    def test_side_by_side(self):
        self.close_gate(self.old)
        first = self.desk.refresh(["sw1"])
        second = self.desk.changes(["sw1"])
        self.end(self.desk.refresh(["sw2"]))
        self.assertIn("sw2", self.work.states)
        self.until(lambda: second.behind is first)
        self.assertTrue(first.running)

        # Nobody has to be asked twice at the same time
        self.assertIs(self.desk.refresh(["sw1"]), first)
        self.gate.set()
        self.end(first)
        self.end(second)
        self.assertIn("sw1", self.work.states)

    def test_a_switch_is_free_when_it_answered(self):
        self.close_gate(self.new)
        every = self.desk.refresh(["sw1", "sw2"])
        self.until(lambda: every.question or "sw1" in self.work.states)

        while "sw1" not in self.work.states:
            self.desk.answer(every.number, self.password)
            time.sleep(0.02)

        self.assertEqual((every.at, every.total), (2, 2))

        # What a later task found out is not lost when the first one ends
        self.old.vlans[77] = ("later", {})
        self.end(self.desk.refresh(["sw1"]))
        self.assertIn(77, self.work.states["sw1"].vlans)
        self.gate.set()
        self.end(every)
        self.assertIn(77, self.work.states["sw1"].vlans)

    def test_deploy(self):
        shown = self.ready()
        job = self.end(self.desk.deploy(shown.number, True))
        self.assertEqual((self.old.vlans[90][0], self.new.vlans[90][0]), ("iot", "iot"))
        self.assertEqual(job.at, job.total)
        self.assertGreater(job.total, 1)
        self.assertEqual((self.old.saved, self.new.saved), (1, 1))

        # They are made once
        with self.assertRaises(ConfigError):
            self.desk.deploy(shown.number, True)

    def test_stop(self):
        shown = self.ready()
        self.close_gate(self.old)
        deploy = self.desk.deploy(shown.number, False)
        waits = self.desk.refresh(["sw1"])
        self.until(lambda: waits.behind)
        self.assertFalse(deploy.stops)

        with self.assertRaisesRegex(ConfigError, "cannot be stopped"):
            self.desk.stop(deploy.number)

        self.desk.stop(waits.number)
        self.end(waits, "failed")
        self.gate.set()
        self.end(deploy)

        # One that reads ends in the middle of it
        self.gate.clear()
        reads = self.desk.refresh(["sw1"])
        self.until(lambda: reads.last[0].startswith("asking") and reads.stops)
        self.desk.stop(reads.number)
        self.end(reads, "failed")
        self.assertIn("stopped", reads.last[0])

    def test_stopped_while_it_asks_for_a_password(self):
        shown = self.ready()
        self.work.passwords.clear()
        deploy = self.desk.deploy(shown.number, False)
        self.until(lambda: deploy.question)
        self.desk.stop(deploy.number)
        self.until(lambda: not deploy.running)
        self.assertEqual(deploy.state, "failed")
        self.assertNotIn(90, self.old.vlans)

    def test_files_changed_during_a_move(self):
        self.config.put_vlans("lab", [GroupVlan(20, "VLAN20", "")])
        self.end(self.desk.refresh(["sw2"]))
        self.close_gate(self.new)
        port = self.new.address.rpartition(":")[2]
        job = self.desk.move_now("sw2", read_target("127.0.0.2/8", "", self.new.management), False)
        self.until(lambda: job.moving)
        self.config.put_location("sw2", "Attic")
        self.gate.set()
        self.end(job)
        switch = self.config.switches["sw2"]
        self.assertEqual((switch.address, switch.location), (f"127.0.0.2:{port}", "Attic"))

    @unittest.skipUnless(AESGCM, "needs cryptography")
    def test_the_master_password_is_asked_once(self):
        self.master = "correct horse"
        self.work.logins.create(self.master)
        self.again()
        self.desk = Desk(work=self.work)
        jobs = [self.desk.refresh([name]) for name in ("sw1", "sw2")]

        for job in jobs:
            self.end(job)

        self.assertEqual(sum("aster" in question for question in self.asked), 1)

    @unittest.skipUnless(AESGCM, "needs cryptography")
    def test_no_master_password_stops_all_that_wait(self):
        self.work.logins.create("correct horse")
        self.again()
        self.desk = Desk(work=self.work)
        jobs = [self.desk.refresh([name]) for name in ("sw1", "sw2")]
        self.until(lambda: any(job.question for job in jobs))

        # Both have to be at the question before it is answered
        time.sleep(1)

        for job in jobs:
            self.end(job, "failed")
            self.assertIn("master password", job.last[0])

        self.assertEqual(len(self.asked), 1)
        self.assertIn("aster password", self.asked[0])

    def test_a_mistake_in_netconfig(self):
        trouble = []
        self.desk.trouble = trouble.append
        job = self.desk.start("look", "A test", ["sw1"], lambda work, job: 1 // 0)
        self.end(job, "failed")
        self.assertIn("ZeroDivisionError", trouble[0])
        self.assertIsNone(self.desk.running)

    # The full screen

    def screen(self):
        """Return the screen with the tasks of this test."""
        screen = Script(self.work)
        screen.desk = self.desk
        return screen

    def test_box(self):
        screen = self.screen()
        self.ready()

        # The changes, the deploy, and how it ended
        screen.keys = ["d", "esc"]
        screen.changes(["sw1", "sw2"], True)
        self.assertEqual(screen.keys, [])
        self.assertIn(90, self.new.vlans)
        self.assertRegex(screen.boxes[-1][0], "Deploy to sw1, sw2: done")
        self.assertIn("sw2: checked, NOT saved on the device (S saves)", screen.boxes[-1][1])

    def test_an_error_in_the_background(self):
        """It is told without a box, which is for what is waited for."""
        screen = self.screen()
        switch = self.work.config.switches["sw1"]
        self.work.config.put_switch("sw1", f"127.0.0.1:{free_port()}", switch.options)
        self.end(self.desk.refresh(["sw1"]), "failed")
        self.assertTrue(screen.meanwhile())
        self.assertIn("sw1", screen.note)
        self.assertEqual((screen.trouble, screen.boxes), (screen.note, []))

        # The same while the user waits for it
        screen.keys = ["enter"]
        self.assertFalse(screen.open_task(self.desk.refresh(["sw1"])))
        self.assertRegex(screen.boxes[-1][0], "stopped$")

    def test_left_in_the_background(self):
        screen = self.screen()
        self.ready().seen = True
        self.close_gate(self.old)
        shown = self.desk.changes(["sw1"])

        with mock.patch.object(screen, "follow_key", lambda: "b"):
            self.assertFalse(screen.open_task(shown))

        self.until(lambda: shown.last[0].startswith("asking"))
        self.assertIn("Changes for sw1", screen.status()[0])
        self.gate.set()
        self.end(shown)
        self.assertEqual(screen.status(), ("done: Changes for sw1", view.GOOD))
        self.assertTrue(screen.meanwhile())

        # From the list it can be deployed all the same
        screen.keys = ["d", "esc"]
        screen.show_task(shown, True)
        self.assertIn(90, self.old.vlans)
        self.assertEqual(screen.status()[0], "")

    def test_moving_compares_nothing_again(self):
        screen = self.screen()
        self.ready()
        screen.chosen = 0
        shown = []

        screen.list_page = lambda title, foot, head, rows, *_: shown.append(rows)

        with mock.patch.object(screen, "may_quit", lambda: True), mock.patch.object(self.work, "plan", wraps=self.work.plan) as plan:
            screen.keys = ["down", "up", "end", " ", "home", "q"]
            screen.loop()
            self.assertEqual(len(shown), 6)
            once = plan.call_count

            # Every page starts with what is known now
            screen.keys = ["q"]
            screen.loop()
            self.assertEqual(plan.call_count, 2 * once)

            # So does one where another key was pressed
            screen.keys = ["down", "changed", "q"]
            screen.loop()
            self.assertEqual(plan.call_count, 4 * once)

            # What a task found out is there with the next key
            def finds(key, *_):
                self.work.failed = {"sw1": "no answer"}
                self.desk.news += 1
                return 0 if key == "down" else None

            screen.keys = ["down", "q"]

            with mock.patch.object(screen, "move", finds):
                screen.loop()

            self.assertIn("no answer", str(shown[-1]))
            self.assertNotIn("no answer", str(shown[-2]))

    def test_quit(self):
        screen = self.screen()
        shown = self.ready()
        self.assertTrue(screen.may_quit())
        self.close_gate(self.old)
        reads = self.desk.refresh(["sw2"])
        self.assertTrue(screen.may_quit())
        self.end(reads)
        deploy = self.desk.deploy(shown.number, False)
        screen.keys = ["enter"]
        self.assertFalse(screen.may_quit())
        self.assertTrue(deploy.running)
        threading.Timer(0.3, self.gate.set).start()
        screen.keys = ["down", "enter"]
        self.assertTrue(screen.may_quit())
        self.assertEqual(deploy.state, "done")

    def test_the_terminal_is_closed(self):
        shown = self.ready()
        self.close_gate(self.old)
        deploy = self.desk.deploy(shown.number, False)
        waits = self.desk.save(["sw1"])
        self.until(lambda: waits.behind)
        threading.Timer(0.3, self.gate.set).start()

        with mock.patch.object(ui, "tell") as tell:
            ui.finish(self.desk)

        self.assertIn("Deploy to sw1, sw2", tell.call_args[0][0])
        self.assertEqual((deploy.state, waits.state), ("done", "failed"))
        self.assertIn(90, self.new.vlans)
        self.assertEqual(self.old.saved, 0)


if __name__ == "__main__":
    unittest.main()
