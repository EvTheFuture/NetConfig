#!/usr/bin/env python3
"""Tests of the box for what is waited for: python3 tests/test_busy.py"""

import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
from test_lists import Script, Window  # noqa: E402

from nclib.config import Config  # noqa: E402
from nclib.model import Cancelled, ConfigError, Stopped  # noqa: E402
from nclib.ui import Overview  # noqa: E402
from nclib.work import Work  # noqa: E402

WAIT_S = 15


class Asking(Script):
    """The screen, where questions go the way that they go in a terminal."""

    ask = Overview.ask
    say = Overview.say

    def prompt(self, *args, **kwargs):
        """Only the thread of the screen may draw and read keys."""
        assert threading.current_thread() is threading.main_thread()
        return super().prompt(*args, **kwargs)


class BusyTest(unittest.TestCase):
    """What the screen does while something takes its time."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        os.environ["NETCONFIG_DIR"] = os.path.join(self.dir.name, "conf")
        os.environ["NETCONFIG_STATE"] = os.path.join(self.dir.name, "state")
        self.gate = threading.Event()
        self.addCleanup(self.gate.set)
        self.work = Work(Config(), None)
        self.screen = Asking(self.work)
        self.work.ask, self.work.tell, self.work.meanwhile = self.screen.ask, self.screen.say, self.screen.let_ask
        patch = mock.patch.object(Window, "refresh", lambda window: None, create=True)
        patch.start()
        self.addCleanup(patch.stop)

    def slow(self, result=None):
        """Do something that lasts until the gate opens."""
        self.assertIsNot(threading.current_thread(), threading.main_thread())
        self.assertTrue(self.gate.wait(WAIT_S))
        return result

    def test_a_box_while_it_lasts(self):
        threading.Timer(0.6, self.gate.set).start()
        self.assertEqual(self.screen.busy("Title", "working...", self.slow, 7), 7)
        title, lines = self.screen.boxes[0]
        self.assertEqual((title, lines), ("Title", ["working...", "0 s"]))
        self.assertIsNone(self.screen.doing)

    def test_no_box_for_what_is_quick(self):
        self.assertEqual(self.screen.busy("Title", "working...", lambda: 7), 7)
        self.assertEqual(self.screen.boxes, [])

    def test_what_went_wrong_comes_back(self):
        def fail():
            raise ConfigError("no good")

        with self.assertRaisesRegex(ConfigError, "no good"):
            self.screen.busy("Title", "working...", fail)

    def test_an_error_is_in_a_box(self):
        def fail(error):
            raise error

        self.screen.keys = ["x", "enter"]
        self.screen.guard(fail, ConfigError("no good"))
        self.assertEqual(self.screen.boxes, [("That did not work", ["no good"])] * 2)
        self.assertEqual((self.screen.note, self.screen.trouble, self.screen.keys), ("no good", "no good", []))

        # What the user stopped is no error
        self.screen.boxes, self.screen.trouble = [], ""
        self.screen.guard(fail, Stopped("the login"))
        self.assertEqual((self.screen.note, self.screen.trouble, self.screen.boxes), ("stopped while asking for the login", "", []))

    def test_esc_stops_only_what_may_be_stopped(self):
        with mock.patch.object(self.screen, "follow_key", lambda: "esc"):
            with self.assertRaises(Stopped):
                self.screen.busy("Title", "looking...", self.slow, stops=True)

            threading.Timer(0.4, self.gate.set).start()
            self.assertEqual(self.screen.busy("Title", "working...", self.slow, 7), 7)

    def test_a_question_and_a_line(self):
        def work():
            self.work.tell("one more line")
            self.assertEqual(self.screen.doing.lines, ["working...", "one more line"])
            return self.work.ask("Master", "Which?")

        self.screen.keys = ["secret"]
        self.assertEqual(self.screen.busy("Title", "working...", work), "secret")
        self.assertEqual(self.screen.boxes, [("Master", ["Which?", ""])])

    def test_ctrl_c_leaves_nothing_half_done(self):
        ended = []

        def work():
            self.slow()

            # Nobody is there to answer
            ended.append(self.work.ask("Master", "Which?"))
            self.assertRaises(Cancelled, self.work.meanwhile)
            ended.append("end")

        def press():
            self.gate.set()
            raise KeyboardInterrupt

        with mock.patch.object(self.screen, "follow_key", press), self.assertRaises(KeyboardInterrupt):
            self.screen.busy("Title", "working...", work)

        self.assertEqual(ended, [None, "end"])


if __name__ == "__main__":
    unittest.main()
