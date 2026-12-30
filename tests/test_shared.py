#!/usr/bin/env python3
"""Tests of two netconfigs at the same time: python3 tests/test_shared.py"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402

from nclib import work as work_module  # noqa: E402
from nclib.config import Config, GroupVlan  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.model import ConfigError, SwitchError  # noqa: E402
from nclib.work import Work  # noqa: E402


class Case(unittest.TestCase):
    """The same files, opened by two of them."""

    answer = test_all.Case.answer

    def setUp(self):
        test_all.Case.setUp(self)
        self.other = Work(Config(), self.answer)

    def test_files(self):
        self.assertFalse(self.other.sync())
        self.config.put_location("sw1", "Attic")

        # The older files would take the location away again
        old = self.other.config.switches["sw1"]

        with self.assertRaisesRegex(ConfigError, "changed meanwhile"):
            self.other.config.put_switch("sw1", old.address, dict(old.options, user="other"))

        # They are read again with that, so the second time it works
        self.other.config.put_location("sw2", "Cellar")
        self.assertTrue(self.work.sync())
        self.assertEqual([switch.location for switch in self.config.switches.values()], ["Attic", "Cellar"])
        self.assertFalse(self.work.sync())

    def test_files_with_a_mistake(self):
        self.config.put_vlans("home", [GroupVlan(20, "lan", "")])
        test_all.Case.write(self, "vlans.conf", "[home]\nno vlan\n")
        self.assertTrue(self.work.sync())
        self.assertIn("vlans.conf line 2", self.config.broken)
        self.assertIn(20, self.config.groups["home"])
        self.assertFalse(self.work.sync())
        test_all.Case.write(self, "vlans.conf", "[home]\n30 iot\n")
        self.assertTrue(self.work.sync())
        self.assertEqual((self.config.broken, list(self.config.groups["home"])), ("", [30]))

    def test_what_the_switch_said(self):
        self.work.refresh("sw1")
        self.assertTrue(self.other.sync())
        self.assertEqual(self.other.states["sw1"].hostname, "sw1")

        # Its own answer is not read from the file again
        state = self.work.states["sw1"]
        self.assertFalse(self.work.sync())
        self.assertIs(self.work.states["sw1"], state)

    def test_one_at_a_time_at_a_switch(self):
        self.addCleanup(setattr, work_module, "BUSY_S", work_module.BUSY_S)
        work_module.BUSY_S = 0.3
        driver = self.work.connect("sw1")

        with self.assertRaisesRegex(SwitchError, "busy with sw1"):
            self.other.refresh("sw1")

        self.other.refresh("sw2")
        self.work.leave(driver)
        self.other.refresh("sw1")

        # A login that fails lets go of the switch too
        self.password = "wrong"
        third = Work(Config(), self.answer)

        with self.assertRaises(SwitchError):
            third.refresh("sw1")

        self.other.refresh("sw1")

    @unittest.skipUnless(AESGCM, "needs cryptography")
    def test_logins(self):
        self.master = "correct horse"
        self.work.refresh("sw1")
        self.other.refresh("sw2")
        self.assertIsNone(self.work.logins.get("sw2", "admin"))
        self.work.sync()
        self.assertEqual(self.work.logins.get("sw2", "admin"), self.password)

        # Another master password closes them here
        self.master = "battery staple"
        self.other.logins.create(self.master)
        self.work.sync()
        self.assertFalse(self.work.logins.is_open)
        self.work.unlock()
        self.assertEqual(self.work.logins.get("sw1", "admin"), self.password)


if __name__ == "__main__":
    unittest.main()
