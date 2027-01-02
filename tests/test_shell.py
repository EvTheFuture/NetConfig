#!/usr/bin/env python3
"""Tests of the shell on a device: python3 tests/test_shell.py

Those with a real ssh server are skipped where sshd is not installed.
"""

import contextlib
import os
import pty
import select
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_lists  # noqa: E402
import test_routes  # noqa: E402

from nclib.drivers.linux import Linux  # noqa: E402
from nclib.model import ConfigError, NeedPassword, SwitchError  # noqa: E402
from nclib.ssh import SshDevice  # noqa: E402

WAIT_S = 20

# What a program does that has nothing but the terminal of the test
OPEN = """
import sys
sys.path.insert(0, sys.argv[1])
from nclib.config import Config
from nclib.work import Work
work = Work(Config(), lambda *_: "")
driver = work.way_in("vm1")
print("WORKED", driver.terminal())
work.leave(driver)
"""


class Keys(test_routes.Case):
    """The key of the full screen."""

    def setUp(self):
        super().setUp()
        self.config.put_switch("vm1", "10.0.0.5", {"type": "linux"})
        self.config.put_switch("sw1", "10.0.0.1", {"stack": "st1/1"})
        self.config.put_switch("sw2", "10.0.0.2", {"stack": "st1/2"})
        self.screen = test_lists.Script(self.work)
        self.screen.aside = contextlib.nullcontext
        self.opened = []
        self.works = True
        self.enough(SshDevice, "login", lambda driver, password: None)
        self.enough(SshDevice, "terminal", lambda driver: self.opened.append((driver.switch.name, driver.password)) or self.works)
        self.enough(SshDevice, "logout", lambda driver: self.opened.append("closed"))
        self.enough(sys, "stdout", open(os.devnull, "w", encoding="utf-8"))
        self.addCleanup(sys.stdout.close)

    def enough(self, where, name, what):
        """Put something simple in the place of what talks to others."""
        patch = mock.patch.object(where, name, what)
        patch.start()
        self.addCleanup(patch.stop)

    def press(self, key, row, *keys):
        """Press a key on a row of the overview; return what is told."""
        self.screen.note = ""
        self.screen.keys = list(keys)
        self.screen.guard(self.screen.command, key, row)
        self.assertEqual(self.screen.keys, [])
        return self.screen.note

    def test_opens(self):
        self.assertIn("back from vm1", self.press("s", ("switch", "vm1")))
        self.assertEqual(self.opened, [("vm1", None), "closed"])

        # The row counts and not the marks, and a stack of one is that device
        self.screen.marks = {"sw1"}
        self.press("s", ("stack", "vm1"))
        self.assertEqual(self.opened[2:], [("vm1", None), "closed"])

        # Nothing of it is kept, and it does not count as a change
        self.assertTrue(all(job.way is None for job in self.screen.desk.jobs))
        self.assertEqual(self.screen.changing(), [])

    def test_no_shell(self):
        self.assertIn("sw1 has no shell", self.press("s", ("switch", "sw1"), "enter"))
        self.assertIn("one device", self.press("s", ("stack", "st1"), "enter"))
        self.assertIn("one device", self.press("s", ("group", "home"), "enter"))
        self.assertEqual((self.opened, self.screen.desk.jobs), ([], []))
        self.assertEqual([title for title, _ in self.screen.boxes], ["That did not work"] * 3)

    def test_s_saves_nothing(self):
        with mock.patch.object(self.screen, "save") as save:
            self.press("s", ("switch", "sw1"), "enter")
            save.assert_not_called()
            self.press("S", ("switch", "sw1"))
            save.assert_called_once_with(["sw1"])

    def test_not_reached(self):
        def fail(driver, password):
            raise SwitchError("no answer in time")

        self.enough(SshDevice, "login", fail)
        self.assertIn("no answer in time", self.press("s", ("switch", "vm1"), "enter"))
        self.assertEqual(self.opened, [])

    def test_password(self):
        def login(driver, password):
            if password is None:
                raise NeedPassword("a password is needed")

            driver.password = password

        self.enough(SshDevice, "login", login)
        self.press("s", ("switch", "vm1"))
        self.assertEqual(self.opened[0], ("vm1", "Secret-12345"))

        # It is known for the rest now
        self.assertEqual(self.work.passwords[("vm1", "root")], "Secret-12345")

    def test_error_stays_readable(self):
        self.works = False

        with mock.patch("builtins.input") as wait:
            self.press("s", ("switch", "vm1"))

        wait.assert_called_once()
        self.assertEqual(self.opened[-1], "closed")

    def test_waits_for_nobody(self):
        """A device that is busy with a task has a shell all the same."""
        held = self.work.hold("vm1")
        self.addCleanup(held.close)
        self.press("s", ("switch", "vm1"))
        self.assertEqual(self.opened[0], ("vm1", None))

    def test_no_more_rights(self):
        """A user who may not become root gets a shell too."""
        self.config.put_switch("vm1", "10.0.0.5", {"type": "linux", "user": "admin"})
        self.assertEqual(self.work.way_in("vm1").shell, Linux.PLAIN)
        self.assertNotEqual(self.work.reach("vm1").shell, Linux.PLAIN)

        with self.assertRaisesRegex(ConfigError, "no shell"):
            self.work.way_in("sw1")


@unittest.skipUnless(test_routes.SSHD and shutil.which("ssh"), "needs ssh and sshd")
class Real(test_routes.Jump):
    """A terminal, and real ssh servers."""

    def type(self, steps):
        """Open the shell in a terminal; STEPS are (wait for, type)."""
        here, there = pty.openpty()
        self.addCleanup(os.close, here)
        program = subprocess.Popen([sys.executable, "-c", OPEN, os.path.dirname(HERE)], stdin=there, stdout=there, stderr=there, start_new_session=True)
        os.close(there)
        self.addCleanup(program.wait)
        self.addCleanup(program.kill)
        seen = ""

        for wanted, text in steps:
            end = time.monotonic() + WAIT_S

            while wanted not in seen:
                self.assertLess(time.monotonic(), end, seen)

                if select.select([here], [], [], 0.2)[0]:
                    try:
                        seen += os.read(here, 4096).decode("utf-8", "replace")
                    except OSError:
                        self.fail(seen)

            seen = seen.partition(wanted)[2] if wanted else seen
            os.write(here, text.encode())

        self.assertEqual(program.wait(WAIT_S), 0)

    def test_through_jump(self):
        port = self.server("vm1", "SetEnv NC_TEST=there", "host-ap1")[1]
        self.line(f"vm1 127.0.0.1:{port} type=linux user={test_routes.USER} via={test_routes.USER}@127.0.0.1:{self.jump_port}")

        # Ctrl-C ends what runs there, and neither the shell nor netconfig
        self.type([
            ("", "tty >/dev/null && echo is-$NC_TEST\n"),
            ("is-there", "echo wa''its; sleep 99\n"),
            ("waits", "\x03"),
            ("", "echo go''es; exit 3\n"),
            ("goes", ""),
            ("WORKED True", ""),
        ])
        self.assertEqual(self.logins("jump"), 1)


# Only the new ones of it, the others run in test_routes.py
for name in dir(test_routes.Jump):
    if name.startswith("test_"):
        setattr(Real, name, None)

if __name__ == "__main__":
    unittest.main()
