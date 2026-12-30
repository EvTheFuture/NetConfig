#!/usr/bin/env python3
"""Tests of the backups against stand-ins: python3 tests/test_backups.py"""

import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_lists  # noqa: E402
import test_openwrt  # noqa: E402

from nclib import backups, view  # noqa: E402
from nclib.drivers.omada_es import OmadaEs  # noqa: E402
from nclib.drivers.openwrt import OpenWrt  # noqa: E402
from nclib.logins import AESGCM  # noqa: E402
from nclib.model import Cancelled, ConfigError, SwitchError  # noqa: E402
from nclib.work import Work  # noqa: E402

MASTER = "correct horse"


def quick(case):
    """Take the waiting out of a test."""
    for thing, name in ((OmadaEs, "look_s"), (OpenWrt, "look_s"), (Work, "retry_s")):
        patch = mock.patch.object(thing, name, 0.05)
        patch.start()
        case.addCleanup(patch.stop)


@unittest.skipUnless(AESGCM, "needs py3-cryptography")
class SwitchBackups(unittest.TestCase):
    """Backups of a switch with a web page."""

    setUpCase = test_all.Case.setUp
    answer = test_all.Case.answer
    again = test_all.Case.again
    texts = test_all.Case.texts
    apply = test_all.Case.apply

    def setUp(self):
        self.setUpCase()
        self.master = MASTER
        quick(self)

    @property
    def files(self):
        """Return the names of all files of backups."""
        return sorted(os.listdir(self.work.backups.directory))

    def take(self, *names):
        """Make backups; return the newest."""
        self.assertEqual(self.work.take_backups(names or ["sw1"], self.said.append), {})
        return self.work.backups.list()[0]

    def test_encrypted_and_opened(self):
        backup = self.take()
        self.assertEqual(self.files, [backup.id + ".enc"])

        with open(backup.path, "rb") as handle:
            raw = handle.read()

        self.assertEqual(os.stat(backup.path).st_mode & 0o777, 0o600)
        self.assertNotIn(b"VLAN20", raw)

        # It is listed without the password, and opened with it
        self.again()
        backup = self.work.backups.list()[0]
        self.assertEqual((backup.name, backup.about["why"], backup.encrypted), ("sw1", "by hand", True))
        self.assertEqual(self.asked, [])
        state, data = self.work.open_backup(backup)
        self.assertEqual((data, state["model"]), (b"BACKUP 0", "ES210X-M2 1.0"))
        self.assertEqual(len(self.asked), 1)

    def test_what_it_tells_cannot_be_changed(self):
        backup = self.take()

        with open(backup.path, encoding="utf-8") as handle:
            data = json.load(handle)

        data["about"]["model"] = "other"

        with open(backup.path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)

        self.assertRaisesRegex(ConfigError, "damaged", self.work.open_backup, self.work.backups.list()[0])

    def test_without_a_master_password(self):
        self.master = ""
        backup = self.take()
        self.assertEqual(self.files, [backup.id + ".cfg", backup.id + ".json"])
        self.assertIn("NOT encrypted", self.said[-1])
        self.assertEqual(self.work.open_backup(backup)[1], b"BACKUP 0")
        self.assertIn("NO", view.backup_rows([backup])[1][0][2])

        # Later they can be encrypted, and not one is lost
        self.assertRaises(Cancelled, self.work.encrypt_backups)
        self.assertEqual(len(self.files), 2)
        self.master = MASTER
        self.assertEqual(self.work.encrypt_backups(), 1)
        self.assertEqual(self.files, [backup.id + ".enc"])
        self.assertEqual(self.work.open_backup(self.work.backups.list()[0])[1], b"BACKUP 0")

    def test_those_of_the_first_versions(self):
        directory = self.work.backups.directory
        os.makedirs(directory)
        state = self.work.refresh("sw1")

        for end, text in ((".cfg", "OLD"), (".json", json.dumps(state.to_json()))):
            with open(os.path.join(directory, "sw1-20261229-210000" + end), "w", encoding="utf-8") as handle:
                handle.write(text)

        backup = self.work.backups.list()[0]
        self.assertEqual((backup.encrypted, backup.about["model"]), (False, "ES210X-M2 1.0"))
        self.assertEqual(self.work.compare_backups(backup), ["Nothing that netconfig reads is different, but the files are not the same: it can be the address, QoS or the like."])

        # A failed write leaves the open files, and they are the ones listed
        with mock.patch.object(backups.Backups, "read", side_effect=[(state.to_json(), b"OLD"), (None, b"")]):
            self.assertRaises(ConfigError, self.work.encrypt_backups)

        self.assertEqual(self.files, ["sw1-20261229-210000.cfg", "sw1-20261229-210000.json"])
        self.assertEqual(self.work.encrypt_backups(), 1)
        self.assertEqual(self.work.open_backup(self.work.backups.list()[0])[1], b"OLD")

    def test_master_password_changed(self):
        self.take("sw1", "sw2")
        self.answers = [MASTER, "another one", "another one"]
        self.again()
        self.work.ask = lambda *_: self.answers.pop(0)
        self.assertEqual(self.work.change_master(), [])
        self.master = "another one"
        self.again()

        for backup in self.work.backups.list():
            self.assertTrue(self.work.open_backup(backup)[1].startswith(b"BACKUP"))

        self.assertEqual(len(self.asked), 1)

    def test_change_stopped_halfway(self):
        backup = self.take()

        # The logins have the new one, the backup still the old one
        self.work.logins.create("another one")
        self.answers = ["another one", "wrong one", MASTER]
        self.again()
        self.work.ask = lambda title, question: (self.asked.append(question), self.answers.pop(0))[1]
        self.work.unlock()
        self.assertEqual(self.work.open_backup(backup)[1], b"BACKUP 0")
        self.assertIn("in use on", self.asked[1])
        self.assertIn("Wrong", self.asked[2])

    def test_master_password_cleared(self):
        backup = self.take()
        self.work.clear_master()
        self.assertEqual(self.files, [backup.id + ".enc"])
        self.assertEqual(self.work.open_backup(backup)[1], b"BACKUP 0")
        self.master = ""
        self.again()
        self.assertRaises(Cancelled, self.work.open_backup, backup)

    def test_damaged_logins(self):
        backup = self.take()

        with open(self.work.logins.path, "w", encoding="utf-8") as handle:
            handle.write("nothing")

        self.again()
        self.assertEqual(self.work.open_backup(backup)[1], b"BACKUP 0")

    def test_the_last_are_kept(self):
        with mock.patch.object(backups, "KEEP", 3):
            self.take("sw2")
            first = self.take()

            # A second is not long enough to have two names
            for _ in range(3):
                self.take()

            found = self.work.backups.list(["sw1"])
            self.assertEqual(len(found), 3)
            self.assertNotIn(first.id, [backup.id for backup in found])
            self.assertEqual(len(self.work.backups.list(["sw2"])), 1)

            # The one that is restored is not deleted by the one before it
            self.work.restore(found[-1], self.said.append)
            self.assertIn(found[-1].id, [backup.id for backup in self.work.backups.list(["sw1"])])

    def test_one_that_does_not_answer(self):
        self.old.server.shutdown()
        self.old.server.server_close()
        wrong = self.work.take_backups(["sw1", "sw2"], self.said.append)
        self.assertEqual(list(wrong), ["sw1"])
        self.assertEqual([backup.name for backup in self.work.backups.list()], ["sw2"])

    def test_restore(self):
        self.work.import_switch("sw1", "home")
        backup = self.take("sw2")
        before = (self.new.vlans.copy(), self.new.pvids.copy())
        self.config.put_port("sw2", 9, "tagged", "")
        self.apply("sw2")
        self.assertNotEqual(self.new.vlans, before[0])
        lines = self.work.compare_backups(backup)
        self.assertIn("VLAN 50 VLAN50 is new: tagged 9", lines)
        self.work.restore(backup, self.said.append)
        self.assertEqual((self.new.vlans, self.new.pvids, self.new.restored), (*before, 1))
        self.assertTrue(any("is as it was then" in text for text in self.said))
        self.assertIn("want something else", self.said[-1])
        self.assertEqual(self.work.saved("sw2"), (True, []))
        self.assertEqual([one.about["why"] for one in self.work.backups.list(["sw2"])], ["before a restore", "before a deploy", "by hand"])
        self.assertEqual(self.work.compare_backups(backup), ["Nothing that netconfig reads is different, but the files are not the same: it can be the address, QoS or the like."])

    def test_restore_with_newer_firmware(self):
        self.old.newer = True
        self.work.restore(self.take(), self.said.append)
        self.assertEqual(self.old.restored, 1)

    def test_restore_refused(self):
        backup = self.take()
        self.old.refuse_restore = True
        self.assertRaisesRegex(SwitchError, "error code 1", self.work.restore, backup, self.said.append)
        self.old.no_backup = True
        self.old.refuse_restore = False
        self.assertRaisesRegex(SwitchError, "nothing was changed", self.work.restore, backup, self.said.append)
        self.assertEqual(self.old.restored, 0)

    def test_restore_brings_the_old_password(self):
        backup = self.take()
        self.old.password = self.password = "Secret-67890"
        self.work.new_login("sw1", "admin")
        tries = self.old.logins
        self.assertRaisesRegex(SwitchError, "that of the time of the backup", self.work.restore, backup, self.said.append)

        # Only once, the switch locks out
        self.assertEqual((self.old.restored, self.old.logins - tries), (1, 2))

    def test_not_for_another_device(self):
        backup = self.take()
        backup.about["model"] = "ES206X-M2 1.0"
        self.assertRaisesRegex(ConfigError, "another model", self.work.restore, backup, self.said.append)
        backup.about["kind"] = "openwrt"
        self.assertRaisesRegex(ConfigError, "another kind", self.work.restore, backup, self.said.append)

    def test_unsaved_is_told(self):
        self.work.refresh("sw1")
        self.old.igmp = "0"
        backup = self.take()
        self.assertEqual(backup.about["unsaved"], ["IGMP snooping"])
        self.assertTrue(any("IGMP snooping" in line for line in self.work.restore_notes(backup)))

    def test_export(self):
        backup = self.take()
        path = self.work.export_backup(backup, self.dir.name)
        self.assertEqual(path, os.path.join(self.dir.name, backup.id + ".cfg"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), b"BACKUP 0")

        self.assertRaisesRegex(ConfigError, "there already", self.work.export_backup, backup, self.dir.name)
        self.assertRaisesRegex(ConfigError, "no directory", self.work.export_backup, backup, self.dir.name + "/no/file")

    def test_the_page(self):
        screen = test_lists.Script(self.work)
        screen.list_page = lambda title, foot, head, rows, chosen, marks=(): screen.boxes.append((title, [row[2] for row in rows]))
        screen.page_key = screen.key
        screen.keys = ["b", "enter", "c", "enter", "esc", "x", self.dir.name, "r", "y", "esc", "D", "y", "esc"]
        self.work.ask = self.answer
        screen.command("b", ("switch", "sw1"))
        titles = [title for title, _ in screen.boxes]
        self.assertEqual(titles[0], "Backups of sw1: 0")
        self.assertTrue(any(title.startswith("Restore sw1") and title.endswith(": done") for title in titles))
        self.assertEqual((screen.keys, self.old.restored), ([], 1))
        self.assertTrue(any("files are not the same" in " ".join(line.strip() for line in lines) for _, lines in screen.boxes))

        # On a usual terminal nothing of the warning is cut off
        warning = next(lines for title, lines in screen.boxes if title.startswith("Restore sw1"))
        self.assertIn("RESTARTS", " ".join(warning))
        self.assertLessEqual(max(map(len, warning)), 72)

        # The first is deleted: only that of before the restore is left
        self.assertEqual(titles[-1], "Backups of sw1: 1")


@unittest.skipUnless(AESGCM, "needs py3-cryptography")
class RouterBackups(unittest.TestCase):
    """Backups of an OpenWrt device."""

    setUpCase = test_openwrt.Case.setUp
    answer = test_openwrt.Case.answer
    apply = test_openwrt.Case.apply
    device = test_openwrt.Case.device
    plan = test_openwrt.Case.plan
    put = test_openwrt.Case.put
    texts = test_openwrt.Case.texts
    vlans = test_openwrt.Case.vlans

    def setUp(self):
        self.setUpCase()
        self.master = MASTER
        quick(self)

    def take(self):
        """Make a backup and return it."""
        self.assertEqual(self.work.take_backups(["gw"], self.said.append), {})
        return self.work.backups.list()[0]

    def test_restore_reaches_the_flash(self):
        backup = self.take()
        before = {package: self.router.flash(package) for package in ("network", "firewall")}
        self.vlans()

        # Not saved, so the settings are a copy in memory now
        self.apply()
        self.assertIn("/etc/config is different", "\n".join(self.work.compare_backups(backup)).replace("/network", ""))
        self.work.restore(backup, self.said.append)
        self.assertEqual({package: self.router.flash(package) for package in before}, before)
        self.assertEqual(self.router.log()[-3:-1], ["restored", "reboot"])
        self.assertFalse(os.path.exists(os.path.join(self.router.root, "etc/config/netconfig")))
        self.assertFalse(os.path.exists(os.path.join(self.router.root, "tmp/netconfig/restore.tgz")))
        self.assertTrue(any("is as it was then" in text for text in self.said))
        self.assertEqual(self.work.saved("gw"), (True, []))

    def test_no_room(self):
        backup = self.take()
        self.router.write("full", "")
        self.assertRaisesRegex(SwitchError, "not all of the backup", self.work.restore, backup, self.said.append)
        self.assertNotIn("reboot", self.router.log())

    def test_does_not_come_back(self):
        backup = self.take()

        self.router.write("stuck", "")

        with mock.patch.object(OpenWrt, "restart_s", 1):
            self.assertRaisesRegex(SwitchError, "it did not restart", self.work.restore, backup, self.said.append)

    def test_secrets_are_not_shown(self):
        self.router.write("etc/config/wireless", "config wifi-iface 'a'\n\toption ssid 'one'\n\toption key 'hidden-one'\n")
        old = self.take()
        self.router.write("etc/config/wireless", "config wifi-iface 'a'\n\toption ssid 'two'\n\toption key 'hidden-two'\n")
        new = self.take()
        text = "\n".join(self.work.compare_backups(old, new))
        self.assertIn("-    option ssid 'one'", text)
        self.assertIn("+    option ssid 'two'", text)
        self.assertIn("+    option key (secret 2)", text)
        self.assertNotIn("hidden", text)
        self.assertEqual(self.work.compare_backups(new, new), [])


if __name__ == "__main__":
    unittest.main()
