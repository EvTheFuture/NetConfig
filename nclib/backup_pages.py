"""The page with the backups: make, compare, restore, export, remove."""

import textwrap
import time

from . import view
from .model import ConfigError, SwitchError

ACTIONS = (
    ("c", "c  compare it with another one, or with the device as it is now"),
    ("r", "r  restore it: the device gets all its settings back and restarts"),
    ("x", "x  export it, for the web page of the device"),
    ("D", "D  delete it"),
)


class BackupPages:
    """What Overview shows about backups."""

    def backups(self, names):
        """The page with the backups of devices; None is for all there are."""
        chosen = 0
        found = self.work.backups.list(names)

        while True:
            head, rows = view.backup_rows(found)
            chosen = max(0, min(chosen, len(rows) - 1))
            who = "all devices" if names is None else names[0] if len(names) == 1 else f"{len(names)} devices"
            plain = sum(not backup.encrypted for backup in found)
            title = f"Backups of {who}: {len(found)}" + (f", {plain} NOT encrypted" if plain else "")
            self.note = self.note or ("" if rows else "no backups yet: b makes one")
            self.list_page(title, "b back up now, Enter choose, c compare, r restore, x export, D delete, E encrypt all that are not, Esc back", head, rows, chosen, None)
            self.note = ""
            key = self.page_key()
            place = self.move(key, chosen, len(rows)) if rows else None

            if place is not None:
                chosen = place
                continue

            if key in ("esc", "left", "q"):
                return

            if key == "b":
                self.guard(self.make_backups, list(self.work.config.switches) if names is None else names)
            elif key == "E":
                self.guard(self.encrypt_backups)
            elif rows:
                self.guard(self.backup_action, key, found[chosen], found)

            # The row stays on its backup when others come or go
            now = found[chosen].id if found and key != "b" else ""
            found = self.work.backups.list(names)
            chosen = next((index for index, backup in enumerate(found) if backup.id == now), 0 if key == "b" else chosen)

    def make_backups(self, names):
        """Make a backup of devices now."""
        said = []
        wrong = self.work.take_backups(names, self.keep_said(said))
        self.note = ""

        if wrong or len(names) > 1:
            self.show("Backups", self.whole([(text, view.BAD if ": no backup: " in text else colour) for text, colour in said if not text.endswith("...")]))
        else:
            self.note = said[-1][0]

    def keep_said(self, said):
        """Return a function that shows a line, and keeps it for a box."""
        def say(text):
            said.append((text, view.PLAIN))
            self.say(text)

        return say

    def whole(self, lines):
        """Return lines cut into more of them, where they are too long."""
        width = max(20, self.window.getmaxyx()[1] - 8)
        return [(part, colour) for text, colour in lines for part in textwrap.wrap(text, width, subsequent_indent="  ")]

    def encrypt_backups(self):
        """Encrypt the backups that are not."""
        lines = ["All backups that are not encrypted, of every device, are encrypted with the", "master password. The open files are deleted then.", "", "Without that password nobody can open them any more."]

        if self.show("Encrypt the backups?", lines, confirm=True):
            self.note = f"{self.work.encrypt_backups()} backups encrypted"

    def backup_action(self, key, backup, found):
        """Do what a key says with a backup; Enter asks what."""
        if key == "enter":
            place = self.choose(backup.id, [text for _, text in ACTIONS], keys="".join(one for one, _ in ACTIONS))

            if place is None:
                return

            key = ACTIONS[place][0]

        if key == "c":
            self.compare_backup(backup, found)
        elif key == "r":
            self.restore_backup(backup)
        elif key == "x":
            self.export_backup(backup)
        elif key == "D" and self.show(f"Delete {backup.id}?", ["It cannot be brought back."], confirm=True):
            self.work.backups.remove(backup)
            self.note = f"{backup.id} is deleted"

    def compare_backup(self, backup, found):
        """Ask what to compare a backup with, and show what is different."""
        others = [other for other in found if other.name == backup.name and other.id != backup.id and not other.error]
        rows = ["The device as it is now"]
        rows += [f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(other.when))}  {other.about.get('why') or ''}".rstrip() for other in others]
        place = self.choose(f"Compare {backup.id} with", rows)

        if place is None:
            return

        if place == 0:
            self.say(f"asking {backup.name}...")
            lines = self.work.compare_backups(backup)
            title = f"{backup.name}: since {backup.id}"
        else:
            # What came later is always the new one
            old, new = sorted((backup, others[place - 1]), key=lambda one: one.when)
            lines = self.work.compare_backups(old, new)
            title = f"From {old.id} to {new.id}"

        self.note = ""
        self.show(title, view.compare_lines(lines))

    def restore_backup(self, backup):
        """Give a device a backup back, on a yes."""
        lines = [(text, view.note_colour(text)) for text in self.work.restore_notes(backup)]

        if not self.show(f"Restore {backup.id}?", self.whole(lines), confirm=True):
            return

        said = []
        title = "Restored"

        try:
            self.work.restore(backup, self.keep_said(said))
        except (ConfigError, SwitchError) as error:
            said.append((f"[FAIL] {backup.name}: {error}", view.BAD))
            title = "Stopped"

        self.note = ""
        self.show(title, self.whole(said))

    def export_backup(self, backup):
        """Write the file for the web page of the device."""
        path = self.prompt(f"Export {backup.id}", "The directory or the file, NOT encrypted", "~")

        if path:
            self.note = f"exported, not encrypted: {self.work.export_backup(backup, path.strip())}"
