"""The page to arrange folders, and the boxes for them, a part of the full screen."""

from . import view
from .config import above, clean_folder, is_inside
from .known import folder_entries, folder_names, value_of
from .view import cell, inside_words, text_width

FOOT = "n new, N rename, o move, m merge, D remove, + - order, Space mark, z undo, Enter fold, ? help, Esc back"
TOP = ("top", "")

KEYS = """\
Up Down PgUp PgDn Home End   move
n       a new folder in the folder of the row, on the first row at the top.
        Several levels at once have a / between them, like A/B/C
N       another name for the folder. When there is one with that name
        already, one can be made of the two: that is also the way to get rid
        of a folder that was misspelled
o       move the folder, the device or the VLAN group of the row into another
        folder, or all that are marked
m       merge: put all that is in the folder into another one, and the folder
        itself is gone
D       remove the folder. What is in it goes to the folder above it, no
        device and no VLAN group is removed
+  -    further down or up among the folders next to it. Without that they are
        sorted by name
Space   mark folders, devices and VLAN groups, to move them together
z       take the last change of the folders back
Enter   fold a folder and open it, Left folds the one the row is in
Esc     back, or first forget the marks

All of it is only in the files of netconfig, nothing goes to a device."""


class FolderPage:
    """This page. The screen itself is in ui.py."""

    def folders_page(self, row):
        """Let all folders be arranged, beginning at a row of the overview."""
        marks = set()
        seek = row if row and row[0] != "switch" else ("stack", self.stack_of(row)) if row else TOP
        chosen = 0
        kept = None

        while True:
            kept = kept or folder_rows(self.work.config, self.folded)
            rows = kept
            there = {line[:2] for line in rows}

            # What is marked can be gone, or be in a folder that got folded
            marks &= there
            chosen = next((index for index, line in enumerate(rows) if line[:2] == seek), min(chosen, len(rows) - 1))
            seek = None
            shown = [(kind, key, ("    " if kind == "top" else "[x] " if (kind, key) in marks else "[ ] ") + text, colour, why) for kind, key, text, colour, why in rows]
            self.list_page("Folders" + (f", {len(marks)} marked" if marks else ""), FOOT, "    NAME", shown, chosen, None)
            self.note = ""
            key = self.page_key()
            place = self.move(key, chosen, len(rows))
            line = rows[chosen]

            if place is not None:
                chosen = place
            elif key == " " and line[0] != "top":
                marks ^= {line[:2]}
                chosen = min(chosen + 1, len(rows) - 1)
            elif key == "esc" and marks:
                marks = set()
            elif key in ("esc", "q"):
                self.seek = line[:2]
                return
            elif key == "?":
                self.show("Keys of the folders", KEYS.splitlines())
            elif key != " ":
                self.seek = line[:2]
                before = self.work.config.undo
                self.guard(self.folder_command, key, line, marks)
                seek, self.seek = self.seek, None
                kept = None

                if self.work.config.undo is not before:
                    marks = set()

    def folder_command(self, key, line, marks):
        """Do what a key of the page says."""
        config = self.work.config
        kind, name = line[:2]
        folder = name if kind == "folder" else ""

        if key in ("n", "a"):
            self.new_folder(self.around(line))
        elif key == "z":
            config.undo_folders()
            self.note = "the last change of the folders is taken back"
        elif key == "o":
            # Who marked some goes to the folder that they go into
            now = above(folder) if folder and (not marks or line[:2] in marks) else self.around(line)
            now = None if marks and line[:2] == TOP else now
            marks = self.outermost(marks or ({line[:2]} if kind != "top" else set()))

            if marks:
                self.move_marked(marks, now)
        elif key in ("enter", "left") and kind != "top":
            if key == "enter" and folder:
                self.keep_folded(self.folded ^ {folder})
            elif key == "left":
                self.fold(line)
        elif key in ("N", "m", "D", "delete", "+", "-") and not folder:
            self.note = "that is for a folder, choose its row first"
        elif key == "N":
            self.rename_folder(folder)
        elif key == "m":
            self.merge_folder(folder)
        elif key in ("D", "delete"):
            self.remove_folder(folder)
        elif key in ("+", "-"):
            config.shift_folder(folder, 1 if key == "+" else -1)

    def around(self, line):
        """Return the folder that something new on a row goes into."""
        kind, name = line[:2]
        return name if kind == "folder" else self.work.config.group_folders.get(name, "") if kind == "group" else self.work.config.folder_of(name) if kind == "stack" else ""

    def outermost(self, marks):
        """Return the marks without those in a marked folder: they go along."""
        folders = [name for kind, name in marks if kind == "folder"]
        return {mark for mark in marks if not any(mark != ("folder", one) and is_inside(self.around(mark), one) for one in folders)}

    def new_folder(self, folder):
        """Ask for the name of a new folder, until it is right."""
        name = wrong = ""

        while True:
            name = self.prompt("New folder" + (f" in {folder}" if folder else ""), wrong or "Its name. Levels have a / between them, like A/B/C", name, wrong=bool(wrong))

            if not name or not name.strip():
                return

            new = clean_folder(f"{folder}/{name}")
            wrong = self.work.config.wrong_folder("", new) if clean_folder(name) else "A folder needs a name"

            if not wrong:
                break

        self.work.config.add_folder(new)
        self.open_folder(new)
        self.seek = ("folder", new)

    def pick_folder(self, title, what, now="", without=(), only=False):
        """Let a folder be chosen; return its path, None for Esc.

        WITHOUT are folders that are not offered, with those in them. ONLY is
        for one that is there already.
        """
        known = [entry for entry in folder_entries(self.work.config) if not any(is_inside(value_of(entry), folder) for folder in without)]

        if only and not known:
            self.note = "there is no other folder"
            return None

        question = f"The folder that {what} goes into" if known or without else "Its name. Levels have a / between them, like A/B/C"
        return self.pick(title, question, known, now, only=only, empty=not only, other="A new folder, like A/B/C", none="(none, at the top)", names=folder_names(known))

    def set_folder(self, names, row):
        """Ask for the folder of switches or a VLAN group, or of a folder."""
        config = self.work.config

        # Of a folder itself, not of all in it: the folders below it stay
        if not self.marks and row[0] in ("folder", "group"):
            self.move_marked({row[:2]}, above(row[1]) if row[0] == "folder" else config.group_folders.get(row[1], ""))
            return

        what = self.stack_of(row) if not self.marks else names[0] if len(names) == 1 else f"{len(names)} devices"
        now = {config.folder_of(config.switches[name].stack) for name in names}
        folder = self.pick_folder(f"Folder of {what}", what, now.pop() if len(now) == 1 else "")

        if folder is not None:
            config.put_folder(names, folder)
            self.open_folder(clean_folder(folder))

    def move_marked(self, marks, now):
        """Ask for the folder that stacks, VLAN groups and folders go into."""
        marks = sorted(marks)
        folders = [name for kind, name in marks if kind == "folder"]
        what = marks[0][1] if len(marks) == 1 else f"{len(marks)} marked"
        folder = self.pick_folder(f"Folder of {what}", what, now, folders)

        if folder is None:
            return

        folder = clean_folder(folder)
        moved = {one: clean_folder(f"{folder}/{one.rpartition('/')[2]}") for one in folders}

        if self.move_folders(moved, {name: folder for kind, name in marks if kind == "stack"}, {name: folder for kind, name in marks if kind == "group"}):
            self.open_folder(folder)
            kind, name = marks[0]
            self.seek = (kind, moved.get(name, name) if kind == "folder" else name)

    def rename_folder(self, old):
        """Ask for another name of a folder, until it is right."""
        config = self.work.config
        name = old.rpartition("/")[2]
        wrong = ""

        while True:
            name = self.prompt(f"Rename the folder {old}", wrong or "Its new name, kept here only", name, wrong=bool(wrong))

            if name is None:
                return

            new = clean_folder(f"{above(old)}/{name}")
            wrong = "The name has no /, o moves the folder into another one" if "/" in name else "A folder needs a name" if not name.strip() else ""

            # One that is there already is asked about
            if not wrong and (new == old or self.move_folders({old: new}, other="Another name")):
                break

        if new != old:
            self.note = self.note or f"the folder {old} is {new} now"

    def merge_folder(self, old):
        """Ask for the folder that another one becomes a part of."""
        new = self.pick_folder(f"Merge {old}", f"all that is in {old}", without=[old], only=True)

        if new:
            self.move_folders({old: new}, merge=True)

    def move_folders(self, moved, stacks=None, groups=None, merge=False, other="Cancel"):
        """Give folders other paths, and tell whether that was done.

        It asks first when two of them become one. OTHER is the answer for no.
        """
        config = self.work.config
        clashes = config.clashes(moved)

        if clashes and not merge:
            names = ", ".join(clashes)
            options = ["Make one of the two" if len(clashes) == 1 else "Make one of each two", other]

            if self.choose(f"There is a folder {names} already", options, notes=["All that is in them stays, the files of netconfig", "are all that is changed, and z in the folders (O)", "takes it back"]) != 0:
                return False

        config.move_folders(moved, merge=True, stacks=stacks, groups=groups)

        for old, new in moved.items():
            self.folded = {new + folder[len(old):] if is_inside(folder, old) else folder for folder in self.folded}
            self.open_folder(above(new))
            self.seek = ("folder", new)

        if clashes:
            self.note = f"{', '.join(clashes)} is one folder now, z in the folders (O) takes it back"

        return True

    def remove_folder(self, folder):
        """Remove a folder, on a yes when there is something in it."""
        config = self.work.config
        inside = [path for path in config.folders() if above(path) == folder]
        devices, groups = len(config.in_folder(folder)), len(config.groups_in(folder))

        if devices or groups or inside:
            upper = above(folder) or "the top"
            there = set(config.folders())
            both = [path.rpartition("/")[2] for path in inside if clean_folder(f"{above(folder)}/{path.rpartition('/')[2]}") in there - {folder}]
            lines = [f"What is in it goes to {upper}: {inside_words(devices, groups)}" + (f", {len(inside)} folder{'' if len(inside) == 1 else 's'}" if inside else "")]
            lines += [f"The folder {name} is there already, the two become one" for name in both]

            if not self.show(f"Remove the folder {folder}?", [*lines, "", "No device and no VLAN group is removed."], confirm=True):
                return

        config.remove_folder(folder)
        self.seek = ("folder", above(folder)) if above(folder) else None
        self.note = f"the folder {folder} is removed, z takes it back"


def folder_rows(config, folded):
    """Return the rows (kind, key, text, colour, reason) of the page."""
    tree = config.tree()
    names = [name.rpartition("/")[2] if kind == "folder" else name for kind, name, _, _ in tree]
    wide = max([16, *(2 * level + 4 + text_width(name) for name, (_, _, level, _) in zip(names, tree))])
    rows = []

    for name, (kind, key, level, members) in zip(names, tree):
        # All are in the first row, so they are one further to the right
        indent = "  " * (level + 1)

        if kind == "folder":
            what, why = inside_words(len(members), len(config.groups_in(key))), f"{key}: n a new folder in it, N another name, o move it, m merge it, Enter folds it"
        elif kind == "group":
            what, why = "VLAN group", "a VLAN group: o moves it into another folder"
        else:
            what, why = "device" if len(members) == 1 and members[0].name == key else f"stack of {len(members)}", "o moves it into another folder"

        label = f"{indent}{view.OPEN} {name}" if kind == "folder" else f"{indent}{'[' + name + ']' if kind == 'group' else name}"
        rows.append((kind, key, f"{cell(label, wide)} {what}", view.GOOD if kind == "folder" else view.PLAIN, why))

    top = (*TOP, "All folders", view.PLAIN, "n makes a new folder here, at the top. ? shows all of the keys")
    return [top, *view.without_folded(rows, folded)]
