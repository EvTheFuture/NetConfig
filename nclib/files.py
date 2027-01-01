"""The files that a deploy and a save write on a device, before they do.

A driver gives each file as it is saved there now and as it would be. Here
they become lines to look at: what is different, or the new files as a whole.
Passwords and keys are not in them, only that one is another than before.
"""

import dataclasses
import difflib

from .backups import OPTION_RE, SECRET_RE
from .uci import SECRETS
from .view import BAD, GOOD, PLAIN, WARN

# So many lines around a change are shown
AROUND = 3


@dataclasses.dataclass
class File:
    """One file, None is for when it is not there."""

    path: str
    old: str = None
    new: str = None

    # What else there is to know about the change, empty for nothing
    note: str = ""

    @property
    def same(self):
        """Tell whether nothing of it changes."""
        return (self.old or "") == (self.new or "")


def without_secrets(text, seen):
    """Return settings of OpenWrt with a number for each secret.

    SEEN has the numbers, so another secret has another one.
    """
    rows = []

    for row in text.split("\n"):
        match = OPTION_RE.fullmatch(row)

        if match and match[2] != "public_key" and (match[2] in SECRETS or SECRET_RE.search(match[2])):
            row = f"{match[1]}(secret {seen.setdefault(match[3], len(seen) + 1)})"

        rows.append(row)

    return "\n".join(rows)


def rows_of(text):
    """Return the lines of a file, without what a terminal would act on."""
    text = (text or "").encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return ["".join(letter if letter == "\t" or letter.isprintable() else "?" for letter in row) for row in text.split("\n")[:-1 if text.endswith("\n") else None]] if text else []


def diff_lines(file):
    """Return what is different in a file as (text, colour) lines."""
    names = [f"{file.path} (now)" if file.old else "/dev/null", f"{file.path} (new)" if file.new else "/dev/null"]
    found = list(difflib.unified_diff(rows_of(file.old), rows_of(file.new), *names, n=AROUND, lineterm=""))
    colours = {"-": BAD, "+": GOOD, "@": WARN}

    # The first two are the names
    return [(row, PLAIN) for row in found[:2]] + [(row, colours.get(row[0], PLAIN)) for row in found[2:]]


def whole_lines(file):
    """Return a file as it would be, with what is new in it in green."""
    if not file.new:
        return [(f"==> {file.path} goes", BAD)]

    old, new = rows_of(file.old), rows_of(file.new)
    fresh = set()

    for what, _, _, first, last in difflib.SequenceMatcher(None, old, new, False).get_opcodes():
        if what != "equal":
            fresh.update(range(first, last))

    return [(f"==> {file.path}", WARN)] + [(row, GOOD if index in fresh else PLAIN) for index, row in enumerate(new)]


def file_lines(name, plan, files, whole=False):
    """Return the files of a device as (text, colour) lines."""
    if plan.errors:
        return [(name, PLAIN)] + [(f"  [FAIL] {text}", BAD) for text in plan.errors]

    files = [file for file in files if not file.same]

    if not files:
        words = "no file changes" + (", but a deploy has something to do: p shows it (--plan)" if plan.steps else "")
        return [(name, PLAIN), (f"  [ ok ] {words}", WARN if plan.steps else GOOD)]

    lines = [(f"{name}: {'the files after a deploy and a save' if whole else 'its saved files now, and after a deploy and a save'}", PLAIN)]

    for file in files:
        lines += [("", PLAIN), *([(f"[warn] {file.path}: {file.note}", WARN)] if file.note else []), *(whole_lines if whole else diff_lines)(file)]

    return lines
