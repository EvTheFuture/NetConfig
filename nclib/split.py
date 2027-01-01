"""Takes the lines of devices out of a file that all of them shared.

Earlier versions had the firewall of every device in firewall.conf and the
interfaces of every host in interfaces.conf, with DEVICE/ in front of each
line. Now a device has files of its own, see place_of in lines.py. A line that
somebody puts into the shared file by hand goes the same way.

Nothing is read or written here, it is only about the text.
"""

import re

from .lines import FIREWALL, OPENING, WORD, head_of, heading, kind_of, place_of, read_line
from .model import ConfigError

# What earlier versions wrote at the top of these files, see without_head
MADE = (
    "# The firewalls. Rules hold from the top to the bottom.",
    "# The firewalls. The first rule that fits decides, from the top to the bottom.",
    "# Of the marks all that fit are set, the last one stays.",
    "# Lines under a heading [GROUP] have no DEVICE/ in front, like rule/ssh. Every",
    "# device with fw=GROUP in switches.conf gets them, after its own lines. Its own",
    "# line with the same name takes the place of that of the group.",
    "# The interfaces of Linux hosts: cards, VLANs on them and bridges.",
    "# The interfaces of Linux hosts: cards, VLANs on them, bridges and others.",
    "# What is on a device and not here is left alone.",
)
MADE_RE = re.compile(r"#     [a-z0-9]+= .*|#     remove=yes  .*|# DEVICE/(?:[a-z]+/)?NAME KEY=VALUE .*")


def is_note(text):
    """Tell whether a line has nothing in it, or only a comment."""
    return not text.strip() or text.strip().startswith("#")


def trimmed(lines):
    """Return lines without the empty ones at both ends."""
    full = [index for index, text in enumerate(lines) if text.strip()]
    return lines[full[0]:full[-1] + 1] if full else []


def own_notes(file, notes):
    """Return the comments at the top without those that the program wrote.

    What the user wrote in between stays.
    """
    made = {*MADE, *head_of(file).splitlines()}
    left = []

    for text in notes:
        # A bare # after a line of the user belongs to that
        if MADE_RE.fullmatch(text) or text in made and (text != "#" or not left):
            continue

        left.append(text)

    return left


def device_of(file, text, where):
    """Return the device that a line of a shared file is for."""
    key = next(iter(text.split()))

    if not kind_of(file, key):
        raise ConfigError(f"{where}: {key!r} is for no device. What is for one device is in {place_of(file, 'DEVICE')}" + (", what is for several under a heading [GROUP] here" if file == "firewall.conf" else ""))

    read_line(file, text, where)
    return key.partition("/")[0]


def has_devices(lines):
    """Tell whether there are lines for devices: those before any group."""
    return any(not is_note(text) for text in lines[:first_group(lines)])


def first_group(lines):
    """Return where the first group begins, the number of lines for none."""
    return next((index for index, text in enumerate(lines) if heading(text)), len(lines))


def split_lines(file, lines):
    """Return what stays in a shared file, and the lines of each device.

    The order of the lines stays, and a comment stays with the line it is
    about: that is the next one, or the one right above when an empty line
    follows. A line that is commented out goes to the device that it names.
    """
    end = first_group(lines)

    # Mistakes are named with the place where the user finds them
    body = [(text, None if is_note(text) else device_of(file, text, f"{file} line {number}")) for number, text in enumerate(lines[:end], 1)]
    found = {name: [] for _, name in body if name}
    shared = []
    notes = []
    last = None
    out = re.compile(rf"#[#\s]*({WORD})/" + (f"(?:{'|'.join(FIREWALL)})/" if file == "firewall.conf" else "") + rf"{WORD}(?=\s|$)")
    had_head = lines[0].startswith(OPENING[file])

    if had_head:
        top = next(index for index, (text, _) in enumerate(body) if not text.startswith("#"))
        body[:top] = [(text, None) for text in own_notes(file, lines[:top])]

    def hand(texts, name):
        """Give comments to a device, None is for the shared file."""
        for text in texts:
            match = out.match(text.strip())
            named = match.group(1) if match else None
            (found[named] if named in found else shared if name is None else found[name]).append(text)

    for text, name in body:
        if name is None:
            notes.append(text)
            continue

        blanks = [index for index, note in enumerate(notes) if not note.strip()]
        cut = 0

        if last and last != name and blanks:
            cut = blanks[0]
        elif last is None and blanks and file == "firewall.conf":
            # What stands alone at the top is about the whole file
            cut = blanks[-1]

        hand(notes[:cut], last)
        hand(notes[cut:], name)
        found[name].append(text.lstrip().removeprefix(f"{name}/"))
        notes = []
        last = name

    # Comments right above the first group are about that
    cut = next((index for index, note in enumerate(notes) if not note.strip()), 0) if end < len(lines) else len(notes)
    hand(notes[:cut], last)
    hand(notes[cut:], None)
    shared = trimmed(shared + lines[end:])

    if had_head and file == "firewall.conf":
        shared = head_of(file).splitlines() + ([""] if shared else []) + shared

    return shared, {name: trimmed(texts) for name, texts in found.items()}


def added(file, name, lines, new):
    """Return the lines of the file of a device with new ones in it.

    LINES is what it has, none when there is no such file yet.
    """
    place = place_of(file, name)

    if not lines:
        return head_of(place).splitlines() + new

    # All of it is there when this was interrupted before the shared file was
    # written
    if lines[-len(new):] == new:
        return lines

    there = {text.split()[0].removeprefix(f"{name}/") for text in lines if not is_note(text)}
    twice = next((key for key in (text.split()[0] for text in new if not is_note(text)) if key in there), None)

    if twice:
        raise ConfigError(f"{file}: {name}/{twice} is in {place} too. Remove one of them: what is for one device belongs in {place}")

    return lines + [""] + new
