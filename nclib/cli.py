"""The command line."""

import argparse
import getpass
import ipaddress
import os
import re
import signal
import sys

from . import view
from .config import Config, clean_folder, config_dir, move_old_files
from .files import file_lines
from .imports import kinds_text
from .lines import ROUTERS
from .model import ConfigError, NoMaster, SwitchError
from .move import Move, place_now, read_target, stopped
from .work import Work

COLOURS = {view.GOOD: "\033[32m", view.WARN: "\033[33m", view.BAD: "\033[31m"}

HELP = """\
Without an option: the switches on a full screen, ? there shows the keys.
NAME is a switch, a stack or a folder like A/B (A/ when a switch has the name
A too); without one a command is for all of them.
"""


def ask(_, question):
    """Ask for a password on the terminal, where a title is not needed."""
    return getpass.getpass(f"{question}: ")


def paint(text, colour):
    """Return the text in its colour when the output is a terminal."""
    if not colour or not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text

    return COLOURS[colour] + text + "\033[0m"


def names_of(config, wanted):
    """Return the switches meant by names of switches, stacks and folders."""
    stacks = config.stacks()
    names = []

    for name in wanted or config.switches:
        if name in config.switches:
            found = [name]
        elif name in stacks:
            found = [switch.name for switch in stacks[name]]
        else:
            found = config.in_folder(clean_folder(name))

        if not found:
            raise ConfigError(f"there is no switch, stack or folder {name!r} in switches.conf")

        names += [one for one in found if one not in names]

    return names


def show_overview(work):
    """Print the overview."""
    head, rows = view.overview(work)
    print(head)

    for _, _, text, colour, _ in rows:
        print(paint(text, colour))


def refresh(work, names):
    """Ask the switches; return the ones that answered."""
    good = []

    for name in names:
        try:
            work.refresh(name)
            good.append(name)
        except NoMaster:
            # The others need it too, it is not asked for at each of them
            raise
        except SwitchError as error:
            print(paint(f"{name}: {error}", view.BAD), file=sys.stderr)

    return good


def backup_command(work, options):
    """Do what the options about backups say and return the exit code."""
    if options.backups:
        head, rows = view.backup_rows(work.backups.list(options.name or None))
        print(f"{'BACKUP':<34} {head}")

        for _, name, text, colour, _ in rows:
            print(paint(f"{name:<34} {text}", colour))

        return 0

    if options.compare:
        if len(options.compare) > 2:
            raise ConfigError("--compare takes one backup, or two")

        for text, colour in view.compare_lines(work.compare_backups(*map(work.backups.find, options.compare))):
            print(paint(text, colour))

        return 0

    if options.export:
        print(f"Not encrypted: {work.export_backup(work.backups.find(options.export), options.to)}")
        return 0

    if options.encrypt_backups:
        print(f"{work.encrypt_backups()} backups encrypted.")
        return 0

    backup = work.backups.find(options.restore)
    print(f"Restore {backup.id}?")

    for text in work.restore_notes(backup):
        print(paint(f"  {text}", view.note_colour(text)))

    if input("Type yes: ") != "yes":
        print("Nothing was changed.")
        return 1

    work.restore(backup, print)
    return 0


def move_command(work, options, names):
    """Give a switch another address and management VLAN."""
    if len(names) != 1:
        raise ConfigError("--move takes one switch")

    name = names[0]
    state = work.refresh(name)
    now = place_now(state)

    if not now:
        raise SwitchError(f"{name} did not tell which address it has")

    network = read_target(options.move, "", now.vid).address.network
    gateway = options.gateway or (now.gateway if now.gateway and ipaddress.ip_address(now.gateway) in network else "")
    move = Move(work, name, read_target(options.move, gateway, options.vlan or now.vid))
    lines, errors = move.check(state)

    for text, colour in [(name, view.PLAIN)] + [(f"  {line}".rstrip(), view.PLAIN) for line in lines] + [(f"  {line}".rstrip(), view.BAD) for line in stopped(errors)]:
        print(paint(text, colour))

    if errors:
        return 1

    if input(f"Move it {'and save it on the switch' if options.save else 'without saving it on the switch (--save does)'}? Type yes: ") != "yes":
        print("Nothing was changed.")
        return 1

    move.run(print, options.save)
    return 0


def files_command(work, names, wanted, whole):
    """Print the files that a deploy and a save would write."""
    shown = names if wanted else [name for name in names if work.has_files(name)]
    code = 0

    for number, name in enumerate(shown):
        if number:
            print()

        try:
            plan, files = work.new_files(name)
        except NoMaster:
            # The others need it too, it is not asked for at each of them
            raise
        except (ConfigError, SwitchError) as error:
            print(paint(f"{name}: {error}", view.BAD), file=sys.stderr)
            code = 1
            continue

        code = 1 if plan.errors else code

        for text, colour in file_lines(name, plan, files, whole):
            print(paint(text, colour))

    return code


def command(work, options):
    """Do what the options say and return the exit code."""
    names = names_of(work.config, options.name)

    if options.do_import:
        if len(names) != 1 or (not options.group and work.config.switches[names[0]].kind not in ROUTERS):
            raise ConfigError("--import takes one switch and --group GROUP")

        odd = work.import_switch(names[0], options.group)

        if options.group:
            print(f"{names[0]}: its VLANs are in the group {options.group}")

        if work.imported:
            print(f"{names[0]}: in the files now: {kinds_text(work.imported)}")

        for text in work.import_notes:
            print(text)

        for one in [] if work.import_notes and work.config.switches[names[0]].kind not in ROUTERS else odd:
            print(f"left alone, used in a way of its own: {one if isinstance(one, str) else f'port {one}'}")

        return 0

    if options.status:
        show_overview(work)
        return 0

    if options.info:
        for name in names:
            for text, colour in view.info_lines(work, name):
                print(paint(text, colour))

        return 0

    if options.move:
        return move_command(work, options, names)

    if options.backup:
        return 1 if work.take_backups(names, print) else 0

    if options.files or options.diff:
        return files_command(work, names, options.name, options.files)

    if options.save and not options.apply:
        for name in names:
            work.save(name)
            print(f"{name}: saved on the switch")

        return 0

    good = refresh(work, names)
    code = 0 if good == names else 1

    if options.refresh:
        show_overview(work)
        return code

    if options.table:
        stacks = {work.config.switches[name].stack for name in good}

        for stack in [stack for stack in work.config.stacks() if stack in stacks]:
            print(f"\n{stack}")
            print("\n".join(view.table_lines(work, stack)))

        return code

    work.unlock_for(good)
    plans = {name: work.plan(name) for name in good}

    for name, plan in plans.items():
        for text, colour in view.plan_lines(name, plan):
            print(paint(text, colour))

    if any(plan.errors for plan in plans.values()):
        return 1

    if not options.apply or not any(plan.steps for plan in plans.values()):
        return code

    after = "and save them on the switch" if options.save else "without saving them on the switch (--save does)"

    if input(f"Deploy these changes {after}? Type yes: ") != "yes":
        print("Nothing was changed.")
        return 1

    for name, plan in plans.items():
        # If the setup has switches behind each other, we need to stop at the
        # first that fails: the rest may be reached through it
        if plan.steps:
            work.apply(name, [step.text for step in plan.steps], print, options.save)

    return code


def main():
    """Read the command line."""
    parser = argparse.ArgumentParser(prog="netconfig", description="Switches, routers and access points, configured from one place.", epilog=HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name", nargs="*", metavar="NAME", help="a switch, a stack or a folder")
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--status", action="store_true", help="the overview as last known, asks no switch")
    what.add_argument("--info", action="store_true", help="where the switches are, their model, addresses and more as last known, asks no switch")
    what.add_argument("--refresh", action="store_true", help="ask the switches, then the overview")
    what.add_argument("--table", action="store_true", help="ask the switches, then which port is in which VLAN")
    what.add_argument("--plan", action="store_true", help="show what would change, change nothing")
    what.add_argument("--diff", action="store_true", help="show what would change in the files of OpenWrt devices and Linux hosts, like the interfaces and the firewall; change nothing")
    what.add_argument("--files", action="store_true", help="the same files as a whole, as a deploy and a save would write them")
    what.add_argument("--apply", action="store_true", help="show what would change, ask, then deploy it; with --save it is saved on the switch too")
    what.add_argument("--move", metavar="ADDRESS/LENGTH", help="give an Omada switch this address, with the length of its network, and with --vlan another management VLAN in one go; it asks before")
    what.add_argument("--backup", action="store_true", help="make a backup of the switches now")
    what.add_argument("--backups", action="store_true", help="list the backups, asks no switch")
    what.add_argument("--compare", nargs="+", metavar="BACKUP", help="what is different between two backups, or between one and the switch as it is now. BACKUP is a name from --backups, or that of a switch for its newest one")
    what.add_argument("--restore", metavar="BACKUP", help="give a switch a backup back: it asks before, and the switch restarts")
    what.add_argument("--export", metavar="BACKUP", help="write the file for the web page of the switch, not encrypted")
    what.add_argument("--encrypt-backups", action="store_true", help="encrypt the backups that are not")
    what.add_argument("--import", action="store_true", dest="do_import", help="take the VLANs and ports of a switch into the files, of an OpenWrt device its other settings too")
    what.add_argument("--forget", action="store_true", help="remove the saved logins of the switches named")
    what.add_argument("--master", action="store_true", help="change the master password of the saved logins")
    what.add_argument("--clear-master", action="store_true", help="remove the master password, and all saved logins with it")
    parser.add_argument("--save", action="store_true", help="save on the switches what they run now; or what --apply made")
    parser.add_argument("--vlan", help="the management VLAN for --move, else it stays")
    parser.add_argument("--gateway", metavar="ADDRESS", help="the gateway for --move, none for none; else it stays when it is in the network")
    parser.add_argument("--to", metavar="PATH", help="the file or directory for --export, else the one you are in")
    parser.add_argument("--group", help="the VLAN group for --import")
    parser.add_argument("--route", default="auto", metavar="ROUTE", help="auto: the way that answers; or primary, alt, alt2...: this one alone, without trying the others")
    options = parser.parse_args()

    if not re.fullmatch(r"auto|primary|alt([2-9]|[1-9][0-9])?", options.route):
        parser.error("--route takes auto, primary, alt, or alt2, alt3... for a further route of the switch")

    # Ended from outside, the ways through jump hosts are closed as well
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, lambda what, _: sys.exit(128 + what))

    if options.to and not options.export:
        parser.error("--to goes with --export")

    if options.save and (options.status or options.info or options.refresh or options.table or options.plan or options.diff or options.files or options.do_import or options.forget or options.master or options.clear_master or options.backup or options.backups or options.compare or options.restore or options.export or options.encrypt_backups):
        parser.error("--save goes alone, with --apply or with --move")

    if (options.vlan or options.gateway) and not options.move:
        parser.error("--vlan and --gateway go with --move")

    try:
        for path in move_old_files():
            print(f"netconfig: the files of switchctl are in {path} now", file=sys.stderr)

        config = Config()

        for text in config.told:
            print(f"netconfig: {text}", file=sys.stderr)

        work = Work(config, ask)
        work.route = options.route
        work.tell = lambda text: print(text, file=sys.stderr)

        if options.master:
            left = work.change_master()
            print("The saved logins and the backups have the new master password.")

            for backup in left:
                print(paint(f"Still with the old one: {backup.id}", view.WARN))

            return 0

        if options.forget:
            if not options.name:
                raise ConfigError("--forget takes the names of switches")

            print(f"Forgotten: {', '.join(work.forget(options.name)) or 'none, no login was saved for them'}")
            return 0

        if options.clear_master:
            if not work.logins.exists:
                raise ConfigError("no logins are saved")

            print("The encrypted backups stay, and still need this password to be opened.")

            if input("This removes the master password and ALL saved logins. Type yes: ") != "yes":
                print("Nothing was removed.")
                return 1

            work.clear_master()
            print("The master password and all saved logins are removed.")
            return 0

        if options.backups or options.compare or options.restore or options.export or options.encrypt_backups:
            return backup_command(work, options)

        if options.status or options.info or options.backup or options.refresh or options.table or options.plan or options.diff or options.files or options.apply or options.save or options.move or options.do_import:
            if not work.config.switches:
                raise ConfigError(f"no switches yet: add them to {os.path.join(config_dir(), 'switches.conf')} (the overview does it with a)")

            return command(work, options)

        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ConfigError("the overview needs a terminal, see --help")

        # Only the full screen needs curses
        from .ui import run

        return run(work)
    except (ConfigError, SwitchError) as error:
        print(f"netconfig: {error}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print()
        return 130
