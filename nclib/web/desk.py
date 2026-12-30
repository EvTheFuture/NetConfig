"""What one login of the web page works with.

Every login has a Work of its own, like a full screen that was started for
it: the master password is typed for this login only, and forgotten with it.
What another login, a full screen or an editor changes comes in with sync().

What goes to a switch, or can ask for a password, is a job. It runs in the
background with a copy of the Work, so the page can be used meanwhile, and
goes on when the page is closed.
"""

import copy
import sys
import threading
import time
import traceback

from .. import view
from ..config import Config
from ..detect import ODD_CERTIFICATE, detect
from ..drivers import label_of
from ..lines import ROUTERS
from ..model import Cancelled, ConfigError, SwitchError
from ..move import Move, step_lines, stopped
from ..pages import client_lines, import_lines
from ..work import Work

# So long a job waits for a password
ANSWER_S = 300

# So many finished jobs are kept to look at
KEPT = 30

# What a job knows better than the Work it was made from
SHARED = ("without_saved", "passwords", "secrets", "refused", "states", "asked", "failed", "taken", "seen")


class Job:
    """Something that goes on in the background."""

    def __init__(self, desk, number, kind, title):
        self.desk = desk
        self.number = number
        self.kind = kind
        self.title = title
        self.lines = []

        # running, done or failed
        self.state = "running"
        self.started = time.time()
        self.ended = None

        # What is asked right now, as (title, text), and the answer
        self.question = None
        self.answer = None

        # Of a job that showed changes: the steps of each switch
        self.steps = {}
        self.ready = False

        # The same of a job that showed a move
        self.move = None

        # Of an export: the name and the content, for one download or more
        self.file = None

        # Of a look at a new device: what it is
        self.found = None

    def say(self, text, colour=view.PLAIN):
        """Add a line for the page."""
        with self.desk.changed:
            self.lines.append((text, colour))
            self.desk.bump()

    def wait_for(self, name, doing):
        """Show in the line of a switch what it is asked for."""
        line = (f"asking {name} for {doing}...", view.PLAIN)

        with self.desk.changed:
            if doing and self.lines and self.lines[-1] != line and self.lines[-1][0].startswith(f"asking {name}"):
                self.lines[-1] = line
                self.desk.bump()

    def ask(self, title, text):
        """Ask for a password on the page; return it, None for none."""
        until = time.monotonic() + ANSWER_S

        with self.desk.changed:
            self.question, self.answer = (title, text), None
            self.desk.bump()

            while self.question and not self.desk.closed and time.monotonic() < until:
                self.desk.changed.wait(1)

            answer, self.question, self.answer = self.answer, None, None
            self.desk.bump()
            return answer

    def end(self, state):
        """Remember how it ended."""
        with self.desk.changed:
            self.state = state
            self.ended = time.time()
            self.desk.bump()


class Desk:
    """The Work of one login, and its jobs."""

    def __init__(self, audit=lambda text: None):
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)

        # Goes up with everything that the page could show
        self.count = 0
        self.closed = False
        self.audit = audit
        self.jobs = []
        self.numbers = 0
        self.work = Work(Config(strict=False), self.no_question)

    @staticmethod
    def no_question(title, text):
        """Only a job can ask for a password."""
        raise SwitchError(f"{title}: this needs a password, and nobody can be asked here")

    def bump(self):
        """Tell the page that there is something new."""
        self.count += 1
        self.changed.notify_all()

    def sync(self):
        """Take in what others changed."""
        with self.lock:
            if self.work.sync():
                self.bump()

    def wait(self, count, seconds):
        """Wait until there is something newer than COUNT; return its count."""
        until = time.monotonic() + seconds

        with self.changed:
            while self.count == count and not self.closed and time.monotonic() < until:
                self.changed.wait(1)
                self.sync()

            return self.count

    def close(self):
        """Forget all that was opened. A job that runs goes on without it."""
        with self.changed:
            self.closed = True
            self.work = Work(Config(strict=False), self.no_question)
            self.bump()

    # Jobs

    @property
    def running(self):
        """The job that runs now, None when there is none."""
        return next((job for job in self.jobs if job.state == "running"), None)

    def job(self, number):
        """Return a job by its number."""
        found = next((job for job in self.jobs if job.number == number), None)

        if not found:
            raise ConfigError("that is not known any more")

        return found

    def start(self, kind, title, what, *args):
        """Do WHAT(work, job, *args) in the background."""
        with self.lock:
            if self.running:
                raise ConfigError(f"wait for this to end first: {self.running.title}")

            self.numbers += 1
            job = Job(self, self.numbers, kind, title)
            self.jobs = self.jobs[1 - KEPT:] + [job]
            self.bump()
            threading.Thread(target=self.run, args=(job, what, args), daemon=True).start()
            return job

    def run(self, job, what, args):
        """Run a job, and take over what it found out."""
        state = "failed"
        work = None

        try:
            with self.lock:
                work = Work(Config(), job.ask)
                work.tell = job.say
                work.logins, work.backups = self.work.logins, self.work.backups

                for name in SHARED:
                    setattr(work, name, copy.copy(getattr(self.work, name)))

            state = "done" if what(work, job, *args) is not False else "failed"
        except Cancelled:
            job.say("cancelled, no password was given", view.WARN)
        except (ConfigError, SwitchError) as error:
            job.say(str(error), view.BAD)
        except Exception as error:
            # A mistake in netconfig shall not leave the page waiting
            traceback.print_exc(file=sys.stderr)
            job.say(f"netconfig failed: {type(error).__name__}: {error}", view.BAD)
        finally:
            with self.lock:
                if work and not self.closed:
                    for name in SHARED:
                        setattr(self.work, name, getattr(work, name))

                    self.work.sync()

                # Before the page hears of it: it can end the program
                self.audit(f"{job.kind} {state}: {job.title}")
                job.end(state)

    def answer(self, number, text):
        """Give a job the password it asks for; None is for none."""
        with self.changed:
            job = self.job(number)

            if job.question:
                job.answer, job.question = text or None, None
                self.changed.notify_all()

    # What the jobs do

    def refresh(self, names):
        """Ask switches how they are configured."""
        what = names[0] if len(names) == 1 else f"{len(names)} switches"
        return self.start("refresh", f"Ask {what}", ask_all, names)

    def changes(self, names):
        """Show what would change."""
        return self.start("changes", f"Changes for {', '.join(names)}", show_changes, names)

    def move(self, name, target):
        """Show what another address and management VLAN would do."""
        return self.start("changes", f"Move {name} to {target.host}", show_move, name, target)

    def deploy(self, number, save):
        """Make the changes that a job showed."""
        with self.lock:
            shown = self.job(number)

            if not shown.ready:
                raise ConfigError("there is nothing to deploy, look at the changes first")

            if shown.move:
                name, target = shown.move
                job = self.start("move", f"Move {'and save ' if save else ''}{name} to {target.host}", move_switch, name, target, save)
                shown.ready = False
                return job

            names = ", ".join(name for name, steps in shown.steps.items() if steps)
            job = self.start("deploy", f"Deploy {'and save ' if save else ''}to {names}", deploy_all, shown.steps, save)

            # They are made once
            shown.ready = False
            return job

    def save(self, names):
        """Let switches save what they run."""
        return self.start("save", f"Save on {', '.join(names)}", save_all, names)


def ask_all(work, job, names):
    """Ask switches; tell whether all of them answered."""
    good = True
    work.patience = job.wait_for

    for name in names:
        job.say(f"asking {name}...")

        try:
            work.refresh(name)
            job.say(f"{name}: answered", view.GOOD)
        except Cancelled:
            raise
        except SwitchError as error:
            job.say(f"{name}: {error}", view.BAD)
            good = False

    return good


def look_at(work, job, address, via, user):
    """Look what kind of device a new one is, without a login."""
    job.say(f"looking what is at {address}...")
    found = detect(address, address, via, user)

    for note in found.notes:
        job.say(note)

    if found.sure:
        job.say(f"it is: {label_of(found.kind)}", view.GOOD)

    warning = " ".join(line for line in ODD_CERTIFICATE if line) if found.odd_certificate else ""
    job.found = {"kind": found.kind, "sure": found.sure, "notes": found.notes, "https": bool(found.options.get("https")), "warning": warning}


def show_changes(work, job, names):
    """Ask switches and show what would change on them."""
    if not ask_all(work, job, names):
        return False

    work.unlock_for(names)
    plans = {name: work.plan(name) for name in names}

    with job.desk.lock:
        # From here on only the changes count
        job.lines = [line for name, plan in plans.items() for line in view.plan_lines(name, plan)]
        job.steps = {name: [step.text for step in plan.steps] for name, plan in plans.items()}
        job.ready = any(job.steps.values()) and not any(plan.errors for plan in plans.values())

    return not any(plan.errors for plan in plans.values())


def deploy_all(work, job, steps, save):
    """Make changes that were shown, one switch after the other."""
    for name, texts in steps.items():
        # The first that fails stops the rest: they may be reached through it
        if texts:
            work.apply(name, texts, job.say, save)

    job.say("Done", view.GOOD)

    # The key of a new tunnel is known to the others only now
    waiting = [name for name in work.config.switches if name in work.states and any(step.text.startswith("WireGuard") for step in work.plan(name).steps)]

    if waiting:
        job.say(f"The tunnels need one more change, now that the keys are known: deploy {', '.join(waiting)}", view.WARN)

    return True


def show_move(work, job, name, target):
    """Ask a switch and show what a move to another place would do."""
    if not ask_all(work, job, [name]):
        return False

    lines, errors = Move(work, name, target).check(work.states[name])

    with job.desk.lock:
        job.lines = [(name, view.PLAIN)] + [(f"  {line}".rstrip(), view.PLAIN) for line in lines] + [(f"  {line}".rstrip(), view.BAD) for line in stopped(errors)]
        job.move = (name, target)
        job.ready = not errors

    return not errors


def move_switch(work, job, name, target, save):
    """Move a switch, as it was shown."""
    move = Move(work, name, target)
    said = []

    def watch(move, failed=False):
        lines = [*step_lines(move.steps, move.now, move.seconds, failed), *([("", view.PLAIN)] if said else []), *said]

        with job.desk.changed:
            if job.lines != lines:
                job.lines = lines
                job.desk.bump()

    try:
        move.run(lambda text: said.append((text, view.PLAIN)), save, watch)
    except SwitchError:
        watch(move, True)
        raise

    move.now = len(move.steps)
    said.append(("Done", view.GOOD))
    watch(move)


def save_all(work, job, names):
    """Let switches save what they run."""
    for name in names:
        job.say(f"saving {name}...")

        # The first that fails stops the rest, with its name
        try:
            work.save(name)
        except Cancelled:
            raise
        except SwitchError as error:
            raise SwitchError(f"{name}: {error}") from error

        job.say(f"{name}: saved", view.GOOD)


def import_one(work, job, name, group):
    """Take what a switch has into the files."""
    job.say(f"asking {name}...")
    odd = work.import_switch(name, group)

    if work.config.switches[name].kind in ROUTERS:
        lines = import_lines(work, odd)
    else:
        lines = [f"Its VLANs are in the group {group}, its ports in the files."]
        lines += work.import_notes

    for line in lines:
        job.say(line)


def log_in(work, job, name, user):
    """Ask for the login of a switch, and try it."""
    # First, so that the questions come in their order
    work.unlock()
    work.new_login(name, user)
    return ask_all(work, job, [name])


def forget(work, job, name):
    """Forget the password of a switch."""
    found = work.forget([name])
    job.say(f"{name}: the password is cleared" if found else f"{name}: no password was saved")


def open_logins(work, job):
    """Open the saved logins."""
    work.open_logins()
    job.say("the saved logins are open until you log out")


def change_master(work, job):
    """Change the master password."""
    left = work.change_master()
    job.say("the master password is changed, for the backups too")

    if left:
        job.say(f"{len(left)} backups still have the old one: {', '.join(backup.id for backup in left)}", view.WARN)


def clear_master(work, job):
    """Clear the master password, and all logins with it."""
    work.clear_master()
    job.say("the master password and all saved logins are cleared")


def back_up(work, job, names):
    """Make a backup of switches now."""
    return not work.take_backups(names, job.say)


def compare(work, job, old, new):
    """Show what is different between two backups, or since one."""
    for text, colour in view.compare_lines(work.compare_backups(old, new)):
        job.say(text, colour)


def restore(work, job, backup):
    """Give a device a backup back."""
    work.restore(backup, job.say)


def export(work, job, backup):
    """Open a backup for a download."""
    job.file = work.backup_file(backup)
    job.say(f"{job.file[0]} is ready, NOT encrypted", view.WARN)


def encrypt(work, job):
    """Encrypt the backups that are not."""
    job.say(f"{work.encrypt_backups()} backups encrypted")


def take(work, job, name, key):
    """Take one thing that only a device has into the files."""
    work.import_router(name, work.states[name], key)
    job.say(f"{key} is in the files")


def rename_secret(work, job, kind, old, new):
    """Take the password of a line along to its new name."""
    work.rename_secret(kind, old, new)
    job.say(f"{old} is {new} now")


def rename_switch(work, job, old, new):
    """Give a switch another name."""
    work.rename(old, new, job.say)

    with job.desk.lock:
        # What was shown for the old name cannot be deployed any more
        for one in job.desk.jobs:
            if old in one.steps or (one.move and one.move[0] == old):
                one.ready = False


def wifi_password(work, job, key, text):
    """Set the password of a WiFi network."""
    work.put_secret(f"wifi:{key}", text)
    kept = "" if work.logins.is_open else ". It is NOT saved, only kept until you log out"
    job.say(f"{key}: the password is set, a deploy sends it to the devices{kept}")


def add_client(work, job, tunnel, name, options):
    """Add a phone to a tunnel, with a new key."""
    line = work.add_client(tunnel, name, options)
    job.say(f"{line.key} is made: deploy it, then Show the file has what the phone needs")


def show_client(work, job, key):
    """Show the file for a phone."""
    line = next((line for line in work.config.of_kind("tunnel") if line.key == key), None)

    if not line:
        raise ConfigError(f"{key} is not there any more")

    for text in client_lines(work, line):
        job.say(text)
