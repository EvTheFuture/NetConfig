"""The tasks in the background, of the full screen and of the web page.

What goes to a switch, or can ask for a password, is a job. It runs in a
thread with a Work of its own, so that all the rest can be used meanwhile.
What it finds out comes back switch by switch. Jobs for different switches go
on side by side, one for a switch that is busy waits for its turn.

Every login of the web page has a Desk with a Work of its own, like a full
screen that was started for it: the master password is typed for this login
only, and forgotten with it. What another login, a full screen or an editor
changes comes in with sync(). A job goes on when the page is closed.
"""

import sys
import threading
import time
import traceback

from . import qr, view
from .config import Config
from .detect import ODD_CERTIFICATE, detect
from .drivers import driver_of, label_of
from .files import file_lines
from .lines import ROUTERS
from .model import Cancelled, ConfigError, NoMaster, Stopped, SwitchError
from .move import Move, step_lines, stopped
from .pages import NO_KEY, client_file, import_lines
from .work import Work

# So long a job waits for a password
ANSWER_S = 300

# So many finished jobs are kept to look at
KEPT = 30

# What a job can find out, all of it by a key. What it did not touch may be
# known better by the Work it was made from, or by another job
SHARED = ("passwords", "secrets", "states", "asked", "failed", "taken", "seen")

# These only look, so they can be stopped at any time
LOOKING = ("changes", "compare", "files", "refresh", "shell")

# Stands for no value, where None is one
NOTHING = object()


class Job:
    """Something that goes on in the background."""

    def __init__(self, desk, number, kind, title, names=()):
        """NAMES are the switches it needs, None is for nothing beside it."""
        self.desk = desk
        self.number = number
        self.kind = kind
        self.title = title
        self.names = None if names is None else set(names)
        self.lines = []

        # How far it is, as the number of what is done now and of how many
        self.at = 0
        self.total = 0

        # The Work it has while it runs, and what that knew when it was
        # looked at last
        self.work = None
        self.before = {}

        # The job it waits for, and whether somebody wants it to stop
        self.behind = None
        self.stopping = False

        # The Move that goes on
        self.moving = None

        # Whether the user saw how it ended
        self.seen = False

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

        # Whether the full screen offers to make them
        self.offer = True

        # The same of a job that showed a move
        self.move = None

        # Of an export: the name and the content, for one download or more
        self.file = None

        # Of the file for a phone: its QR code, as rows of 0 and 1
        self.picture = []

        # Of a shell: the driver that is logged in, for who opens the shell
        self.way = None

        # The devices with something that can be ignored, among the changes
        self.ignorable = []

        # Of the files that would be written: the whole of them, as lines. What
        # is different in them are the usual lines
        self.whole = []

        # Of a look at a new device: what it is
        self.found = None

    @property
    def running(self):
        """Tell whether it is not over yet."""
        return self.state == "running"

    @property
    def last(self):
        """The newest line as (text, colour)."""
        return next((line for line in reversed(self.lines) if line[0]), ("", view.PLAIN))

    @property
    def stops(self):
        """Tell whether it can be stopped right now.

        Not while a switch is changed: nobody would know how it is then.
        """
        if not self.running or self.stopping:
            return False

        if self.behind or self.question or self.kind in LOOKING:
            return True

        return self.moving.looking if self.moving else bool(self.work and self.work.reading)

    def seconds(self):
        """Return how long it took, or takes until now."""
        return int((self.ended or time.time()) - self.started)

    def say(self, text, colour=view.PLAIN):
        """Add a line for the page."""
        with self.desk.changed:
            self.lines.append((text, colour))
            self.desk.bump()

    def step(self, at, total):
        """Remember how far it is; for a single thing that says nothing."""
        with self.desk.changed:
            self.at, self.total = (at, total) if total > 1 else (0, 0)
            self.desk.bump()

    def check(self):
        """End here when somebody wants it to stop."""
        if self.stopping:
            raise Stopped()

    def wait_for(self, name, doing):
        """Show in the line of a switch what it is asked for."""
        if self.stopping:
            raise Stopped(doing)

        line = (f"asking {name} for {doing}...", view.PLAIN)

        with self.desk.changed:
            if not doing or (self.lines and self.lines[-1] == line):
                return

            if self.lines and self.lines[-1][0].startswith(f"asking {name}"):
                self.lines[-1] = line
            else:
                self.lines.append(line)

            self.desk.bump()

    def done_with(self, name):
        """Hand over what is known of a switch, and let others have it."""
        with self.desk.changed:
            self.desk.take_over(self)
            self.names.discard(name)
            self.desk.bump()

    def ask(self, title, text):
        """Ask the user for a password; return it, None for none."""
        until = time.monotonic() + self.desk.answer_s

        with self.desk.changed:
            self.question, self.answer = (title, text), None
            self.desk.bump()

            while self.question and not self.stopping and not self.desk.closed and time.monotonic() < until:
                self.desk.changed.wait(1)

            answer, self.question, self.answer = self.answer, None, None
            self.desk.bump()

        # No answer can also mean to do without a master password
        self.check()
        return answer

    def end(self, state):
        """Remember how it ended."""
        with self.desk.changed:
            self.state = state
            self.ended = time.time()

            # Like the other lines about a switch that is asked, it is over
            self.names = set()
            self.desk.bump()


class Desk:
    """A Work, and the jobs that were started from it."""

    def __init__(self, audit=lambda text: None, work=None, answer_s=ANSWER_S):
        """WORK is one that is there already, ANSWER_S how long to wait."""
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)

        # Goes up with everything that the page could show
        self.count = 0
        self.closed = False
        self.audit = audit
        self.jobs = []
        self.numbers = 0
        self.answer_s = answer_s
        self.work = work or self.new_work()

        # One that came with it is kept up to date by who gave it: only there
        # it is known when nobody goes through the files
        self.syncs = work is None

        # Goes up when a job handed something over, or ended
        self.news = 0

    def new_work(self):
        """Return a Work that can ask nobody."""
        work = Work(Config(strict=False), self.no_question)

        # A job may be asking for it right now
        work.meanwhile = lambda: self.no_question("Master password", "")
        return work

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
            self.work = self.new_work()
            self.bump()

    # Jobs

    @property
    def live(self):
        """The jobs that are not over yet, the oldest first."""
        return [job for job in list(self.jobs) if job.running]

    @property
    def running(self):
        """The oldest job that is not over yet, None when there is none."""
        return next(iter(self.live), None)

    def job(self, number):
        """Return a job by its number."""
        found = next((job for job in self.jobs if job.number == number), None)

        if not found:
            raise ConfigError("that is not known any more")

        return found

    def need_idle(self, name=None):
        """Refuse something while a job has a switch, or any job runs."""
        busy = next((job for job in self.live if name is None or job.names is None or name in job.names), None)

        if busy:
            raise ConfigError(f"wait for this to end first: {busy.title}")

    def start(self, kind, title, names, what, *args):
        """Do WHAT(work, job, *args) in the background.

        NAMES are the switches it needs for itself, None is for a job that
        nothing may go on beside.
        """
        with self.lock:
            self.numbers += 1
            job = Job(self, self.numbers, kind, title, names)

            # Old ones go, but never one that still runs
            over = [one for one in self.jobs if not one.running]
            gone = over[:max(0, len(over) + 1 - KEPT)]
            self.jobs = [one for one in self.jobs if one not in gone] + [job]
            self.bump()
            threading.Thread(target=self.run, args=(job, what, args), daemon=True).start()
            return job

    def ahead_of(self, job):
        """Return an older job that has to end first, None for none."""
        for other in self.live:
            if other is job:
                return None

            if job.names is None or other.names is None or job.names & other.names:
                return other

        return None

    def wait_turn(self, job):
        """Wait until no older job needs the same switches."""
        with self.changed:
            while True:
                job.check()
                other = self.ahead_of(job)

                if other is not job.behind:
                    job.behind = other
                    job.lines = [(f"waits until this is done: {other.title}", view.PLAIN)] if other else []
                    self.bump()

                if not other:
                    # The time in the queue is not the time that it took
                    job.started = time.time()
                    return

                self.changed.wait(1)

    def begin(self, job):
        """Give a job its Work, which starts with what is known now."""
        with self.lock:
            # Files with a mistake end it here
            work = Work(Config(), job.ask)
            work.tell = job.say
            work.patience = job.wait_for
            work.meanwhile = job.check
            work.route = self.work.route
            work.logins, work.backups = self.work.logins, self.work.backups
            work.refused = set(self.work.refused)

            for name in SHARED:
                setattr(work, name, dict(getattr(self.work, name)))

            job.work = work
            job.before = self.known(work)
            return work

    @staticmethod
    def known(work):
        """Return a copy of what a Work knows, to see later what is new."""
        return {**{name: dict(getattr(work, name)) for name in SHARED}, "refused": set(work.refused)}

    def take_over(self, job):
        """Take over what a job found out since the last time.

        Nothing is changed in place: somebody may be going through it.
        """
        if not job.work or self.closed:
            return

        now = self.known(job.work)

        for name in SHARED:
            old, new = job.before[name], now[name]
            changed = {key for key in {*old, *new} if old.get(key, NOTHING) is not new.get(key, NOTHING)}

            if changed:
                mine = {key: value for key, value in dict(getattr(self.work, name)).items() if key not in changed}
                setattr(self.work, name, {**mine, **{key: new[key] for key in changed if key in new}})

        self.work.refused = (self.work.refused - (job.before["refused"] - now["refused"])) | (now["refused"] - job.before["refused"])
        job.before = now
        self.news += 1

        if self.syncs:
            self.work.sync()

    def run(self, job, what, args):
        """Run a job, and take over what it found out."""
        state = "failed"

        try:
            self.wait_turn(job)
            state = "done" if what(self.begin(job), job, *args) is not False else "failed"
        except (NoMaster, Stopped) as error:
            job.say(str(error), view.WARN)
        except Cancelled:
            job.say("cancelled, no password was given", view.WARN)
        except (ConfigError, SwitchError) as error:
            job.say(str(error), view.BAD)
        except Exception as error:
            # A mistake in netconfig shall not leave the page waiting
            job.say(f"netconfig failed: {type(error).__name__}: {error}", view.BAD)
            self.trouble(traceback.format_exc())
        finally:
            with self.lock:
                try:
                    self.take_over(job)
                finally:
                    # Before the page hears of it: it can end the program
                    self.audit(f"{job.kind} {state}: {job.title}")
                    job.behind = job.moving = job.work = None
                    self.news += 1
                    job.end(state)

    @staticmethod
    def trouble(text):
        """Tell about a mistake in netconfig itself."""
        print(text, file=sys.stderr)

    def stop(self, number):
        """Stop a job, where it can be stopped."""
        with self.changed:
            job = self.job(number)

            if not job.stops:
                raise ConfigError(f"this cannot be stopped now: {job.title}")

            job.stopping = True
            self.bump()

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
        with self.lock:
            asking = [job for job in self.live if job.kind == "refresh"]
            left = [name for name in names if not any(name in job.names for job in asking)]

            # They are being asked already
            if asking and not left:
                return asking[-1]

            what = left[0] if len(left) == 1 else f"{len(left)} switches"
            return self.start("refresh", f"Ask {what}", left, ask_all, left)

    def ask_now(self, name):
        """Ask one switch, also when a task for more of them will do it."""
        return self.start("refresh", f"Ask {name}", [name], ask_all, [name])

    def changes(self, names):
        """Show what would change."""
        return self.start("changes", f"Changes for {', '.join(names)}", names, show_changes, names)

    def files(self, names):
        """Show the files that devices would have."""
        return self.start("files", f"Files of {', '.join(names)}", names, show_files, names)

    def move(self, name, target):
        """Show what another address and management VLAN would do."""
        return self.start("changes", f"Move {name} to {target.host}", [name], show_move, name, target)

    def move_now(self, name, target, save):
        """Move a switch, as it was shown."""
        return self.start("move", f"Move {'and save ' if save else ''}{name} to {target.host}", [name], move_switch, name, target, save)

    def deploy(self, number, save):
        """Make the changes that a job showed."""
        with self.lock:
            shown = self.job(number)

            if not shown.ready:
                raise ConfigError("there is nothing to deploy, look at the changes first")

            # They are made once
            shown.ready = False

            if shown.move:
                return self.move_now(*shown.move, save)

            names = [name for name, steps in shown.steps.items() if steps]
            return self.start("deploy", f"Deploy {'and save ' if save else ''}to {', '.join(names)}", names, deploy_all, shown.steps, save)

    def save(self, names):
        """Let switches save what they run."""
        return self.start("save", f"Save on {', '.join(names)}", names, save_all, names)

    def shell(self, name):
        """Find the way to a device, for a shell there."""
        # Before the task: this is known without asking it
        self.work.check_terminal(name)

        # It needs the device not for itself, so it waits for nobody
        return self.start("shell", f"Shell on {name}", [], find_way, name)

    def back_up(self, names):
        """Make a backup of switches now."""
        return self.start("backup", f"Back up {names[0] if len(names) == 1 else f'{len(names)} switches'}", names, back_up, names)

    def compare(self, old, new=None):
        """Show what is different since a backup, or between two."""
        if new:
            return self.start("compare", f"From {old.id} to {new.id}", [], compare, old, new)

        return self.start("compare", f"{old.name} now, against {old.id}", [old.name], compare, old, None)

    def restore(self, backup):
        """Give a device a backup back."""
        return self.start("restore", f"Restore {backup.id}", [backup.name], restore, backup)

    def import_one(self, name, group):
        """Take what a switch has into the files."""
        return self.start("import", f"Import {name}", [name], import_one, name, group)

    def log_in(self, name, user):
        """Use another login for a switch, and try it."""
        return self.start("login", f"Login of {name}", [name], log_in, name, user)

    def renamed(self, old):
        """Forget what was shown for a name that is not used any more."""
        with self.lock:
            for job in self.jobs:
                if old in job.steps or (job.move and job.move[0] == old):
                    job.ready = False


def ask_all(work, job, names):
    """Ask switches; tell whether all of them answered."""
    good = True

    for number, name in enumerate(names, 1):
        job.check()
        job.step(number, len(names))
        job.say(f"asking {name}...")

        try:
            work.refresh(name)
            job.say(f"{name}: answered", view.GOOD)
        except Cancelled:
            raise
        except SwitchError as error:
            job.say(f"{name}: {error}", view.BAD)
            good = False

        # What only asks does not need it any longer
        if job.kind == "refresh":
            job.done_with(name)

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
    all_good = ask_all(work, job, names)
    good = [name for name in names if name not in work.failed]

    if good:
        work.unlock_for(good)

    plans = {name: work.plan(name) for name in good}
    all_good = all_good and not any(plan.errors for plan in plans.values())

    with job.desk.lock:
        # From here on only the changes count, and who did not answer
        job.lines = [line for line in job.lines if line[1] == view.BAD]
        job.lines += [line for name, plan in plans.items() for line in view.plan_lines(name, plan)]
        job.steps = {name: [step.text for step in plan.steps] for name, plan in plans.items()}
        job.ready = all_good and any(job.steps.values())
        job.ignorable = [name for name in good if view.ignorable(work, name)]

    return all_good


def show_files(work, job, names):
    """Ask devices, and show the files that a deploy and a save would write."""
    lines, whole = [], []
    good = True

    for number, name in enumerate(names, 1):
        job.check()
        job.step(number, len(names))
        job.say(f"asking {name}...")

        try:
            plan, files = work.new_files(name)
            found = [file_lines(name, plan, files, which) for which in (False, True)]
            good = good and not plan.errors
        except Cancelled:
            raise
        except (ConfigError, SwitchError) as error:
            found = [[(f"{name}: {error}", view.BAD)]] * 2
            good = False

        # An empty line between two devices
        lines += [("", view.PLAIN)] * bool(lines) + found[0]
        whole += [("", view.PLAIN)] * bool(whole) + found[1]

    with job.desk.changed:
        job.lines, job.whole = lines, whole
        job.desk.bump()

    return good


def deploy_all(work, job, steps, save):
    """Make changes that were shown, one switch after the other."""
    steps = {name: texts for name, texts in steps.items() if texts}

    # Those that get all at once have no steps to count
    counted = {f"{name}: {text}" for name, texts in steps.items() for text in texts if not getattr(driver_of(work.config.switches[name]), "AT_ONCE", False)}
    done = set()

    def say(text):
        if text in counted:
            done.add(text)
            job.step(len(done), len(counted))

        job.say(text)

    for name, texts in steps.items():
        # If the setup has switches behind each other, we need to stop at the
        # first that fails: the rest may be reached through it
        job.say(f"{name}: asking how it is now...")

        try:
            work.apply(name, texts, say, save)
        except Cancelled:
            raise
        except SwitchError as error:
            raise SwitchError(f"{name}: {error}") from error

        job.done_with(name)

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
    move = job.moving = Move(work, name, target)
    said = []

    def watch(move, failed=False):
        lines = [*step_lines(move.steps, move.now, move.seconds, failed), *([("", view.PLAIN)] if said else []), *said]

        with job.desk.changed:
            if job.lines != lines:
                job.lines = lines
                job.at, job.total = min(move.now + 1, len(move.steps)), len(move.steps)
                job.desk.bump()

        return job.stopping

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
    for number, name in enumerate(names, 1):
        job.step(number, len(names))
        job.say(f"saving {name}...")

        # The first that fails stops the rest, with its name
        try:
            work.save(name)
        except Cancelled:
            raise
        except SwitchError as error:
            raise SwitchError(f"{name}: {error}") from error

        job.say(f"{name}: saved", view.GOOD)
        job.done_with(name)


def find_way(work, job, name):
    """Log in to a device, the shell itself is opened by the full screen."""
    job.say(f"connecting to {name}...")
    job.way = work.way_in(name)


def import_one(work, job, name, group):
    """Take what a switch has into the files."""
    job.say(f"asking {name}...")
    odd = work.import_switch(name, group)

    if work.config.switches[name].kind in ROUTERS:
        lines = import_lines(work, odd, work.import_notes)
    else:
        lines = [f"Its VLANs are in the group {group}, its ports in the files."]
        lines += work.import_notes
        lines += ["", "The switch stays as it is until you deploy these ports."] if work.import_notes else []

    # What was asked for is not of interest any more
    job.lines = []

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
    good = True

    for number, name in enumerate(names, 1):
        job.step(number, len(names))
        good = not work.take_backups([name], lambda text: job.say(text, view.BAD if ": no backup: " in text else view.PLAIN)) and good
        job.done_with(name)

    return good


def compare(work, job, old, new):
    """Show what is different between two backups, or since one."""
    if not new:
        job.say(f"asking {old.name}...")

    lines = view.compare_lines(work.compare_backups(old, new))
    job.lines = []

    for text, colour in lines:
        job.say(text, colour)


def restore(work, job, backup):
    """Give a device a backup back."""
    job.say(f"{backup.name}: asking how it is now...")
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

    # What was shown for the old name cannot be deployed any more
    job.desk.renamed(old)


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

    text = client_file(work, line)

    for row in text:
        job.say(row)

    if work.has_client_key(line):
        job.picture = qr.rows_of("\n".join(text))
    else:
        job.say("")
        job.say(NO_KEY)
