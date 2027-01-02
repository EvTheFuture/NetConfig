"""The tasks in the background, as the full screen shows them.

A task that was started is followed in a box, and can be left alone from
there. The line at the bottom of every page has how far it is, and the page
with all tasks shows how each one ended.
"""

import curses
import textwrap
import time

from . import view
from .desk import LOOKING
from .model import ConfigError
from .view import text_width

# So many milliseconds until the time of a task is shown again, and until the
# files are looked at when nothing goes on
TICK_MS = 250
IDLE_MS = 1000

# A box that follows a task is this wide, so that it stays where it is
FOLLOW_WIDTH = 60

# Of these the result is always read in a box
READ = ("changes", "compare", "deploy", "files", "move", "restore")


def how_far(job):
    """Return how far a task is in words, like 3 of 12."""
    if not job.running:
        return "done" if job.state == "done" else "FAILED"

    if job.behind:
        return "waits"

    if job.question:
        return "asks"

    return f"{job.at} of {job.total}" if job.total else "runs"


def brief(job):
    """Return a task in a few words, for the line at the bottom."""
    return f"{job.title} {far_and_time(job)}"


def far_and_time(job):
    """Return how far a task is and how long it takes until now."""
    return f"({how_far(job)}, {job.seconds()} s)" if job.total or job.behind else f"({job.seconds()} s)"


def with_last(job):
    """Return the same with what it does right now."""
    return brief(job) + (f": {job.last[0]}" if job.last[0] else "")


def colour_of(job):
    """Return the colour of a task."""
    return view.WARN if job.running else view.GOOD if job.state == "done" else view.BAD


class TaskPages:
    """What the screen shows about tasks. Its desk has them."""

    # The line at the bottom

    def status(self):
        """Return the line about the tasks and its colour."""
        live = [job for job in self.desk.live if job is not self.followed]
        asks = next((job for job in live if job.question), None)

        if asks:
            return f"{asks.title}: asks for a password", view.WARN

        if len(live) > 1:
            return f"{len(live)} tasks: " + ", ".join(brief(job) for job in live), view.WARN

        if live:
            job = live[0]

            if job.kind == "refresh" and not job.behind:
                # What it asks for has the name of the switch in it
                return f"{job.last[0]} {far_and_time(job)}", view.WARN

            return with_last(job), view.WARN

        over = [job for job in self.desk.jobs if not job.running and not job.seen]

        if not over:
            return "", view.PLAIN

        bad = next((job for job in reversed(over) if job.state == "failed"), None)
        job = bad or over[-1]
        words = f"{how_far(job)}: {job.title}"
        return words + (f", and {len(over) - 1} more over" if len(over) > 1 else ""), colour_of(job)

    def draw_status(self):
        """Draw that line above the keys, where no box is over it."""
        rows, columns = self.window.getmaxyx()
        row = rows - 3

        if self.covered[0] <= row < self.covered[1]:
            return

        place = self.window.getyx()
        text, colour = self.status()
        hint = "" if self.listed else ", v shows it"

        try:
            # What was there before can be longer
            self.window.hline(row, 1, " ", columns - 2)

            if text:
                self.put(row, 2, f"{text[:max(0, columns - 4 - len(hint))]}{hint}", self.colours[colour] | (curses.A_REVERSE if colour == view.BAD else 0))

            # The cursor of a text that is typed stays where it was
            self.window.move(*place)
        except curses.error:
            # The terminal got smaller while it was drawn
            pass

    # Looking after them while the user is on a page

    def fresh(self):
        """Take in what the tasks and others changed; tell if there is any."""
        with self.desk.lock:
            changed = self.work.sync()
            changed = changed or self.desk.news != self.news
            self.news = self.desk.news

        return changed

    def meanwhile(self):
        """Look after the tasks; tell whether the page has to be drawn again."""
        if self.answer_tasks():
            return True

        if not self.fresh():
            return False

        # What was said last stays there, unless there is something newer
        self.note = self.noted

        if self.work.config.broken:
            self.note_trouble(self.work.config.broken)

        for job in self.desk.jobs:
            # How a switch answered is seen in its row
            if job.kind == "refresh" and not job.running and not job.seen:
                job.seen = True

                if job.state == "failed":
                    self.note_end(job)

        return True

    def answer_tasks(self):
        """Ask the user what tasks want to know; tell whether there was any."""
        waiting, self.waiting = self.waiting, False

        try:
            job = next((job for job in self.desk.live if job.question), None)

            if job:
                # What was typed before is no password
                self.flush()
                self.answer_task(job)
        finally:
            self.waiting = waiting

        return bool(job)

    def answer_task(self, job):
        """Ask what one task wants to know."""
        question = job.question

        if question:
            self.desk.answer(job.number, self.ask(*question))

    @staticmethod
    def flush():
        """Forget the keys that nobody read yet."""
        curses.flushinp()

    # One task

    def open_task(self, job, back=True):
        """Follow a task in a box until it is over, then show its result.

        With BACK it can be left alone, and goes on in the background. Tells
        whether it is over, and all is well.
        """
        if job.running:
            self.followed = job

            try:
                if not self.follow(job, back):
                    return False
            finally:
                self.followed = None

            # What was pressed meanwhile is not for the next box
            self.flush()

        self.fresh()
        self.show_task(job)
        return job.state == "done"

    def follow(self, job, back):
        """Show how far a task is; return False when it is left alone."""
        while job.running:
            if job.question:
                self.answer_task(job)
                continue

            stops = job.stops
            far = f", {how_far(job)}" if job.total and not job.behind else ""
            keys = (["Esc stops it"] if stops else []) + (["b goes on in the background" if stops else "b or Esc: goes on in the background"] if back else [])
            room = max(1, self.window.getmaxyx()[0] - 7)
            lines = [(text or "", colour) for text, colour in self.whole(list(job.lines))[-room:]]
            lines.append((f"{job.seconds()} s".ljust(FOLLOW_WIDTH), view.PLAIN))
            self.box(f"{job.title}{far}", ", ".join(keys) or "Please wait", lines)
            key = self.follow_key()

            if key == "esc" and stops:
                try:
                    self.desk.stop(job.number)
                except ConfigError:
                    # It went on to something that cannot be stopped
                    pass
            elif key in ("b", "esc") and back:
                return False

        return True

    def show_task(self, job, box=False):
        """Show how a task ended: a single line below the list, more in a box.

        An error is always in a box. With BOX it is one in any case.
        """
        job.seen = True
        lines = [line for line in job.lines if not line[0].endswith("...")]
        failed = job.state == "failed"

        if job.kind == "changes" and job.steps:
            self.show_changes(job)
            return

        if job.kind == "files" and job.whole:
            self.show_files(job)
            return

        if job.kind in ("refresh", "login", "shell") and not box:
            self.note = ""

            if failed:
                self.tell_end(job)

            return

        # A look that did not work has no more than the reason
        alone = len([line for line in lines if line[0]]) < 2

        if not box and alone and (job.kind not in READ or job.kind in LOOKING and failed):
            self.tell_end(job)
            return

        bad = failed and any(colour == view.BAD for _, colour in lines)
        self.show(f"{job.title}: {'stopped' if failed else 'done'}", self.whole(lines or [("nothing to tell", view.PLAIN)]), bad=bad)

    @staticmethod
    def is_error(job):
        """Tell whether a task ended with an error, and not because of the user."""
        return job.state == "failed" and job.last[1] == view.BAD

    def note_end(self, job):
        """Show the last line of a task below the list."""
        if self.is_error(job):
            self.note_trouble(job.last[0])
        else:
            self.note = job.last[0]

    def tell_end(self, job):
        """The same, with a box for an error."""
        if self.is_error(job):
            self.tell_trouble(job.last[0], f"{job.title}: stopped")
        else:
            self.note = job.last[0]

    def show_changes(self, job):
        """Show what would change, and do it on a yes."""
        lines = self.whole(job.lines)

        with_files = [name for name in job.steps if name in self.work.config.switches and self.work.has_files(name)]
        more = ", ".join(["f the files"] * bool(with_files) + ["i ignore some of it"] * bool(job.ignorable))

        if not job.ready or not job.offer:
            answer = self.show("What would change", lines, answers=more, leave="back")
        else:
            answer = self.show("Deploy these changes?", lines, answers=", ".join(["d deploy", "S deploy and save on the device", *([more] if more else [])]))

        if answer == "f":
            self.open_task(self.desk.files(with_files))
            self.show_changes(job)
        elif answer == "i":
            if self.ignore_some(job.ignorable):
                self.changes(list(job.steps), job.offer)
            else:
                self.show_changes(job)
        elif answer:
            self.open_task(self.desk.deploy(job.number, answer == "S"))

    def show_files(self, job):
        """Show the files that would be written, or what is different in them."""
        whole = False

        while True:
            # A tab would break the frame of the box
            lines = [(text.expandtabs(), colour) for text, colour in (job.whole if whole else job.lines)]
            answer = self.show("The new files" if whole else "What changes in the files", self.whole(lines), answers="f only what is different" if whole else "f the whole files", leave="back")

            if not answer:
                return

            whole = not whole

    def whole(self, lines):
        """Return lines cut into more of them, where they are too long."""
        width = max(20, self.window.getmaxyx()[1] - 8)
        return [(part, colour) for text, colour in lines for part in ([text] if text_width(text) <= width else textwrap.wrap(text, width, subsequent_indent="  "))]

    # All of them

    def tasks(self):
        """The page with all tasks since the start, the newest first."""
        self.listed = True

        try:
            self.list_tasks()
        finally:
            self.listed = False

    def list_tasks(self):
        """Show them until Esc."""
        chosen = 0
        number = None
        backdrop = self.backdrop

        while True:
            jobs = list(reversed(self.desk.jobs))

            # The row stays on its task when new ones come
            chosen = next((index for index, job in enumerate(jobs) if job.number == number), chosen)
            chosen = max(0, min(chosen, len(jobs) - 1))

            for job in jobs:
                job.seen = job.seen or not job.running

            rows = [("task", job.number, f"{how_far(job):<9} {time.strftime('%H:%M:%S', time.localtime(job.started))} {job.seconds():>5} s  {job.title}", colour_of(job), job.last[0]) for job in jobs]
            live = len(self.desk.live)
            self.note = self.note or ("" if rows else "nothing was done yet")
            self.list_page(f"Tasks: {live} going on" if live else "Tasks", "Enter open, x stop, Esc back", f"{'STATE':<9} {'STARTED':<8} {'TOOK':>7}  TASK", rows, chosen, None)
            self.note = ""
            key = self.page_key(live=True)
            place = self.move(key, chosen, len(rows)) if rows else None

            if place is not None:
                chosen = place
            elif key in ("esc", "left", "q", "v"):
                self.backdrop = backdrop
                return
            elif rows and key == "enter":
                job = jobs[chosen]

                if job.running:
                    self.guard(self.open_task, job)
                else:
                    self.guard(self.show_task, job, True)
            elif rows and key in ("x", "delete"):
                self.guard(self.desk.stop, jobs[chosen].number)

            number = jobs[chosen].number if jobs else None

    def stop_asking(self):
        """Stop the tasks that only ask switches how they are configured."""
        for job in self.desk.live:
            if job.kind == "refresh" and job.stops:
                self.desk.stop(job.number)

    def may_quit(self):
        """Tell whether the program can end now.

        A change at a switch has to come to its end first.
        """
        if not self.changing():
            return True

        titles = ", ".join(job.title for job in self.changing())

        if self.choose("Not over yet", ["Stay here", "Quit as soon as that is over"], notes=self.notes(titles)) != 1:
            return False

        waited = self.changing()

        while self.changing():
            if self.answer_tasks():
                continue

            lines = [(with_last(job).ljust(FOLLOW_WIDTH), view.PLAIN) for job in self.changing()]
            self.box("Quits when this is over", "Esc stays here", lines)

            if self.follow_key() == "esc":
                return False

        bad = next((job for job in waited if job.state == "failed"), None)

        if bad:
            # Nobody would see it otherwise
            self.fresh()
            self.show_task(bad, True)

        return not bad

    def notes(self, text):
        """Return a text as lines for under a list."""
        return textwrap.wrap(text, max(20, self.window.getmaxyx()[1] - 12))

    def changing(self):
        """Return the tasks that do more than look."""
        return [job for job in self.desk.live if job.kind not in LOOKING]
