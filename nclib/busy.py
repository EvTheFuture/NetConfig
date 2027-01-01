"""A box for what the full screen has to wait for.

Most of what takes its time is a task of the Desk, and can go on in the
background. Some things cannot: the next question needs their result. They run
in a thread, so that a box can show what goes on and for how long.
"""

import curses
import threading
import time

from . import view
from .model import Cancelled, Stopped
from .task_pages import FOLLOW_WIDTH

# What is done within so many seconds needs no box, it would only flicker
SOON_S = 0.2


class Doing:
    """Something that the screen waits for."""

    def __init__(self, text, what, args):
        self.lines = [text]
        self.started = time.monotonic()
        self.changed = threading.Condition()

        # What is asked right now, as (title, text), and the answer
        self.question = None
        self.answer = None

        # Whether it is over, and whether nobody waits for it any more
        self.over = False
        self.left = False
        self.result = None
        self.error = None
        self.thread = threading.Thread(target=self.run, args=(what, args), daemon=True)

    def run(self, what, args):
        """Do it, and keep what came out."""
        try:
            self.result = what(*args)
        except BaseException as error:  # pylint: disable=broad-except
            self.error = error

        with self.changed:
            self.over = True
            self.changed.notify_all()

    def say(self, text):
        """Show another line in the box."""
        self.lines = [*self.lines, text]

    def check(self):
        """End here when nobody waits for it any more."""
        if self.left:
            raise Cancelled()

    def ask(self, title, text):
        """Let the screen ask for a password; return it, None for none."""
        with self.changed:
            self.question, self.answer = (title, text), None
            self.changed.notify_all()
            self.changed.wait_for(lambda: self.left or not self.question)
            answer, self.question, self.answer = self.answer, None, None

        return answer

    def reply(self, answer):
        """Give it the password that it asked for."""
        with self.changed:
            self.question, self.answer = None, answer
            self.changed.notify_all()

    def wait(self, seconds):
        """Wait until it is over or asks something, but not for longer."""
        with self.changed:
            self.changed.wait_for(lambda: self.over or self.question, seconds)

    def leave(self, wait):
        """Ask nothing from now on; with WAIT it comes to its end first."""
        with self.changed:
            self.left = True
            self.changed.notify_all()

        if wait:
            self.thread.join()


class BusyBox:
    """What the screen shows while it has to wait."""

    # What it waits for now
    doing = None

    def busy(self, title, text, what, *args, stops=False):
        """Return WHAT(*args), with a box that has TEXT until it is done.

        With STOPS Esc ends the waiting. That is only for what changes
        nothing, as it may still go on for a while and nobody looks at it.
        """
        self.redraw()
        page = self.backdrop
        self.backdrop = self.still()
        doing = self.doing = Doing(text, what, args)

        # Only now, as it can have a question at once
        doing.thread.start()

        try:
            self.wait_for(doing, title, stops)
        finally:
            # Also when Ctrl-C was pressed: nothing is left half done
            try:
                doing.leave(wait=not stops)
            finally:
                self.doing = None
                self.backdrop = page

        if doing.error:
            raise doing.error

        return doing.result

    def wait_for(self, doing, title, stops):
        """Show the box until it is over, and ask what it wants to know."""
        patience = SOON_S

        while True:
            doing.wait(patience)

            if doing.over:
                break

            if doing.question:
                doing.reply(self.ask(*doing.question))
                patience = SOON_S
                continue

            # It can wait for a task that has a question
            if self.answer_tasks():
                continue

            patience = 0
            lines = self.whole([(line, view.PLAIN) for line in doing.lines])
            lines.append((f"{int(time.monotonic() - doing.started)} s".ljust(FOLLOW_WIDTH), view.PLAIN))
            self.box(title, "Esc stops it" if stops else "Please wait", lines)

            if self.follow_key() == "esc" and stops:
                raise Stopped()

        if not patience:
            # What was pressed meanwhile is not for the next box
            self.flush()

    def still(self):
        """Return what draws the page as it is right now.

        The page itself cannot be drawn meanwhile: what it shows may be
        changing.
        """
        picture = curses.newwin(*self.window.getmaxyx(), 0, 0)
        self.window.overwrite(picture)

        def draw():
            self.window.erase()
            picture.overwrite(self.window)

        return draw

    def is_doing(self):
        """Tell whether this is called by what the screen waits for."""
        return self.doing is not None and threading.current_thread() is self.doing.thread

    def unlock(self):
        """Open the saved logins, when that was not done yet."""
        self.busy("Saved logins", "opening the saved logins...", self.work.unlock)
