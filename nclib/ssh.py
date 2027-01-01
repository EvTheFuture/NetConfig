"""Devices that are reached over ssh, and what they have in common.

Every script is a connection of its own. Nothing is installed there.
"""

import contextlib
import os
import signal
import subprocess
import tempfile
import time

from .model import LoginError, NeedPassword, SwitchError
from .patience import patiently
from .routes import ANSWER_S, split_address

TIMEOUT_S = 60

# What ssh itself ends with when it failed, and not what ran there
SSH_FAILED = 255


def running(seconds):
    """Return how long a device runs, in words."""
    days, hours, minutes = seconds // 86400, seconds // 3600 % 24, seconds // 60 % 60
    return f"{days} d {hours} h" if days else f"{hours} h {minutes} min"


def copy_host_key(old, new, path=None):
    """Let ssh know the host key of one name under another one too.

    Else it would take any key the next time, as from a new device. PATH is
    the file with the keys. Returns False when that was not possible.
    """
    path = path or os.path.expanduser("~/.ssh/known_hosts")

    try:
        # It finds the names that are not readable in the file too
        found = [subprocess.run(["ssh-keygen", "-F", name, "-f", path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False).stdout.decode("utf-8", "replace") for name in (old, new)]
        keys = [line.split(None, 1)[1] for line in found[0].splitlines() if line and line[0] not in "#@"]

        if keys and not found[1].strip():
            with open(path, "r+", encoding="utf-8", errors="surrogateescape") as handle:
                text = handle.read()
                handle.write(("" if text.endswith("\n") else "\n") + "".join(f"{new} {key}\n" for key in keys))
    except (OSError, subprocess.TimeoutExpired):
        return False

    return True


class HostKeyError(SwitchError):
    """It answers, with another host key than before."""


class SshDevice:
    """One device. A driver has the scripts LOOK, KEEP and GIVE_UP."""

    USER = "root"
    PORT = 22

    # A key of ssh is tried before a password is asked for
    KEYS = True

    # Called while an answer is waited for, it may raise to stop that
    tick = None
    doing = ""

    # What runs a script of its input there, and the same without more rights
    PLAIN = "sh -s"
    shell = PLAIN

    # How long the device gets for a change, and waits to be reached
    settle_s = 6
    undo_s = 120

    LOOK = KEEP = GIVE_UP = ""

    def __init__(self, switch):
        self.switch = switch
        self.user = switch.options.get("user") or self.USER
        self.password = None
        self.trying = False

    # The connection

    def command(self, wait=10, terminal=False):
        """Return the command that runs a script of its input there.

        With TERMINAL it is for a user who types.
        """
        host, port = split_address(self.switch.address)

        # A new host key is taken, a changed one is refused
        options = ["StrictHostKeyChecking=accept-new", f"ConnectTimeout={wait}", "ServerAliveInterval=5", "ServerAliveCountMax=4", "LogLevel=ERROR", "ClearAllForwardings=yes"]

        if self.switch.alias:
            options += [f"HostKeyAlias={self.switch.alias}"]

        if self.switch.through:
            # What ~/.ssh/config has for the address counts, but not its way
            # there. A shared connection could be one to another device
            options += ["HostName=127.0.0.1", "ProxyJump=none", "ControlPath=none"]
            port = self.switch.through.port

        if self.password is None:
            options += ["BatchMode=yes"]
        else:
            options += ["PreferredAuthentications=password,keyboard-interactive", "PubkeyAuthentication=no", "NumberOfPasswordPrompts=1"]

        words = [os.environ.get("NETCONFIG_SSH") or "ssh", "-t" if terminal else "-T"]

        for option in options:
            words += ["-o", option]

        return words + (["-p", str(port)] if port else []) + ["-l", self.user, "--", host]

    def run(self, script, command="", timeout=TIMEOUT_S, wait=10, data=b""):
        """Run a script there and return its output as bytes.

        Without a script COMMAND gets DATA as its input.
        """
        if self.switch.through:
            self.switch.through.ensure()

        # Read as a whole first: a program in it could take the rest of it
        if script:
            script = "main() {\n" + script + "\n}\nmain </dev/null\n"

        with self.environment() as environment:
            try:
                words = [*self.command(wait), command or self.shell]
                done = patiently(lambda: subprocess.run(words, input=script.encode("utf-8") or data, capture_output=True, timeout=timeout, check=False, env=environment, start_new_session=True), timeout + 1, self.tick)
            except FileNotFoundError as error:
                raise SwitchError("ssh is not installed (apk add openssh-client)") from error
            except (TimeoutError, subprocess.TimeoutExpired) as error:
                raise SwitchError("no answer in time") from error

        if done.returncode == SSH_FAILED:
            raise self.refused(done.stderr.decode("utf-8", "replace"))

        if done.returncode:
            words = done.stderr.decode("utf-8", "replace").strip().splitlines()
            raise SwitchError(f"a script failed there: {words[-1] if words else done.returncode}")

        return done.stdout

    @contextlib.contextmanager
    def environment(self):
        """Give the environment for ssh, which has the password for it."""
        environment = dict(os.environ)

        with tempfile.TemporaryDirectory(prefix="netconfig-") as directory:
            if self.password is not None:
                # ssh asks this program for the password: it is not on a
                # command line, where others could see it
                helper = os.path.join(directory, "askpass")

                with open(os.open(helper, os.O_WRONLY | os.O_CREAT, 0o700), "w", encoding="ascii") as handle:
                    handle.write("#!/bin/sh\nprintf '%s\\n' \"$NETCONFIG_ASKPASS\"\n")

                environment.update({"SSH_ASKPASS": helper, "SSH_ASKPASS_REQUIRE": "force", "NETCONFIG_ASKPASS": self.password})

            yield environment

    def terminal(self):
        """Give the user a shell there, on the terminal of this program.

        Returns when it is over: False when ssh itself failed, which it told
        on the terminal.
        """
        # Ctrl-C is for what runs there. A function is not inherited by ssh,
        # as ignoring it would be
        before = signal.signal(signal.SIGINT, lambda *_: None)

        try:
            with self.environment() as environment:
                return subprocess.run(self.command(terminal=True), check=False, env=environment).returncode != SSH_FAILED
        except FileNotFoundError as error:
            raise SwitchError("ssh is not installed (apk add openssh-client)") from error
        finally:
            signal.signal(signal.SIGINT, before)

    def refused(self, text):
        """Return the error for what ssh said."""
        last = (text.strip().splitlines() or ["ssh ended without a word"])[-1]

        if "Permission denied" in text:
            if self.password is None:
                return NeedPassword("no ssh key fits, a password is needed")

            return LoginError(f"wrong user or password, tried as {self.user} (l changes it)")

        if "HOST IDENTIFICATION HAS CHANGED" in text or "Host key verification failed" in text:
            host, port = split_address(self.switch.address)
            name = self.switch.alias or (f"[{host}]:{port}" if port and port != self.PORT else host)
            return HostKeyError(f"the ssh host key of {self.switch.name} is another one than before. After a new installation that is right, then: ssh-keygen -R '{name}'")

        return SwitchError(f"ssh: {last}")

    def parts(self, script, timeout=TIMEOUT_S):
        """Run a script and return its output by the name of each part."""
        found = {}
        name = None

        for line in self.run(script, timeout=timeout).decode("utf-8", "replace").split("\n"):
            if line.startswith("@@nc "):
                name = line[5:]
                found[name] = []
            elif name:
                found[name].append(line)

        for name in found:
            if name.startswith("failed "):
                raise SwitchError(name[7:])

        return {name: "\n".join(lines).strip("\n") for name, lines in found.items()}

    def probe(self, wait):
        """Look if its ssh answers at all; a refused login is an answer."""
        try:
            self.run("exit 0\n", timeout=wait + ANSWER_S, wait=wait)
        except (LoginError, HostKeyError):
            pass

    def login(self, password):
        """Look if there is a way in, with a key when PASSWORD is None."""
        self.password = password
        self.run("exit 0\n", timeout=25)

    def logout(self):
        """Nothing stays open."""

    # A change that is tried

    def wait(self, seconds):
        """Wait until the changes are active and the device is reached."""
        end = time.monotonic() + seconds
        why = "no answer"

        while time.monotonic() < end:
            time.sleep(min(2, self.settle_s))

            try:
                parts = self.parts(self.LOOK, timeout=20)
            except SwitchError as error:
                why = str(error)
                continue

            reason = next((name[4:] for name in parts if name.startswith("why ")), "")

            if "undone" in parts:
                self.trying = False
                raise SwitchError(f"{reason or 'the device was not reached in time'}. It is as it was before")

            if "applied" in parts:
                return

        self.trying = False
        raise SwitchError(f"not reached after the change ({why}). The device undoes it by itself, it is as before in a minute")

    def keep(self):
        """Tell the device that the changes are good."""
        self.parts(self.KEEP)
        self.trying = False

    def give_up(self):
        """Let the device take the changes back now."""
        if self.trying:
            self.trying = False
            self.parts(self.GIVE_UP)
