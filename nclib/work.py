"""What is done at the switches: ask, import, apply."""

import contextlib
import dataclasses
import fcntl
import ipaddress
import json
import os
import re
import time

from . import uci
from .backups import KEEP, Backups, Locked, compare, file_name
from .config import GroupVlan, Port, group_name, locked, number_list, parse_use, split_unique, stamp_of, state_dir, write_private
from .drivers import driver_of, label_of, port_of, user_of
from .imports import Import, new_client
from .lines import KINDS, NAMES, ORDERED, ROUTERS, Line, can_ignore
from .logins import FILE, MIN_MASTER, Logins, WrongMaster
from .model import TAGGED, UNTAGGED, Cancelled, ConfigError, LoginError, LoginUnclear, NeedPassword, NoMaster, State, Stopped, SwitchError
from .plan import make_plan
from .router import LOCKED, tunnel_interface, vias, vlan_of
from .routes import Tunnel
from .ssh import copy_host_key

# The title of every question for the master password
MASTER = "Master password of netconfig"

# So many seconds to wait for another netconfig that is busy with a switch
BUSY_S = 20

# So many for the logout of a switch that just failed to answer
GOODBYE_S = 2


class Work:
    """The switches of a configuration and what they last said."""

    # How often a device is asked after its restart, and the seconds between
    tries = 10
    retry_s = 10

    def __init__(self, config, ask):
        """ASK gets a title and a question, and returns a password or nothing."""
        self.config = config
        self.ask = ask
        self.logins = Logins(config.path(FILE))
        self.backups = Backups(os.path.join(state_dir(), "backup"), self.logins)

        # What was typed, by switch and user: a password is never tried on
        # another switch than the one it was typed for
        self.passwords = {}

        # Passwords of WiFi and keys of phones, when they are not saved
        self.secrets = {}

        # The switches that did not take their saved password
        self.refused = set()
        self.states = {}
        self.asked = {}
        self.failed = {}
        self.imported = []

        # What the last import did not take as it is on the switch
        self.import_notes = []

        # Which route to take: auto for the first that answers, or its name
        self.route = "auto"

        # Gets a line when a route does not answer, or another one is taken
        self.tell = lambda text: None

        # Called with the name of a switch and what it is asked for, while it
        # is read; it may raise Cancelled. None is to just wait
        self.patience = None
        self.reading = False

        # Called while another task asks for the master password. The one that
        # talks to the user has to let that task ask
        self.meanwhile = lambda: None

        # The route that worked last, by switch
        self.taken = {}

        # The files of the cache as they were last read or written
        self.seen = {}
        self.load_cache()

    @property
    def without_saved(self):
        """Whether the user wants to go on without saving any logins."""
        return self.logins.skipped

    @without_saved.setter
    def without_saved(self, skipped):
        self.logins.skipped = skipped

    def sync(self):
        """Take in what another netconfig or an editor changed; tell if so.

        Not in the middle of something that began with the older files.
        """
        changed = self.config.sync()
        self.logins.sync()

        for name in self.config.switches:
            if stamp_of(self.cache_path(name)) not in (None, self.seen.get(name)):
                changed = True
                self.failed.pop(name, None)

        if changed:
            self.load_cache()

        return changed

    def cache_path(self, name):
        """Return the file with what a switch last said."""
        return os.path.join(state_dir(), "cache", name + ".json")

    def load_cache(self):
        """Read what the switches said the last time."""
        for name in self.config.switches:
            stamp = stamp_of(self.cache_path(name))

            # What was asked from here knows more than its file: that has no
            # passwords in it
            if stamp is None or stamp == self.seen.get(name):
                continue

            self.seen[name] = stamp

            try:
                with open(self.cache_path(name), encoding="utf-8") as handle:
                    self.states[name] = State.from_json(json.load(handle))

                self.asked[name] = os.path.getmtime(self.cache_path(name))
            except (OSError, KeyError, TypeError, ValueError):
                continue

        self.load_routes()

    def load_routes(self):
        """Read which route worked last for each switch."""
        try:
            with open(self.routes_path(), encoding="utf-8") as handle:
                self.taken = {str(name): str(route) for name, route in json.load(handle).items()}
        except (OSError, AttributeError, ValueError):
            pass

    @staticmethod
    def routes_path():
        """Return the file with the route that worked last for each switch."""
        return os.path.join(state_dir(), "routes.json")

    def other_way(self, name):
        """Return the route a switch was last reached by, not the usual one."""
        return next((route for route in self.config.switches[name].routes[1:] if route.name == self.taken.get(name)), None)

    def reach(self, name, terminal=False):
        """Find a way to a switch, and return its driver before the login.

        With TERMINAL it is for a shell of the user only, which needs no more
        rights there than the user has.

        With more than one route the first that answers is taken: the one that
        worked last, then the others in the order of the line.
        """
        switch = self.config.switches[name]
        routes = switch.routes
        order = [route for route in routes if self.route in ("auto", route.name)]
        failed = []

        if not order:
            raise SwitchError(f"{name} has no route {self.route} (its routes: {' '.join(route.name for route in routes)})")

        order.sort(key=lambda route: route.name != self.taken.get(name))

        for route in order:
            tunnel = Tunnel(route, port_of(switch)) if route.via else None

            # If the setup uses a jump host or more than one address, we need a
            # name for the host key: the same address can be another device
            alias = name if tunnel or len(routes) > 1 else ""
            there = dataclasses.replace(switch, address=route.address, through=tunnel, alias=alias)

            try:
                if tunnel:
                    tunnel.open()

                driver = driver_of(switch)(there)
                driver.through = tunnel

                if terminal:
                    driver.shell = driver.PLAIN

                # Only reading can be stopped at any place
                if self.reading and self.patience:
                    driver.tick = lambda driver=driver: self.patience(name, getattr(driver, "doing", ""))

                if len(order) > 1:
                    driver.probe(route.wait)
            except Cancelled:
                self.close(tunnel)
                raise
            except SwitchError as error:
                why = (tunnel.why() if tunnel else "") or str(error)
                failed.append(f"{route.text}: {why}")
                self.close(tunnel)

                if len(order) > 1:
                    self.tell(f"{name}: {route.text} does not answer ({why})")

                continue
            except BaseException:
                self.close(tunnel)
                raise

            if route.name != "primary":
                self.tell(f"{name}: taking the alternative, {route.text}")

            if len(routes) > 1:
                self.remember_route(name, route)

            return driver

        if len(failed) == 1:
            raise SwitchError(failed[0])

        many = "neither route" if len(failed) == 2 else f"none of the {len(failed)} routes"
        raise SwitchError(f"{many} answered: {'; '.join(failed)}")

    def remember_route(self, name, route):
        """Keep which route worked, it is tried first the next time."""
        if self.taken.get(name) != route.name:
            with locked("routes"):
                self.load_routes()
                self.taken[name] = route.name
                write_private(self.routes_path(), json.dumps(self.taken, indent=1))

    @staticmethod
    def close(tunnel):
        """Close the way through jump hosts, when there is one."""
        if tunnel:
            tunnel.close()

    def hold(self, name):
        """Keep other netconfigs away from a switch until the file is closed.

        Two of them would undo or log out each other.
        """
        path = os.path.join(state_dir(), "locks", "switch-" + name)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        handle = open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "wb")
        until = time.monotonic() + BUSY_S
        told = False

        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return handle
            except BlockingIOError as error:
                if time.monotonic() >= until:
                    handle.close()
                    raise SwitchError(f"another netconfig is busy with {name} right now, try again when it is done") from error

            if not told:
                self.tell(f"{name}: waiting, another netconfig is busy with it")
                told = True

            time.sleep(0.2)

    def connect(self, name):
        """Log in to a switch and return its driver. No other one can then."""
        held = self.hold(name)

        try:
            driver = self.enter(name)
        except BaseException:
            held.close()
            raise

        driver.held = held
        return driver

    def check_terminal(self, name):
        """Refuse a device that has no shell."""
        switch = self.config.switches[name]

        if not hasattr(driver_of(switch), "terminal"):
            raise ConfigError(f"{name} has no shell, netconfig reaches it by its web page only ({label_of(switch.kind)})")

    def way_in(self, name):
        """Return a driver whose terminal() gives the user a shell.

        Nobody else is kept away from the device for it. Whoever takes the
        driver closes its way with leave().
        """
        self.check_terminal(name)
        self.reading = True

        try:
            return self.enter(name, True)
        finally:
            self.reading = False

    def enter(self, name, terminal=False):
        """Reach a switch and log in to it, TERMINAL is that of reach()."""
        driver = self.reach(name, terminal)

        try:
            self.log_in(name, driver)
        except (Cancelled, LoginError):
            self.close(driver.through)
            raise
        except SwitchError as error:
            # The jump host knows better why nothing came back
            why = driver.through.why() if driver.through else ""
            self.close(driver.through)

            if why:
                raise SwitchError(why) from error

            raise
        except BaseException:
            self.close(driver.through)
            raise

        return driver

    def log_in(self, name, driver):
        """Log in with a key, or a saved or typed password."""
        user = user_of(self.config.switches[name])

        # With a key of ssh nobody has to type anything
        if getattr(driver, "KEYS", False):
            try:
                driver.login(None)
                return
            except NeedPassword:
                pass

        self.unlock()
        saved = None if name in self.refused else self.logins.get(name, user)
        login = (name, user)

        if saved is None and login not in self.passwords:
            hint = "" if self.logins.usable else " (install py3-cryptography to save it)"
            whose = "" if getattr(driver, "NO_USER", False) else f" for the user {user}"
            typed = self.ask(f"Login of {name}", f"{name}: password{whose}{hint}")

            if not typed:
                raise Cancelled()

            self.passwords[login] = typed

        password = self.passwords[login] if saved is None else saved

        try:
            driver.login(password)
        except LoginUnclear:
            # A saved password stays, it worked before
            self.passwords.pop(login, None)
            raise
        except LoginError:
            # Asked again the next time, instead of a lock out by retries
            if saved is None:
                del self.passwords[login]
            else:
                self.refused.add(name)

            raise

        if self.logins.is_open:
            try:
                self.logins.put(name, user, password)
                self.refused.discard(name)
            except ConfigError as error:
                self.leave(driver)
                raise SwitchError(str(error)) from error

    def new_login(self, name, user):
        """Use another user on a switch, and ask for the password again."""
        switch = self.config.switches[name]
        self.config.put_switch(name, switch.address, dict(switch.options, user=user))
        self.passwords.pop((name, user), None)
        self.refused.add(name)

    def secret(self, name):
        """Return a saved password by its name.

        None is for none, LOCKED for when nobody can know it yet.
        """
        if name in self.secrets:
            return self.secrets[name]

        if self.logins.is_open:
            return self.logins.secret(name)

        return LOCKED if self.logins.exists and self.logins.usable else None

    def put_secret(self, name, value):
        """Save a password, or keep it in memory when nothing is saved."""
        self.unlock()

        if self.logins.is_open:
            self.logins.put_secret(name, value)
            self.secrets.pop(name, None)
        else:
            self.secrets[name] = value

    def sort_rule(self, name, found, key):
        """Put a rule that was taken alone where it is on the device."""
        line = next((line for line in found.lines if line.key == key), None)

        if not line or line.kind not in ORDERED:
            return

        # Those of its groups come after its own
        lines = [one for one in self.config.of_kind(line.kind, name) if not one.group]
        labels = found.labels(line.kind)
        place = next((index for index, one in enumerate(lines) if one.key == key), 0)

        while place > 0 and lines[place - 1].label in labels and labels.index(lines[place - 1].label) > labels.index(line.label):
            self.config.swap(lines[place - 1], lines[place])
            lines[place - 1:place + 1] = [lines[place], lines[place - 1]]
            place -= 1

    def rename_secret(self, kind, old, new):
        """Take the password of a line along to its new name."""
        front = {"ssid": "wifi", "tunnel": "wg"}.get(kind)

        if front:
            try:
                self.unlock()
            except NoMaster as error:
                raise ConfigError(f"{old} is {new} now, but without the master password its saved password did not go along: set it again") from error

            value = self.secret(f"{front}:{old}")

            if isinstance(value, str):
                self.put_secret(f"{front}:{new}", value)
                self.put_secret(f"{front}:{old}", None)

    def unlock_for(self, names):
        """Open the saved passwords when a device needs one of them."""
        if self.logins.exists and any(line["security"].startswith("wpa") for name in names for line in self.config.of_kind("ssid", name)):
            self.unlock()

    def unlock(self):
        """Ask for the master password, once, when it is needed.

        When nothing is saved yet the program can go on without one. Saved
        logins have to be opened, or what needs them ends here with NoMaster.
        Of several tasks only one asks, the answer is for all of them.
        """
        before = self.logins.unanswered

        while not self.logins.asking.acquire(timeout=0.2):
            self.meanwhile()

        try:
            # Another task asked while this one waited, and got no answer
            if self.logins.unanswered != before and self.logins.exists and not self.logins.is_open:
                raise NoMaster()

            self.ask_master()
        finally:
            self.logins.asking.release()

    def ask_master(self):
        """Do that, when no other task did it meanwhile."""
        if self.logins.is_open or not self.logins.usable:
            return

        if not self.logins.exists:
            if self.without_saved:
                return

            master = self.new_master("Choose a master password for the saved logins and backups (empty: do without)")

            if master:
                self.logins.create(master)
            else:
                self.without_saved = True

            return

        question = "Master password (empty: stop)"

        while not self.logins.is_open:
            master = self.ask(MASTER, question)

            # Never on to the passwords of the switches: they are saved, and
            # backups would be written without encryption
            if not master:
                self.logins.unanswered += 1
                raise NoMaster()

            try:
                self.logins.open(master)
            except WrongMaster:
                question = "Wrong master password, try again (empty: stop)"

    def new_master(self, question):
        """Ask for a new master password twice; return None for none."""
        first = question

        while True:
            master = self.ask(MASTER, first)

            if not master:
                return None

            if len(master) < MIN_MASTER:
                first = f"Too short, {MIN_MASTER} characters at least. Master password (empty: stop)"
            elif self.ask(MASTER, "The same master password again") == master:
                return master
            else:
                first = "Not the same. Master password (empty: stop)"

    def open_logins(self):
        """Open the saved logins, for a command that is about them."""
        if not self.logins.usable:
            raise ConfigError("saved logins need a package: apk add py3-cryptography")

        if not self.logins.exists:
            raise ConfigError("no logins are saved")

        self.unlock()

    def rename(self, old, new, say):
        """Give a switch another name here, with all that is kept of it.

        All of it or nothing. The switch itself is not asked, and keeps the
        name that it has.
        """
        wrong = self.config.wrong_switch_name(old, new)

        if wrong:
            raise ConfigError(wrong)

        if new == old:
            return

        # Those would get mixed up, and the oldest of both be deleted
        if self.backups.files_of(new):
            raise ConfigError(f"there are backups of an earlier {new}: delete them first, or take another name")

        self.logins.sync()

        if self.logins.exists:
            try:
                self.open_logins()
            except Cancelled as error:
                raise ConfigError(f"{old} is NOT renamed: its saved login has to go along, and that needs the master password") from error

        held = self.hold(old)
        undo = []

        try:
            self.move_kept(old, new, undo)

            # The last one, everything else is of no use without it
            self.config.rename_switch(old, new)
        except BaseException as error:
            for back in reversed(undo):
                # One that fails does not keep the others from going back
                with contextlib.suppress(ConfigError, OSError):
                    back()

            if isinstance(error, OSError):
                raise ConfigError(f"{old} is NOT renamed: {error}") from error

            raise
        finally:
            held.close()

        self.rename_known(old, new)
        switch = self.config.switches[new]

        # Only then ssh knows it by its name, see reach
        if switch.kind in ROUTERS and (switch.options.get("via") or len(switch.routes) > 1) and not copy_host_key(old, new):
            say(f"ssh takes the host key of {new} as that of a new device the next time, it could not be copied")

        say(f"{old} is {new} now")

    def move_kept(self, old, new, undo):
        """Move the files about a switch; UNDO gets what takes each step back."""
        kept = [(self.cache_path(old), self.cache_path(new)), (self.record_path(old), self.record_path(new))]
        kept += [(os.path.join(state_dir(), "pages", old + end), os.path.join(state_dir(), "pages", new + end)) for end in (".txt", "-times.txt")]
        kept += [(os.path.join(self.backups.directory, file), os.path.join(self.backups.directory, new + file[len(old):])) for file in self.backups.files_of(old)]

        for source, target in kept:
            # What is there is of a switch that is not in the files any more
            if os.path.exists(target):
                os.unlink(target)

            if os.path.exists(source):
                os.rename(source, target)
                undo.append(lambda source=source, target=target: os.rename(target, source))

        self.move_route(old, new)
        undo.append(lambda: self.move_route(new, old))

        if self.logins.is_open:
            # Also without one: that of an earlier switch must not be tried
            former = self.logins.change({old: None, new: self.logins.entries.get(old)})
            undo.append(lambda: self.logins.change(former))

    def move_route(self, old, new):
        """Take the route that worked last along to another name."""
        with locked("routes"):
            self.load_routes()
            before = dict(self.taken)
            route = self.taken.pop(old, None)
            self.taken.pop(new, None)

            if route:
                self.taken[new] = route

            if self.taken != before:
                write_private(self.routes_path(), json.dumps(self.taken, indent=1))

    def rename_known(self, old, new):
        """Take along what is only in memory."""
        for known in (self.states, self.asked, self.failed, self.seen):
            known.pop(new, None)

            if old in known:
                known[new] = known.pop(old)

        self.passwords = {(new if name == old else name, user): word for (name, user), word in self.passwords.items() if name != new}
        self.refused = {new if name == old else name for name in self.refused if name != new}

    def forget(self, names):
        """Forget the passwords of switches; return those that had one saved."""
        found = []

        if self.logins.exists:
            self.open_logins()
            found = self.logins.forget(names)

        self.passwords = {login: word for login, word in self.passwords.items() if login[0] not in names}
        self.refused -= set(names)
        return found

    def clear_master(self):
        """Forget the master password and every login that it opens.

        It is not asked for, so this is the way out when it is forgotten. The
        backups stay, and still open with it.
        """
        self.logins.clear()
        self.passwords = {}
        self.refused = set()
        self.without_saved = not self.logins.usable

    def change_master(self):
        """Encrypt the saved logins and the backups with a new master password.

        Returns the backups that still have the old one.
        """
        self.open_logins()
        master = self.new_master("The new master password (empty: keep the old one)")

        if not master:
            raise Cancelled()

        old = self.logins.key, self.logins.salt
        self.logins.create(master)
        return self.backups.renew(*old)

    def keep(self, name, state):
        """Remember what a switch said, on the disk too."""
        self.states[name] = state
        self.asked[name] = time.time()
        self.failed.pop(name, None)
        write_private(self.cache_path(name), json.dumps(state.to_json(), indent=1))
        self.seen[name] = stamp_of(self.cache_path(name))

        # Nothing was known before, so a later change is seen at least
        if not self.record(name):
            self.put_record(name, state, False)

    def record_path(self, name):
        """Return the file with the settings a switch was last saved with."""
        return os.path.join(state_dir(), "saved", name + ".json")

    def record(self, name):
        """Return what a switch was last saved with, None when not known."""
        try:
            with open(self.record_path(name), encoding="utf-8") as handle:
                record = json.load(handle)

            # Another address is likely to be another switch
            return record if record["address"] == self.config.switches[name].address else None
        except (OSError, KeyError, TypeError, ValueError):
            return None

    def put_record(self, name, state, saved):
        """Remember settings: SAVED tells if they were saved from here."""
        if state.settings:
            record = {"address": self.config.switches[name].address, "saved": saved, "settings": state.settings}
            write_private(self.record_path(name), json.dumps(record, indent=1))

    def saved(self, name):
        """Tell whether a switch saved what it runs, and what is different.

        Most switches do not tell it, so it is compared with what they were
        last saved with from here. None is for not known.
        """
        state = self.states.get(name)

        # An OpenWrt device tells it itself
        if state and state.saved is not None:
            return state.saved, state.unsaved

        record = self.record(name)

        if not state or not state.settings or not record:
            return None, []

        differ = self.differs(state, record)

        if differ:
            return False, differ

        return (True if record["saved"] else None), []

    @staticmethod
    def differs(state, record):
        """Return what a switch runs that is not in a record."""
        # JSON has text keys only
        now = json.loads(json.dumps(state.settings))
        return [key for key, value in now.items() if key in record["settings"] and record["settings"][key] != value]

    def save(self, name):
        """Save on the switch what it runs now."""
        driver = None

        try:
            driver = self.connect(name)
            state = driver.read()
            driver.save()
            self.keep_saved(name, state)
        except SwitchError as error:
            self.failed[name] = str(error)
            raise
        finally:
            self.leave(driver)

    def keep_saved(self, name, state):
        """Remember that a switch saved what it runs."""
        if state.saved is not None:
            state.saved, state.unsaved = True, []

        self.keep(name, state)
        self.put_record(name, state, True)

    def refresh(self, name):
        """Ask one switch how it is configured."""
        driver = None
        self.reading = True

        try:
            driver = self.connect(name)
            state = driver.read()
            self.keep(name, state)
            return state
        except SwitchError as error:
            self.failed[name] = str(error)

            if driver:
                driver.tick = None
                driver.limit_s = GOODBYE_S

            raise
        finally:
            self.reading = False
            self.leave(driver)

    def leave(self, driver):
        """Log out. A switch that is gone ends the session by itself."""
        if driver:
            try:
                driver.logout()
            except SwitchError:
                pass
            finally:
                self.close(driver.through)

                if getattr(driver, "held", None):
                    driver.held.close()

    def plan(self, name, state=None):
        """Return the plan of a switch from what it last said."""
        switch = self.config.switches[name]
        driver = driver_of(switch)
        state = state or self.states[name]

        if hasattr(driver, "make_plan"):
            plan = driver.make_plan(switch, self.config, state, {**self.states, name: state}, self.secret)
        else:
            plan = make_plan(switch, self.config, state, driver.MAX_VLANS)

        for vid, vlan in self.config.vlans_of(switch).items():
            wrong = driver.check_name(vlan.name)

            if wrong:
                plan.errors.append(f"VLAN {vid}: {wrong}")

        return plan

    def apply(self, name, expected, say, save=False):
        """Make the changes the user agreed to and check them.

        With SAVE they are saved on the switch when all is as it should be.

        EXPECTED is the texts of the steps that were shown. When the switch
        is not as it was then, nothing is changed.
        """
        driver = None

        try:
            driver = self.connect(name)
            self.unlock_for([name])
            state = driver.read()
            plan = self.plan(name, state)

            # When it stops halfway, the changes are seen as not saved
            if not self.record(name):
                self.put_record(name, state, False)

            if plan.errors:
                raise SwitchError(plan.errors[0])

            if [step.text for step in plan.steps] != expected:
                self.keep(name, state)
                raise SwitchError("the device or the files changed since the changes were shown: nothing was done, look at them again")

            if not plan.steps:
                say(f"{name}: nothing to change")
                return

            self.backup(name, driver, state, say, "before a deploy")
            at_once = getattr(driver, "AT_ONCE", False)
            state = (self.deploy if at_once else self.step_by_step)(name, driver, plan, say)
            self.keep(name, state)

            if save:
                driver.save()
                self.keep_saved(name, state)
                say(f"{name}: checked and saved")
            else:
                say(f"{name}: checked, NOT saved on the device (S saves)")

            self.forget_removed(name)
        except SwitchError as error:
            self.failed[name] = str(error)
            raise
        finally:
            self.leave(driver)

    def places(self, line):
        """Return the devices that a line of the files is about."""
        return [name for name, switch in self.config.switches.items() if switch.kind in ROUTERS and any(one.key == line.key for one in self.config.of_kind(line.kind, name))]

    def ignore(self, name, line, wanted):
        """Leave an interface or a tunnel of a device alone, or no more.

        LINE may be one that only the device has.
        """
        if not can_ignore(name, line):
            raise ConfigError(f"{line.key}: only interfaces and tunnels of a device can be ignored")

        file = self.config.lines_of[KINDS[line.kind].file]

        if wanted and line.key not in file and line.kind == "tunnel":
            # Its peers come along, they are lines of their own
            self.import_router(name, self.states[name], line.key)

        line = self.config.lines_of[KINDS[line.kind].file].get(line.key, line)
        options = {key: value for key, value in line.options.items() if key not in ("ignore", "remove")}
        self.config.put(Line(line.kind, line.key, {**options, "ignore": "yes"} if wanted else options, line.text))

    def on_devices(self, line):
        """Return where it is, by device: "own", "there" or "card"."""
        found = {}

        for name in self.places(line):
            if name in self.states:
                where = self.plan(name).found.get(line.key)

                if where:
                    found[name] = where

        return found

    def forget_removed(self, name):
        """Drop the lines with remove=yes when there is nothing left of it."""
        # The files may have been changed while the switch was
        self.config.sync()

        for kind in KINDS:
            for line in self.config.of_kind(kind, name):
                if line.removed and not self.on_devices(line) and all(place in self.states for place in self.places(line)):
                    self.config.drop(line)

    def importer(self, name, state, states):
        """Return what makes lines of what a device has."""
        switch = self.config.switches[name]
        return getattr(driver_of(switch), "IMPORT", Import)(switch, self.config, state, states)

    def there(self, name):
        """Return the lines for what a device has and the files do not."""
        found = self.importer(name, self.states[name], self.states)
        found.secret = lambda key: self.secret(key) if self.logins.is_open else None
        return found.make()

    def turn_on(self, name, driver, plan, say):
        """Turn on 802.1Q VLAN; return the plan for the rest.

        The rest was shown for how a switch usually is after that. When it is
        not like that, it has to be looked at first.
        """
        say(f"{name}: {plan.steps[0].text}")
        driver.apply(plan.steps[0])
        state = driver.read()
        self.keep(name, state)
        rest = self.plan(name, state)

        if rest.errors:
            raise SwitchError(f"802.1Q VLAN is on now, and nothing else was changed: {rest.errors[0]}")

        if [step.text for step in rest.steps] != [step.text for step in plan.steps[1:]]:
            raise SwitchError("802.1Q VLAN is on now, and nothing else was changed: the device is not as expected after that, look at the changes again")

        return rest

    def step_by_step(self, name, driver, plan, say):
        """Make the changes one after the other, and look at the result."""
        started = False

        if plan.steps[0].kind == "8021q":
            plan = self.turn_on(name, driver, plan, say)

        try:
            for step in plan.steps:
                say(f"{name}: {step.text}")
                driver.apply(step)

                # When the first one is not taken the others are not tried
                if not started:
                    started = True
                    left = self.plan(name, driver.read()).steps

                    if step.text in [other.text for other in left]:
                        raise SwitchError(f"the device did not take: {step.text}")

            state = driver.read()
            left = self.plan(name, state).steps

            if left:
                raise SwitchError(f"the device did not take: {left[0].text}")
        except SwitchError as error:
            raise SwitchError(f"{error}. Some changes may be active, NOTHING WAS SAVED on the device") from error

        return state

    def deploy(self, name, driver, plan, say):
        """Make all changes at once on a device that can take them back."""
        for step in plan.steps:
            say(f"{name}: {step.text}")

        driver.deploy(plan, lambda text: say(f"{name}: {text}"))

        try:
            state = driver.read()
            left = self.plan(name, state).steps

            if left:
                raise SwitchError(f"the device did not take: {left[0].text}")

            driver.keep()
        except SwitchError as error:
            try:
                driver.give_up()
            except SwitchError:
                # Then it does so by itself, a little later
                pass

            raise SwitchError(f"{error}. The device goes back to how it was before") from error

        return state

    # Backups

    def snapshot(self, name, driver, state, why):
        """Return what a backup is made of: about it, the state, the file."""
        switch = self.config.switches[name]
        record = self.record(name)
        about = {"address": switch.address, "kind": switch.kind, "model": state.model, "firmware": state.firmware, "why": why}

        # The file of a switch is likely what it saved, not what it runs. That
        # of an OpenWrt device is always what it runs
        if state.saved is None and record:
            about["unsaved"] = self.differs(state, record)

        # As it is read from a file, where all keys are text
        return about, json.loads(json.dumps(state.to_json())), driver.backup()

    def backup(self, name, driver, state, say, why, spare=()):
        """Keep how the switch is now, before anything is changed.

        The oldest ones go, but not those with an id in SPARE.
        """
        self.unlock()

        try:
            made = self.backups.add(name, *self.snapshot(name, driver, state, why))
        except (ConfigError, SwitchError) as error:
            raise SwitchError(f"no backup, so nothing was changed: {error}") from error

        say(f"{name}: backup in {made.path}" + ("" if made.encrypted else ", NOT encrypted: there is no master password"))

        if getattr(driver, "backup_note", ""):
            say(f"{name}: {driver.backup_note}")

        try:
            gone = self.backups.prune(name, (made.id, *spare))
        except ConfigError as error:
            # The new one is there, that is what counts
            say(f"{name}: {error}")
            return made

        if gone:
            say(f"{name}: {len(gone)} older backups deleted, the last {KEEP} are kept")

        return made

    def look(self, name, what, only=False):
        """Log in to a switch, read it, and return WHAT(driver, state).

        With ONLY nothing else than that is done, so it can be stopped.
        """
        driver = None
        self.reading = only

        try:
            driver = self.connect(name)
            state = driver.read()
            self.keep(name, state)
            return what(driver, state)
        except SwitchError as error:
            self.failed[name] = str(error)
            raise
        finally:
            self.reading = False
            self.leave(driver)

    def has_files(self, name):
        """Tell whether a device is set by files that can be shown."""
        return hasattr(driver_of(self.config.switches[name]), "files")

    def new_files(self, name):
        """Ask a device; return its plan and the files that it would have."""
        if not self.has_files(name):
            raise ConfigError(f"{name} has no files to show, it is set by its web page: p shows the changes (--plan)")

        def found(driver, state):
            """Return both, without files when the plan cannot be done."""
            plan = self.plan(name, state)
            return plan, [] if plan.errors else driver.files(plan, state)

        self.unlock_for([name])
        return self.look(name, found, True)

    def take_backups(self, names, say):
        """Make a backup of switches; return what went wrong, by switch.

        One that does not answer does not stop the others.
        """
        self.unlock()
        wrong = {}

        for name in names:
            say(f"{name}: making a backup...")

            try:
                self.look(name, lambda driver, state, name=name: self.backup(name, driver, state, say, "by hand"))
            except Cancelled:
                raise
            except (ConfigError, SwitchError) as error:
                wrong[name] = str(error).removeprefix("no backup, so nothing was changed: ")
                say(f"{name}: no backup: {wrong[name]}")

        return wrong

    def open_backup(self, backup):
        """Return the state and the file in a backup, asking for what opens it."""
        try:
            return self.backups.read(backup)
        except Locked:
            pass

        if not self.logins.usable:
            raise ConfigError("encrypted backups need a package: apk add py3-cryptography")

        # Most have the master password of now
        try:
            same = not self.logins.is_open and self.logins.saved_salt() == self.backups.salt_of(backup)
        except ConfigError:
            # The file with the logins is damaged, the backup is not
            same = False

        if same:
            self.open_logins()
            return self.backups.read(backup)

        question = f"The master password that was in use on {time.strftime('%Y-%m-%d', time.localtime(backup.when))} (empty: stop)"
        first = question

        while True:
            master = self.ask(f"Open {backup.id}", first)

            if not master:
                raise Cancelled()

            if self.backups.unlock(backup, master):
                return self.backups.read(backup)

            first = "Wrong, or the backup is damaged. " + question

    def compare_backups(self, old, new=None):
        """Return what is different in NEW against OLD, as lines.

        Without NEW it is the device as it is now, nothing is kept of it.
        """
        before = self.open_backup(old)

        if new:
            return compare(before, self.open_backup(new))

        if old.name not in self.config.switches:
            raise ConfigError(f"{old.name} is not in switches.conf any more")

        return compare(before, self.look(old.name, lambda driver, state: self.snapshot(old.name, driver, state, "")[1:], True))

    def backup_file(self, backup):
        """Return the name and the content for the web page of the device."""
        data = self.open_backup(backup)[1]
        return file_name(backup, data), data

    def export_backup(self, backup, path):
        """Write the file for the web page, NOT encrypted; return its path."""
        name, data = self.backup_file(backup)
        path = os.path.abspath(os.path.expanduser(path or "."))
        path = os.path.join(path, name) if os.path.isdir(path) else path

        if os.path.exists(path):
            raise ConfigError(f"{path} is there already, it is left as it is")

        if not os.path.isdir(os.path.dirname(path)):
            raise ConfigError(f"there is no directory {os.path.dirname(path)}")

        try:
            write_private(path, data)
        except OSError as error:
            raise ConfigError(f"{path} could not be written: {error}") from error

        return path

    def encrypt_backups(self):
        """Encrypt the backups that are not; return how many it were."""
        if not self.logins.usable:
            raise ConfigError("encrypted backups need a package: apk add py3-cryptography")

        plain = [backup for backup in self.backups.list() if not backup.encrypted and not backup.error]

        if plain:
            # Asked for again when it was left empty before
            self.without_saved = False
            self.unlock()

            if not self.logins.is_open:
                raise Cancelled()

        for backup in plain:
            self.backups.encrypt(backup)

        return len(plain)

    def restore_notes(self, backup):
        """Return what to know before a backup is restored, as lines.

        It is refused here already when it cannot be done.
        """
        name = backup.name
        switch = self.config.switches.get(name)

        if backup.error:
            raise ConfigError(backup.error)

        if not switch:
            raise ConfigError(f"{name} is not in switches.conf any more: add it, or export the backup")

        if not hasattr(driver_of(switch), "restore"):
            raise ConfigError(f"netconfig cannot restore this kind of device ({switch.kind}): export the backup, and use its web page")

        self.same_device(backup, switch.kind, self.states.get(name))
        state = self.states.get(name)
        made = time.strftime("%Y-%m-%d %H:%M", time.localtime(backup.when))
        lines = [f"{name} gets ALL its settings of {made} back and RESTARTS: its network is away for some minutes.", "Its address, its logins and its passwords are those of that time again, too.", "Nothing takes this back by itself. A backup of how it is now is made first."]

        if backup.about.get("address") not in (None, switch.address):
            lines.append(f"[warn] It had another address then: {backup.about['address']}. netconfig looks for it at {switch.address}.")

        if state and backup.about.get("firmware") not in (None, "", state.firmware):
            lines.append(f"[warn] It had another firmware then: {backup.about['firmware']}. Now it has {state.firmware}.")

        if backup.about.get("unsaved"):
            lines.append(f"[warn] Not saved on the device then, so likely not in the backup: {', '.join(backup.about['unsaved'])}.")

        return lines + ["The files of netconfig stay as they are. A look at the changes afterwards (p) shows what is different from them."]

    @staticmethod
    def same_device(backup, kind, state):
        """Refuse a backup of another kind or model of device."""
        about = backup.about

        if about.get("kind") not in (None, kind):
            raise ConfigError(f"this is a backup of another kind of device ({about['kind']}, not {kind})")

        if state and state.model and about.get("model") not in (None, "", state.model):
            raise ConfigError(f"this is a backup of another model ({about['model']}, not {state.model})")

    def restore(self, backup, say):
        """Give a device a backup back, and look how it is afterwards."""
        name = backup.name
        self.restore_notes(backup)
        old, data = self.open_backup(backup)

        def give(driver, state):
            self.same_device(backup, self.config.switches[name].kind, state)
            self.backup(name, driver, state, say, "before a restore", (backup.id,))
            driver.restore(data, lambda text: say(f"{name}: {text}"))

        self.look(name, give)
        state = self.come_back(name, say)

        # It started with what it has saved
        self.keep_saved(name, state)
        lines = self.restored_differs(old, state)
        say(f"{name}: restored, it answers again" + ("" if lines else " and is as it was then"))

        for line in lines:
            say(f"{name}: not as in the backup: {line}")

        if self.config.vlans_of(self.config.switches[name]) and self.plan(name).steps:
            say(f"{name}: the files of netconfig want something else, u would deploy that (p shows it, I takes over what the device has)")

    def come_back(self, name, say):
        """Ask a device that just restarted, which can take a little."""
        for left in range(self.tries - 1, -1, -1):
            try:
                return self.refresh(name)
            except Stopped as error:
                raise SwitchError(f"the backup was given to {name}, but nobody waited until it answered") from error
            except (LoginError, LoginUnclear, Cancelled) as error:
                raise SwitchError(f"the backup is restored and {name} answers, but the login failed: {error}. The password is that of the time of the backup") from error
            except SwitchError as error:
                if not left:
                    raise SwitchError(f"the backup was given to {name}, but it is not reached: {error}") from error

                say(f"{name}: it does not answer yet")
                time.sleep(self.retry_s)

        return None

    @staticmethod
    def restored_differs(old, state):
        """Return what is not as in a backup after it was restored."""
        now = json.loads(json.dumps(state.to_json()))
        lines = []

        for part in ("settings", "uci"):
            for key, value in (old.get(part) or {}).items():
                if key in now[part] and now[part][key] != value:
                    lines.append(key)

        return lines

    def import_switch(self, name, group):
        """Take the VLANs of a switch into a group, and its ports.

        Of an OpenWrt device all the rest too. Returns what is used in a way
        the files cannot say. GROUP may be empty for a device without VLANs.
        """
        state = self.refresh(name)

        # Asking can take a minute, the files may be others now
        self.config.sync()
        self.import_notes = []
        self.unlock_import(state)
        odd = self.import_vlans(name, group, state) if group else []

        if state.uci or self.config.switches[name].kind in ROUTERS:
            odd = [f"port {port}" for port in odd] + self.import_router(name, state)

        return odd

    def unlock_import(self, state):
        """Open the saved passwords when those of a device go there too.

        It comes before the first change, so that no import stops halfway.
        """
        if any(section[1] == "wifi-iface" and section[2].get("key") for section in state.uci.get("wireless", [])):
            self.unlock()

    def import_router(self, name, state, only=None):
        """Take the networks, WiFi, tunnels and the firewall into the files.

        ONLY is the name of the one line to take.
        """
        self.unlock_import(state)
        found = self.importer(name, state, {**self.states, name: state})
        found.secret = self.secret
        found.whole = not only
        found.make()
        self.import_notes += found.notes

        if only:
            found.lines = leaning(found.lines, only)
            found.changed = {key: line for key, line in found.changed.items() if key == only}
            found.secrets = {key: value for key, value in found.secrets.items() if key == f"wifi:{only}"}
            taken = {tunnel_interface(line) for line in found.lines if line.kind == "tunnel" and line.device == name}
            found.dropped = [line for line in found.dropped if line.kind == "interface" and line.name in taken]

        for line in found.dropped:
            self.config.drop(line)

        # What others lean on comes first
        for line in found.lines + list(found.changed.values()):
            self.config.put(line)

        if only:
            self.sort_rule(name, found, only)

        for key, value in found.secrets.items():
            # After a restart only that there is one is known
            if value != uci.HIDDEN:
                self.put_secret(key, value)

        self.imported = found.lines
        return found.odd

    def add_client(self, tunnel, name, options):
        """Add a phone or a computer to a tunnel, with a new key."""
        # First, so that there is no line whose key could not be kept
        self.unlock()
        private, public = new_client()
        line = Line("tunnel", f"{tunnel}/{name}", {key: value for key, value in dict(options, key=public).items() if value})

        if line.key in self.config.lines_of["wireguard.conf"]:
            raise ConfigError(f"{line.key} is there already")

        self.config.put(line)
        self.put_secret(f"wg:{line.key}", private)
        return line

    def has_client_key(self, line):
        """Tell whether the private key of a phone is known here."""
        return isinstance(self.secret(f"wg:{line.key}"), str)

    def copy_sources(self, name):
        """Return the switches whose ports another one can get."""
        switches = self.config.switches
        return [] if switches[name].kind in ROUTERS else [other for other, switch in switches.items() if other != name and switch.kind not in ROUTERS]

    def copied_line(self, source, port, vids):
        """Return how a port is used, for another switch, and what is odd there.

        VIDS are the VLANs of the switch in the files. None is returned when
        the files cannot say how it is used.
        """
        line = self.config.ports.get((source, port))
        state = self.states.get(source)
        words = line.description if line else ""
        note = ""

        if not state:
            return (None if not line or line.use == "-" else line), note

        use = None

        if not line or line.use == "-":
            # As it is on the switch, from the factory it is in VLAN 1
            use = port_use(state, port, vids)
            use, note = near_use(state, port, vids) if use is None else (use or "access=1", "")
            line = use and parse_use(use, source, words)

        # What such a port sends untagged is never answered, so the other
        # switch shall not let more in
        if line and line.vid and line.vid == state.pvids.get(port) and port in state.facts.get("tagged_only", ()):
            use, note = near_use(state, port, vids)
            line = use and parse_use(use, source, words)

        return line, note

    def copy_several(self, source, target):
        """Return the ports of a switch that are untagged in several VLANs."""
        vids = set(self.config.vlans_of(self.config.switches[source]))
        state = self.states.get(source)
        ports = state.ports if state else sorted(port for name, port in self.config.ports if name == source)
        there = self.states.get(target)
        lines = {port: self.copied_line(source, port, vids)[0] for port in ports if not there or port in there.ports}
        return {port: line for port, line in lines.items() if line and line.also}

    def copy_plan(self, source, target, several=False):
        """Return what a copy of the ports of a switch to another one writes.

        That is the groups the target gets, its new ports for put_ports, lines
        that tell it, and the VLANs to put into the group when it is a group
        of its own. Nothing is changed, and no switch is asked. A port that is
        untagged in SEVERAL VLANs is it there too, or only in that of its PVID.
        """
        if source not in self.copy_sources(target):
            raise ConfigError(f"the ports of {source} cannot be copied to {target}")

        config = self.config
        old, new = config.switches[source], config.switches[target]
        vlans, there = config.vlans_of(old), config.vlans_of(new)
        state, now = self.states.get(source), self.states.get(target)

        if not vlans:
            raise ConfigError(f"{source} has no VLANs in the files yet: I (Import) takes them and its ports from the device first")

        groups = []
        lines = []

        driver = driver_of(new)
        missing = [vlans[vid] for vid in sorted(set(vlans) - set(there))]
        own = []

        # A VLAN is known by its id, and what it is called there stays
        other_names = {vid: vlan for vid, vlan in vlans.items() if vid in there and vlan.name != there[vid].name}

        if missing and (other_names or any(driver.check_name(vlan.name) for vlan in missing)):
            # In a group of its own no other switch gets anything
            groups = [config.free_group(new)]
            taken = {vlan.name for vlan in there.values()}

            for vlan in missing:
                name = fitting_name(vlan.name, driver.check_name, taken)
                taken.add(name)
                text = vlan.description or (vlan.name if name != vlan.name else "")
                own.append(GroupVlan(vlan.vid, name, text))
                lines.append(f"VLAN {vlan.vid}: new in the VLAN group {groups[0]}, only for {target}, as {name or '-'}" + (f" ({vlan.name} does not fit)" if name != vlan.name else ""))
        elif missing:
            groups = [group for group in config.groups_of(old) if group not in config.groups_of(new)]
            lines.append(f"{target} gets the VLAN group{'s' if len(groups) > 1 else ''} {', '.join(groups)}")

        for vid, vlan in sorted(other_names.items()):
            lines.append(f"VLAN {vid}: stays {there[vid].name or '-'}, on {source} it is {vlan.name or '-'}")

        there = {**vlans, **there, **{vlan.vid: vlan for vlan in own}}

        for vid, vlan in sorted(there.items()):
            wrong = driver.check_name(vlan.name)

            if wrong:
                lines.append(f"[warn] VLAN {vid}: {wrong}")

        count = len(set(there) | {1})

        if count > driver.MAX_VLANS:
            lines.append(f"[warn] {count} VLANs, {target} takes {driver.MAX_VLANS} at most")

        ports, left = [], []

        if not state:
            lines.append(f"[warn] {source} was not asked, so only the ports that are in the files are copied: r asks it")

        for port in state.ports if state else sorted(port for name, port in config.ports if name == source):
            line, note = self.copied_line(source, port, set(vlans))
            had = config.ports.get((target, port))

            if line and line.also:
                many = f"it is untagged in VLAN {number_list({line.vid, *line.also})}, with PVID {line.vid}"
                many += ": the same there" if several else f": only VLAN {line.vid} there, {number_list(line.also)} is left out"
                note = " and ".join(part for part in (note, many) if part)
                line = line if several else dataclasses.replace(line, also=())

            if now and port not in now.ports:
                lines.append(f"[warn] port {port}: NOT copied, {target} has no such port")
                left.append(port)
            elif not line:
                lines.append(f"[warn] port {port}: NOT copied, {note or 'the files do not say how it is used'}")
                left.append(port)
            else:
                use = copied_use(line, vlans, set(vlans) == set(there))
                text = line.description or (had.description if had else "")
                ports.append((target, port, use, text))
                before = f"   (was {had.text})" if had and had.text != use else ""
                lines.append(f"port {port:<3} {use:<20} {text}".rstrip() + before)

                if note:
                    lines.append(f"[warn] port {port}: {note}")

        copied = {port for _, port, _, _ in ports}

        # What takes all of the VLANs takes the new ones as well
        for (name, port), line in sorted(config.ports.items()):
            if missing and name == target and port not in copied and line.tagged is None and line.use in ("tagged", "trunk"):
                lines.append(f"port {port:<3} stays {line.text}, so it gets the new VLANs too")

        # This is easy to miss further down
        if left:
            lines.insert(0, f"[warn] NOT copied, set {'them' if len(left) > 1 else 'it'} by hand: port {', '.join(map(str, left))}")

        return groups, ports, lines, own

    def copy_ports(self, source, target, several=False):
        """Give a switch the VLANs and the ports of another one, in the files."""
        groups, ports, _, own = self.copy_plan(source, target, several)
        switch = self.config.switches[target]

        if own:
            self.config.put_vlans(groups[0], own)

        if set(groups) - set(switch.groups):
            groups = [group for group in groups if group not in switch.groups]
            self.config.put_switch(target, switch.address, dict(switch.options, groups=",".join(switch.groups + groups)))

        self.config.put_ports(ports)

    def import_vlans(self, name, group, state):
        """The VLANs and the ports."""
        switch = self.config.switches[name]
        group = group_name(group)
        known = self.config.groups.get(group, {})
        vlans = []

        for vid, vlan in sorted(state.vlans.items()):
            builtin = vid in state.facts.get("builtin", ())

            # Every switch has the first one, some come with others too
            if vid == 1 or builtin and not vlan.ports:
                continue

            # An OpenWrt device has no names for VLANs
            if vid in known and known[vid].name != vlan.name and not state.uci and not builtin:
                raise ConfigError(f"VLAN {vid} is {known[vid].name or '-'} in the group {group} and {vlan.name or '-'} on {name}: make them the same first")

            if vid not in known:
                text = ", ".join(vlan_networks(state, vid))
                vlans.append(GroupVlan(vid, vlan.name, text))

        self.config.put_vlans(group, vlans)

        if group not in switch.groups:
            options = dict(switch.options, groups=",".join(switch.groups + [group]))
            self.config.put_switch(name, switch.address, options)

        wanted = set(self.config.vlans_of(self.config.switches[name]))
        odd, notes = [], {}

        for port in state.ports:
            if (name, port) in self.config.ports:
                continue

            # One that is not in the bridge is not used in any way
            if state.uci and not any(port in vlan.ports for vlan in state.vlans.values()):
                continue

            use, why = port_use(state, port, wanted), ""

            if use is None and not state.uci:
                use, why = near_use(state, port, wanted)

            if use:
                self.config.put_port(name, port, use, "")
            elif use is None:
                odd.append(port)

            if why:
                notes.setdefault(f"{use or 'not taken'}, {why}", []).append(port)

        # Ports with the same are told in one line
        self.import_notes += [f"port{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports))}: {text}" for text, ports in notes.items()]

        return odd


def fitting_name(name, wrong, taken):
    """Return a name for a VLAN that a switch takes, near to what it was.

    WRONG tells what is wrong with a name, TAKEN are those of other VLANs.
    """
    if not wrong(name):
        return name

    name = re.sub(r"[^A-Za-z0-9_]", "_", name)

    for number in range(1, 100):
        end = str(number) if number > 1 else ""

        for length in range(len(name), 0, -1):
            short = name[:length].rstrip("_") + end

            if not wrong(short):
                if short not in taken:
                    return short

                break

    return ""


def copied_use(line, vids, same):
    """Return the USE for a port that is copied from another switch.

    VIDS are the VLANs of that one. All of the VLANs stays that when the
    switches have the SAME ones, else it would become others.
    """
    if line.use == "trunk" and line.tagged is None and not same:
        return dataclasses.replace(line, tagged=tuple(sorted(set(vids) - {line.vid, 1, *line.also}))).text

    return line.text


def leaning(lines, key):
    """Return one of the lines, with those of the names that it uses."""
    found = [line for line in lines if line.key == key and line.kind not in NAMES]
    left = list(found)

    while left:
        line = left.pop()

        # A name has only names of its own kind in it
        for kind, fields in {line.kind: ("is",)}.items() if line.kind in NAMES else NAMES.items():
            used = {part.removeprefix("!") for field in fields for part in line.list(field)}
            more = [one for one in lines if one.kind == kind and f"@{one.name}" in used and one not in found]
            found += more
            left += more

    return [line for line in lines if line in found]


def client_text(work, line):
    """Return the file for a phone or a computer in a tunnel, as lines."""
    members = work.config.of_kind("tunnel")
    members = [other for other in members if other.parts[0] == line.parts[0] and not other.removed]
    private = work.secret(f"wg:{line.key}")
    text = ["[Interface]", f"PrivateKey = {private if isinstance(private, str) else '(the one of the device itself)'}"]
    text += [f"Address = {line['address'].replace(',', ', ')}"]
    peers = vias(line, members)

    if line["full"]:
        # Its questions for names go through the tunnel as well
        first = next(other for other in members if other.device == peers[0] and not other["key"])

        # OpenWrt answers those questions, a Linux host may not
        if work.config.switches[peers[0]].kind == "openwrt":
            text.append(f"DNS = {first.list('address')[0].partition('/')[0]}")

    for number, name in enumerate(peers):
        other = next(one for one in members if one.device == name and not one["key"])
        key = work.states[name].facts.get("keys", {}).get(tunnel_interface(other)) if name in work.states else None

        if not key:
            raise ConfigError(f"the public key of {name} is not known yet: deploy {name} first")

        if not other["endpoint"]:
            raise ConfigError(f"{other.key} has no endpoint=, so nobody outside can reach it")

        allowed = [str(ipaddress.ip_interface(address).network) for address in other.list("address")]
        allowed += other.list("routes")

        # What is behind the others goes through the first one
        if number == 0:
            allowed += [net for one in members if not one["key"] and one.device not in peers for net in one.list("routes")]

        if line["full"] and number == 0:
            allowed = ["0.0.0.0/0", "::/0"]

        host = f"[{other['endpoint']}]" if ":" in other["endpoint"] else other["endpoint"]
        text += ["", "[Peer]", f"PublicKey = {key}", f"Endpoint = {host}:{other['port'] or '51820'}", f"AllowedIPs = {', '.join(split_unique(allowed))}", f"PersistentKeepalive = {line['keepalive'] or '25'}"]

    return text


def vlan_networks(state, vid):
    """Return the networks of an OpenWrt device in a VLAN."""
    return [one.name for one in uci.sections(state, "network", "interface") if vlan_of(state, one.get("device")) == vid]


def near_use(state, port, wanted):
    """Return the USE that is nearest to a port that no USE describes.

    With it comes what is different then, or why there is none: None is
    returned for the USE.
    """
    if port in state.lag_ports:
        return None, "it is in a LAG"

    marks = {vid: vlan.ports[port] for vid, vlan in state.vlans.items() if port in vlan.ports}
    untagged = [vid for vid, mark in marks.items() if mark == UNTAGGED]
    pvid = state.pvids.get(port)
    notes = []

    if not marks:
        return None, "it is in no VLAN"

    if port in state.facts.get("tagged_only", ()):
        if len(untagged) == len(marks):
            return None, "it takes tagged frames only and has no tagged VLAN, so nothing gets in there"

        keep = None
        notes.append("it takes tagged frames only" + (f", so untagged in VLAN {number_list(untagged)} is left out" if untagged else ""))
    else:
        # What comes in goes to the VLAN of the PVID
        others = [vid for vid in untagged if vid != 1]
        keep = pvid if pvid in untagged or pvid != 1 and pvid in state.vlans else others[0] if len(others) == 1 else None

        if keep is None:
            return None, f"its PVID is {pvid}, and it is untagged in {'VLAN ' + ', '.join(map(str, untagged)) if untagged else 'none'}"

    vlans = {vid: dataclasses.replace(vlan, ports=dict(vlan.ports)) for vid, vlan in state.vlans.items()}

    if keep is None:
        for vid in untagged:
            del vlans[vid].ports[port]
    else:
        vlans[keep].ports[port] = UNTAGGED

    use = port_use(dataclasses.replace(state, vlans=vlans, pvids={**state.pvids, port: keep or pvid}), port, wanted)

    if keep is not None and keep not in untagged:
        notes.append(f"its PVID is {keep}, it becomes untagged there")

    if keep is not None and pvid != keep:
        notes.append(f"its PVID is {pvid}, it becomes {keep}")

    return use or "access=1", " and ".join(notes)


def port_use(state, port, wanted):
    """Return the USE of ports.conf that fits a port of a switch.

    An empty text is a port as it came from the factory, None one that no
    USE describes.
    """
    marks = {vid: vlan.ports[port] for vid, vlan in state.vlans.items() if port in vlan.ports}
    untagged = [vid for vid, mark in marks.items() if mark == UNTAGGED]
    tagged = {vid for vid, mark in marks.items() if mark == TAGGED}
    pvid = state.pvids.get(port)

    if port in state.lag_ports:
        return None

    if not untagged and tagged and tagged == wanted - {1}:
        return "tagged"

    if untagged and pvid not in untagged or not marks:
        return None

    also = tuple(sorted(set(untagged) - {pvid}))

    if not tagged:
        return Port("access", pvid, "", None, also).text if pvid != 1 or also else ""

    if untagged and tagged == wanted - {1, *untagged}:
        return Port("trunk", pvid, "", None, also).text

    # Some of the VLANs only
    return Port("trunk", pvid if untagged else 0, "", tuple(sorted(tagged)), also).text
