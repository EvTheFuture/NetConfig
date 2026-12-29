"""What is done at the switches: ask, import, apply."""

import json
import os
import time

from .config import GroupVlan, Port, state_dir, write_private
from .drivers import driver_of
from .logins import FILE, MIN_MASTER, Logins, WrongMaster
from .model import TAGGED, UNTAGGED, Cancelled, ConfigError, LoginError, LoginUnclear, State, SwitchError
from .plan import make_plan

# The title of every question for the master password
MASTER = "Master password of netconfig"


class Work:
    """The switches of a configuration and what they last said."""

    def __init__(self, config, ask):
        """ASK gets a title and a question, and returns a password or nothing."""
        self.config = config
        self.ask = ask
        self.logins = Logins(config.path(FILE))

        # What was typed, by switch and user: a password is never tried on
        # another switch than the one it was typed for
        self.without_saved = not self.logins.usable
        self.passwords = {}

        # The switches that did not take their saved password
        self.refused = set()
        self.states = {}
        self.asked = {}
        self.failed = {}
        self.load_cache()

    def cache_path(self, name):
        """Return the file with what a switch last said."""
        return os.path.join(state_dir(), "cache", name + ".json")

    def load_cache(self):
        """Read what the switches said the last time."""
        for name in self.config.switches:
            try:
                with open(self.cache_path(name), encoding="utf-8") as handle:
                    self.states[name] = State.from_json(json.load(handle))

                self.asked[name] = os.path.getmtime(self.cache_path(name))
            except (OSError, KeyError, TypeError, ValueError):
                continue

    def connect(self, name):
        """Log in to a switch and return its driver."""
        switch = self.config.switches[name]
        driver = driver_of(switch)(switch)
        user = switch.options.get("user") or "admin"

        self.unlock()
        saved = None if name in self.refused else self.logins.get(name, user)
        login = (name, user)

        if saved is None and login not in self.passwords:
            hint = "" if self.logins.usable else " (install py3-cryptography to save it)"
            typed = self.ask(f"Login of {name}", f"{name}: password for the user {user}{hint}")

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

        return driver

    def new_login(self, name, user):
        """Use another user on a switch, and ask for the password again."""
        switch = self.config.switches[name]
        self.config.put_switch(name, switch.address, dict(switch.options, user=user))
        self.passwords.pop((name, user), None)
        self.refused.add(name)

    def unlock(self):
        """Ask for the master password, once, when it is needed.

        Without one the program goes on, but nothing is remembered.
        """
        if self.logins.is_open or self.without_saved:
            return

        if not self.logins.exists:
            master = self.new_master("Choose a master password to save the logins (empty: do not save)")

            if master:
                self.logins.create(master)
            else:
                self.without_saved = True

            return

        question = "Master password (empty: go on without the saved logins)"

        while not self.logins.is_open:
            master = self.ask(MASTER, question)

            if not master:
                self.without_saved = True
                return

            try:
                self.logins.open(master)
            except WrongMaster:
                question = "Wrong. Master password (empty: go on without the saved logins)"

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

        # Asked for again when it was left empty before
        self.without_saved = False
        self.unlock()

        if not self.logins.is_open:
            raise Cancelled()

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

        It is not asked for, so this is the way out when it is forgotten.
        """
        self.logins.clear()
        self.passwords = {}
        self.refused = set()
        self.without_saved = not self.logins.usable

    def change_master(self):
        """Encrypt the saved logins with a new master password."""
        self.open_logins()
        master = self.new_master("The new master password (empty: keep the old one)")

        if not master:
            raise Cancelled()

        self.logins.create(master)

    def keep(self, name, state):
        """Remember what a switch said, on the disk too."""
        self.states[name] = state
        self.asked[name] = time.time()
        self.failed.pop(name, None)
        write_private(self.cache_path(name), json.dumps(state.to_json(), indent=1))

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

        The switches do not tell it, so it is compared with what they were
        last saved with from here. None is for not known.
        """
        state, record = self.states.get(name), self.record(name)

        if not state or not state.settings or not record:
            return None, []

        # JSON has text keys only
        now = json.loads(json.dumps(state.settings))
        differ = [key for key, value in now.items() if key in record["settings"] and record["settings"][key] != value]

        if differ:
            return False, differ

        return (True if record["saved"] else None), []

    def save(self, name):
        """Save on the switch what it runs now."""
        driver = None

        try:
            driver = self.connect(name)
            state = driver.read()
            driver.save()
            self.keep(name, state)
            self.put_record(name, state, True)
        except SwitchError as error:
            self.failed[name] = str(error)
            raise
        finally:
            self.leave(driver)

    def refresh(self, name):
        """Ask one switch how it is configured."""
        driver = None

        try:
            driver = self.connect(name)
            state = driver.read()
            self.keep(name, state)
            return state
        except SwitchError as error:
            self.failed[name] = str(error)
            raise
        finally:
            self.leave(driver)

    @staticmethod
    def leave(driver):
        """Log out. A switch that is gone ends the session by itself."""
        if driver:
            try:
                driver.logout()
            except SwitchError:
                pass

    def plan(self, name, state=None):
        """Return the plan of a switch from what it last said."""
        switch = self.config.switches[name]
        driver = driver_of(switch)
        plan = make_plan(switch, self.config, state or self.states[name], driver.MAX_VLANS)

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
            state = driver.read()
            plan = self.plan(name, state)

            # When it stops halfway, the changes are seen as not saved
            if not self.record(name):
                self.put_record(name, state, False)

            if plan.errors:
                raise SwitchError(plan.errors[0])

            if [step.text for step in plan.steps] != expected:
                self.keep(name, state)
                raise SwitchError("the switch or the files changed since the changes were shown: nothing was done, look at them again")

            if not plan.steps:
                say(f"{name}: nothing to change")
                return

            self.backup(name, driver, state, say)
            started = False

            try:
                for step in plan.steps:
                    say(f"{name}: {step.text}")
                    driver.apply(step)

                    # When the first one is not taken the others are not
                    # tried
                    if not started:
                        started = True
                        left = self.plan(name, driver.read()).steps

                        if step.text in [other.text for other in left]:
                            raise SwitchError(f"the switch did not take: {step.text}")

                state = driver.read()
                left = self.plan(name, state).steps

                if left:
                    raise SwitchError(f"the switch did not take: {left[0].text}")
            except SwitchError as error:
                raise SwitchError(f"{error}. Some changes may be active, NOTHING WAS SAVED on the switch") from error

            self.keep(name, state)

            if save:
                driver.save()
                self.put_record(name, state, True)
                say(f"{name}: checked and saved")
            else:
                say(f"{name}: checked, NOT saved on the switch (s saves)")
        except SwitchError as error:
            self.failed[name] = str(error)
            raise
        finally:
            self.leave(driver)

    def backup(self, name, driver, state, say):
        """Keep how the switch is now, before anything is changed."""
        base = os.path.join(state_dir(), "backup", f"{name}-{time.strftime('%Y%m%d-%H%M%S')}")
        write_private(base + ".json", json.dumps(state.to_json(), indent=1))

        try:
            write_private(base + ".cfg", driver.backup())
            say(f"{name}: backup in {base}.cfg")
        except SwitchError as error:
            raise SwitchError(f"no backup, so nothing was changed: {error}") from error

    def import_switch(self, name, group):
        """Take the VLANs of a switch into a group, and its ports.

        Returns the ports that are used in a way the files cannot say.
        """
        state = self.refresh(name)
        switch = self.config.switches[name]
        known = self.config.groups.get(group, {})
        vlans = []

        for vid, vlan in sorted(state.vlans.items()):
            if vid == 1:
                continue

            if vid in known and known[vid].name != vlan.name:
                raise ConfigError(f"VLAN {vid} is {known[vid].name or '-'} in the group {group} and {vlan.name or '-'} on {name}: make them the same first")

            if vid not in known:
                vlans.append(GroupVlan(vid, vlan.name, ""))

        self.config.put_vlans(group, vlans)

        if group not in switch.groups:
            options = dict(switch.options, groups=",".join(switch.groups + [group]))
            self.config.put_switch(name, switch.address, options)

        wanted = set(self.config.vlans_of(self.config.switches[name]))
        odd = []

        for port in state.ports:
            if (name, port) in self.config.ports:
                continue

            use = port_use(state, port, wanted)

            if use:
                self.config.put_port(name, port, use, "")
            elif use is None:
                odd.append(port)

        return odd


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

    if untagged not in ([], [pvid]) or not marks:
        return None

    if not tagged:
        return f"access={pvid}" if pvid != 1 else ""

    if untagged and tagged == wanted - {pvid, 1}:
        return "trunk" if pvid == 1 else f"trunk={pvid}"

    # Some of the VLANs only
    return Port("trunk", pvid if untagged else 0, "", tuple(sorted(tagged))).text
