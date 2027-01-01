"""The kinds of switches. One file here is one kind.

A driver is a class DRIVER with a TYPE (the type= of switches.conf), MAX_VLANS,
check_name(name), and these methods, which raise SwitchError when it fails:

    login(password)    start a session
    logout()           end it
    read()             return a model.State; with settings filled a switch that
                       was not saved is noticed
    backup()           return the backup file of the switch as bytes
    apply(step)        make one plan.Step
    save()             keep the changes over a restart

    restore(data, say) give the switch a backup file back and return when it has
                       restarted; without this method the file can only be
                       exported, for the web page of the switch

    set_address(address, mask, gateway), set_management(vid)
                       another address or management VLAN; the answer may get
                       lost, the switch is looked for after it. Without these
                       two it cannot be moved from here

    set_place(address, mask, gateway, vid)
                       both together, for when the switch is not reached in
                       between; needed with the two above

    probe(wait)        look if it answers at all, within WAIT seconds to connect;
                       only asked of a switch with more than one route

A driver gets a Switch of switches.conf. Its address is that of the route in
use. When its through is set it connects to 127.0.0.1 and the port
through.port instead, and calls through.ensure() before that. PORT is the port
of the switch when the address has none, a number or a function of the switch.

    terminal()         give the user a shell there, on the terminal of netconfig,
                       and return when it is over; False when it did not work.
                       Without this method there is no shell. PLAIN is then what
                       shell is set to, as in ssh.SshDevice

And these, for when a device is added:

    LABEL              what it is called in the list of kinds
    recognise(seen)    a function of the class: tell if what a device shows
                       before a login is one of these. It gets a detect.Seen
                       and returns detect.SURE, detect.MAYBE or 0

And these, where it is not like a switch with a web page:

    tick, doing        while it is only read, tick is set to what is called ten
                       times a second as it waits (patience.patiently does it);
                       doing is what is asked for just then, to be shown
    limit_s            set to a few seconds when it did not answer or the user
                       stopped it, so that the logout takes no longer
    backup_note        what to tell about the backup that was just made
    USER               the user it is logged in as when there is no user=
    NO_USER            it has a password only, nobody is asked for a user
    KEYS               login(None) works with a key, a password is only asked
                       for when it raises NeedPassword
    AT_ONCE            deploy(plan, say) makes all steps, then keep() or
                       give_up() is called, instead of apply for each one
    make_plan(...)     instead of plan.make_plan
    files(plan, state) return a files.File for each file that a deploy of the
                       plan and a save would write, without secrets; nothing of
                       it is done. Without this method there are none to show

In the facts of a State "builtin" has the VLANs a switch came with, which keep
their names, and "max_vid" the highest id it takes.

More drivers can be put in the directory drivers/ next to switches.conf.
"""

import functools
import glob
import importlib
import importlib.util
import os

from ..config import config_dir
from ..model import ConfigError


@functools.lru_cache(maxsize=None)
def load_driver(path):
    """Return the driver class in a file. It is loaded once."""
    name = f"{__name__}.{os.path.basename(path)[:-3]}"

    if os.path.dirname(path) == os.path.dirname(__file__):
        return importlib.import_module(name).DRIVER

    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.DRIVER


def find_drivers():
    """Return the driver classes by type."""
    drivers = {}

    for directory in (os.path.dirname(__file__), os.path.join(config_dir(), "drivers")):
        for path in sorted(glob.glob(os.path.join(directory, "*.py"))):
            if os.path.basename(path) != "__init__.py":
                driver = load_driver(path)
                drivers[driver.TYPE] = driver

    return drivers


def label_of(kind):
    """Return what a kind of device is called."""
    return getattr(find_drivers()[kind], "LABEL", kind)


def labels():
    """Return what each kind is called, by type: the switches first."""
    drivers = find_drivers()
    return {kind: label_of(kind) for kind in sorted(drivers, key=lambda kind: (getattr(drivers[kind], "KEYS", False), label_of(kind)))}


def user_of(switch):
    """Return the user that a switch is logged in to with."""
    return switch.options.get("user") or getattr(driver_of(switch), "USER", "admin")


def port_of(switch):
    """Return the port that a switch is reached at when its address has none."""
    port = driver_of(switch).PORT
    return port(switch) if callable(port) else port


def driver_of(switch):
    """Return the driver class for a switch of switches.conf."""
    kind = switch.kind
    drivers = find_drivers()

    if kind not in drivers:
        raise ConfigError(f"{switch.name}: no driver for type={kind} (there are: {', '.join(sorted(drivers))})")

    return drivers[kind]
