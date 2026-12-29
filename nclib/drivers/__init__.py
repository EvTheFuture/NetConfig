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

More drivers can be put in the directory drivers/ next to switches.conf.
"""

import glob
import importlib.util
import os

from ..config import config_dir
from ..model import ConfigError


def find_drivers():
    """Return the driver classes by type."""
    drivers = {}
    here = os.path.dirname(__file__)

    for directory in (here, os.path.join(config_dir(), "drivers")):
        for path in sorted(glob.glob(os.path.join(directory, "*.py"))):
            name = os.path.basename(path)[:-3]

            if name == "__init__":
                continue

            spec = importlib.util.spec_from_file_location(f"{__name__}.{name}", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            drivers[module.DRIVER.TYPE] = module.DRIVER

    return drivers


def driver_of(switch):
    """Return the driver class for a switch of switches.conf."""
    kind = switch.options.get("type") or "omada-es"
    drivers = find_drivers()

    if kind not in drivers:
        raise ConfigError(f"{switch.name}: no driver for type={kind} (there are: {', '.join(sorted(drivers))})")

    return drivers[kind]
