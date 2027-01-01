"""What is known of a switch, the same for every brand."""

import dataclasses

from . import ifupdown, uci

UNTAGGED = "U"
TAGGED = "T"


def port_key(text):
    """Return a port as it is used: a number, or a name like lan1."""
    return int(text) if text.isascii() and text.isdigit() else text


class SwitchError(Exception):
    """A switch refused something, or did not answer."""


class LoginError(SwitchError):
    """The user name or the password is wrong."""


class LoginUnclear(SwitchError):
    """The login failed, and not for sure because of the password."""


class Cancelled(SwitchError):
    """No password was given."""

    def __init__(self):
        super().__init__("cancelled")


class NoMaster(Cancelled):
    """There are saved logins, and the master password was not given."""

    def __init__(self):
        super().__init__()
        self.args = ("stopped: the saved logins need the right master password. When it is forgotten, clear it under logins (--clear-master)",)


class Stopped(Cancelled):
    """The user did not want to wait any longer for an answer."""

    def __init__(self, doing=""):
        super().__init__()
        self.args = ("stopped" + (f" while asking for {doing}" if doing else ""),)


class NeedPassword(LoginError):
    """Without a password there is no login."""


class ConfigError(Exception):
    """A configuration file has a line that does not hold."""


@dataclasses.dataclass
class Vlan:
    """One VLAN on a switch: its members by port and by LAG number."""

    vid: int
    name: str = ""
    ports: dict = dataclasses.field(default_factory=dict)
    lags: dict = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class State:
    """How a switch is configured, as it said itself."""

    model: str = ""
    firmware: str = ""
    hostname: str = ""
    management_vlan: int = 1
    vlan_enabled: bool = True
    ports: list = dataclasses.field(default_factory=list)
    lag_ports: list = dataclasses.field(default_factory=list)
    links: dict = dataclasses.field(default_factory=dict)
    pvids: dict = dataclasses.field(default_factory=dict)
    vlans: dict = dataclasses.field(default_factory=dict)

    # What Save on the switch would keep, by what it is about. It is only
    # compared, so every driver fills it as it likes; no passwords, no
    # counters and nothing else that changes by itself
    settings: dict = dataclasses.field(default_factory=dict)

    # For a device that tells it: is saved what it runs, and what is not
    saved: bool = None
    unsaved: list = dataclasses.field(default_factory=list)

    # What else it tells about itself, by what it is: only to be shown
    info: dict = dataclasses.field(default_factory=dict)

    # The settings of an OpenWrt device by package, as uci.parse gives them,
    # and what else its driver has to know
    uci: dict = dataclasses.field(default_factory=dict)
    facts: dict = dataclasses.field(default_factory=dict)

    @property
    def sockets(self):
        """The links of the ports that a cable fits in, by port.

        On an OpenWrt device these are others than those with VLANs: the WAN
        is one too, a VLAN device in the bridge is none.
        """
        return self.facts.get("sockets", self.links)

    def to_json(self):
        """Return the state as plain values for json.dump, without secrets."""
        data = dataclasses.asdict(self)
        data["uci"] = uci.without_secrets(data["uci"])

        # The files with the network of a Linux host may have passwords in them
        for files in [data["facts"]["net"][which] for which in ("files", "waiting")] if data["facts"].get("net") else []:
            files.update({path: ifupdown.without_secrets(text) for path, text in files.items()})

        for files in [data["facts"]["net"]["wireguard"][which] for which in ("conf", "waiting")] if (data["facts"].get("net") or {}).get("wireguard") else []:
            files.update({name: ifupdown.without_keys(text) for name, text in files.items()})

        return data

    @classmethod
    def from_json(cls, data):
        """Build a state from what to_json gave (JSON has text keys only)."""
        state = cls(**data)
        state.links = {port_key(port): link for port, link in state.links.items()}
        state.pvids = {port_key(port): pvid for port, pvid in state.pvids.items()}
        vlans = {}

        for vid, vlan in state.vlans.items():
            ports = {port_key(port): mark for port, mark in vlan["ports"].items()}
            lags = {int(lag): mark for lag, mark in vlan["lags"].items()}
            vlans[int(vid)] = Vlan(int(vid), vlan["name"], ports, lags)

        state.vlans = vlans
        return state
