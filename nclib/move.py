"""Another address and another management VLAN for a switch, in one go.

A switch takes them one after the other only. So first it gets the address,
is asked at the new one, and gets the management VLAN last: with that it is
gone, until this computer is in the new VLAN too.
"""

import dataclasses
import ipaddress
import socket
import time

from .config import number_list
from .drivers import driver_of, port_of
from .model import TAGGED, UNTAGGED, ConfigError, LoginError, LoginUnclear, Stopped, SwitchError
from .patience import TICK_S, patiently
from .routes import join_address, split_address, write_routes
from .view import BAD, GOOD, PLAIN, WARN

ROUTE_TABLE = "/proc/net/route"

# A route that is up, and the longest wait for something that does not answer
ROUTE_UP = 1
LOOK_S = 2


@dataclasses.dataclass
class Target:
    """Where a switch shall be reached."""

    # With the length of the network
    address: ipaddress.IPv4Interface
    gateway: str
    vid: int

    @property
    def host(self):
        """The address alone."""
        return str(self.address.ip)


def can_move(switch):
    """Tell whether this kind of switch can be moved from here."""
    return hasattr(driver_of(switch), "set_address")


def place_now(state):
    """Return where a switch is, as it said itself; None when it did not."""
    try:
        address = ipaddress.IPv4Interface(f"{state.info['IP address']}/{state.info['Subnet mask']}")
    except (KeyError, ValueError):
        return None

    return Target(address, plain_gateway(state.info.get("Gateway", "")), state.management_vlan)


def plain_gateway(text):
    """Return a gateway, an empty text for none."""
    text = text.strip()
    return "" if text in ("", "0.0.0.0", "none") else text


def read_target(address, gateway, vid):
    """Return the target from what was typed."""
    try:
        there = ipaddress.IPv4Interface(address.strip())
    except ValueError as error:
        raise ConfigError(f"{address!r} is no address with the length of its network (ADDRESS/LENGTH)") from error

    network = there.network

    if "/" not in address or not 8 <= network.prefixlen <= 30:
        raise ConfigError("the address needs the length of its network (ADDRESS/LENGTH)")

    if there.ip in (network.network_address, network.broadcast_address) or there.ip.is_multicast or there.ip.is_unspecified or there.ip.is_reserved:
        raise ConfigError(f"{there.ip} cannot be the address of a switch")

    gateway = plain_gateway(gateway)

    if gateway:
        try:
            inside = ipaddress.IPv4Address(gateway) in network
        except ValueError as error:
            raise ConfigError(f"the gateway {gateway!r} is no address") from error

        if not inside or gateway == str(there.ip):
            raise ConfigError(f"the gateway {gateway} has to be another address in {network}")

    if not str(vid).isascii() or not str(vid).isdigit():
        raise ConfigError(f"the VLAN {vid!r} is no number")

    return Target(there, gateway, int(vid))


def way_to(address):
    """Return the interface and the gateway this computer takes to an address.

    The third is the length of the network of that route. None is for no way,
    or for not known.
    """
    wanted = int(ipaddress.IPv4Address(address))

    if ipaddress.IPv4Address(address).is_loopback:
        return "lo", "", 8

    try:
        with open(ROUTE_TABLE, encoding="ascii") as handle:
            rows = [line.split() for line in handle.readlines()[1:]]
    except OSError:
        return None

    found = []

    for row in rows:
        # The kernel writes the addresses with the last byte first
        network, gateway, mask = (int.from_bytes(bytes.fromhex(row[index]), "little") for index in (1, 2, 7))

        if int(row[3], 16) & ROUTE_UP and wanted & mask == network:
            length = bin(mask).count("1")
            found.append((-length, int(row[6]), row[0], str(ipaddress.IPv4Address(gateway)) if gateway else "", length))

    return min(found)[2:] if found else None


def own_route(address):
    """Tell whether there is a route for this address alone."""
    route = way_to(address)
    return bool(route) and route[2] == 32


def answers(address, port, refused=False):
    """Tell whether anything answers at an address, REFUSED if that counts."""
    try:
        socket.create_connection((address, port), LOOK_S).close()
    except ConnectionRefusedError:
        return refused
    except OSError:
        return False

    return True


def ports_text(state, vid):
    """Return the ports of a VLAN in words."""
    vlan = state.vlans.get(vid)
    words = []

    for mark, word in ((UNTAGGED, "untagged"), (TAGGED, "tagged")):
        ports = [port for port, found in (vlan.ports if vlan else {}).items() if found == mark]

        if ports:
            words.append(f"port {number_list(ports)} {word}")

    return ", ".join(words) or "no ports"


def plug_text(state, vid):
    """Return where the cable of this computer can go."""
    ports = [port for port, mark in state.vlans[vid].ports.items() if mark == UNTAGGED and state.pvids.get(port) == vid]
    return f"port {number_list(ports)}" if ports else "another switch, a port in that VLAN"


def spare_address(work, target):
    """Return an address that this computer could take for the move."""
    used = {split_address(route.address)[0] for switch in work.config.switches.values() for route in switch.routes} | {target.host, target.gateway}
    hosts = target.address.network
    free = (str(hosts[number]) for number in range(hosts.num_addresses - 6, 0, -1))
    return next((address for address in free if address not in used), "ADDRESS")


def stopped(errors):
    """Return what stands against a move as lines that say what that means."""
    return ["STOPPED, nothing was changed:", *errors, "", "Put that right, then move it again."] if errors else []


def wrong_way(work, old_host, target):
    """Return the lines on what this computer needs first, none when all is well."""
    now = way_to(old_host)
    then = way_to(target.host)
    network = target.address.network

    # If the setup has a gateway or another computer in between, or the way is
    # not known, no address of this computer helps
    if not now or now[1] or (then and then[0] == now[0] and not then[1]):
        return []

    spare = spare_address(work, target)
    lines = [f"this computer needs an address in {network} on {now[0]} too.", "Once, before the move, with an address that nobody has:"]

    if not then or then[1] or then[2] == 0:
        return lines + [f"  doas ip addr add {spare}/{network.prefixlen} dev {now[0]}", "The address it has now stays. A restart of the computer removes it"]

    # If the setup has the new network on another interface, we need a route for
    # this address alone: that interface is right afterwards, but not while the
    # switch is still in the old VLAN
    return lines + [f"  doas ip addr add {spare}/32 dev {now[0]}", f"  doas ip route add {target.host}/32 dev {now[0]} src {spare}", f"({network} is on {then[0]}, there the switch is only after the move)"]


def step_lines(steps, now, seconds, failed=False):
    """Return the steps of a move as (text, colour) lines.

    NOW is the number of the one that is being done, SECONDS has how long each
    one took until now.
    """
    width = max(len(step) for step in steps)
    lines = []

    for number, step in enumerate(steps):
        mark, colour = ("[ ok ]", GOOD) if number < now else ("[    ]", PLAIN)

        if number == now:
            mark, colour = ("[FAIL]", BAD) if failed else ("[ .. ]", WARN)

        lines.append((f"{mark} {step:<{width}}  " + (f"{int(seconds[number]):>3} s" if number < len(seconds) else "     "), colour))

    return lines


class Move:
    """The way of one switch to its new place."""

    # So long it may take with the new address, and so long somebody has to
    # bring this computer into the new VLAN
    address_s = 60
    plug_s = 600
    look_s = 3

    def __init__(self, work, name, target):
        self.work = work
        self.name = name
        self.target = target
        self.switch = work.config.switches[name]

        # If the setup reaches the switch through a gateway, we need to make both
        # changes at once: nothing could be done in between
        self.together = False

        # What is done one after the other, which one now, how long each took,
        # and when this one began
        self.steps = []
        self.now = -1
        self.seconds = []
        self.began = 0

        # Called while it goes on; when it returns True and nobody but us is
        # waiting, the looking ends
        self.watch = None
        self.looking = False

        # How the switch was when it was found
        self.after = None

        # Of the session before a change, and why the last login failed
        self.token = ""
        self.why = ""

        if not can_move(self.switch):
            raise ConfigError(f"{name}: the address and the management VLAN are set for Omada switches only")

    def check(self, state):
        """Return what will happen and what stands against it, as lines."""
        now = place_now(state)
        target = self.target

        if not now:
            return [], ["the switch did not tell which address it has"]

        moves = now.address != target.address or now.gateway != target.gateway
        changes = now.vid != target.vid
        lines = []
        errors = []

        if moves:
            lines += [f"address: {now.address} to {target.address}", f"gateway: {now.gateway or 'none'} to {target.gateway or 'none'}"]

        if changes:
            lines.append(f"management VLAN: {now.vid} to {target.vid} ({ports_text(state, target.vid)})")

        if not lines:
            return [], ["the switch has this address and this management VLAN already"]

        if not state.vlan_enabled:
            errors += ["802.1Q VLAN is off on the switch: deploy its VLANs first, that turns", "it on"] if changes else []
        elif changes and target.vid not in state.vlans:
            errors.append(f"VLAN {target.vid} is not on the switch: deploy it first")
        elif changes and not state.vlans[target.vid].ports:
            errors += [f"VLAN {target.vid} has no port, nobody could reach the switch in it:", "give it one first, and deploy that"]

        used = self.route()

        if moves and now.address.ip != target.address.ip and not used.via:
            port = split_address(used.address)[1] or port_of(self.switch)
            errors += wrong_way(self.work, str(now.address.ip), target)

            # All the loopback addresses are this computer itself
            if not errors and answers(target.host, port, not target.address.ip.is_loopback):
                errors.append(f"something answers at {target.host} already: it needs a free address")

        if errors:
            return lines, errors

        lines.append("")
        way = None if used.via else way_to(str(now.address.ip))
        self.together = bool(moves and changes and way and way[1])

        if used.via:
            lines += [f"It is reached through {used.via}: that one has to be in", "the network and the VLAN that the switch has after each step"]

        if self.together:
            lines += [
                f"This computer reaches the switch through {way[1]}, so both changes",
                "are sent at once. Then contact is lost, until the switch is reached at",
                f"{target.host} in VLAN {target.vid}. netconfig looks for it for {self.plug_s // 60} minutes, and",
                "saves only when it is there. If it is not found, switch its power off",
                f"and on: that brings back VLAN {now.vid}, and should bring back {now.address.ip}.",
            ]
        elif changes:
            if moves:
                lines += ["The address comes first, then the VLAN. Until then leave this computer", "where it is connected now."]

            lines += [
                f"After that the switch is only reached from VLAN {target.vid}. If this computer",
                f"is not in it yet, move its cable then: {plug_text(state, target.vid)}.",
                *([f"The route made for this has to go then: doas ip route del {target.host}/32"] if own_route(target.host) else []),
                f"netconfig waits {self.plug_s // 60} minutes for that, and saves only after it.",
            ]

        if changes and not any(state.links.get(port) for port in state.vlans[target.vid].ports):
            lines += ["", f"NOTE: no port with VLAN {target.vid} has a link now"]

        if changes and self.work.saved(self.name)[0] is not True:
            lines += ["", "NOTE: not known to be saved. A power cycle would forget the VLANs too,", "S saves them before (Esc, then S)"]

        return lines, []

    def route(self):
        """Return the route of the switch that is in use."""
        routes = self.switch.routes
        return next((route for route in routes if route.name == self.work.taken.get(self.name)), routes[0])

    def plan_steps(self, now, save):
        """Return what will be done, as texts."""
        target = self.target
        there = f"find it at {target.host} in VLAN {target.vid}"
        steps = ["ask the switch how it is now", "make a backup"]

        if self.together:
            steps += ["send the address and the VLAN together", there]
        else:
            if now.address != target.address or now.gateway != target.gateway:
                steps += ["give it the new address", f"find it at {target.host} in VLAN {now.vid}"]

            if now.vid != target.vid:
                steps += ["set the management VLAN", there]

        return steps + ["check that it took all of it"] + (["save on the switch"] if save else []) + ["log out"]

    def step(self):
        """Go on to the next step."""
        self.tick()
        self.now += 1
        self.seconds.append(0)
        self.began = time.monotonic()
        self.tick()

    def tick(self, *_):
        """Tell how far it is. May end the looking for the switch."""
        if self.seconds:
            self.seconds[-1] = time.monotonic() - self.began

        if self.watch and self.watch(self) and self.looking:
            raise Stopped()

    def pause(self, seconds):
        """Wait a little."""
        end = time.monotonic() + seconds

        while time.monotonic() < end:
            time.sleep(min(TICK_S, seconds))
            self.tick()

    def run(self, say, save, watch=None):
        """Do it. What was shown is checked again before.

        WATCH gets this Move about ten times a second, to show the progress.
        """
        work = self.work
        self.watch = watch
        self.steps = self.plan_steps(place_now(work.states[self.name]) or self.target, save) if self.name in work.states else ["ask the switch how it is now"]
        self.step()
        usual = work.reading, work.patience

        # Every request of the drivers calls it then
        if watch:
            work.reading, work.patience = True, self.tick

        try:
            self.do_it(say, save)
        finally:
            work.reading, work.patience = usual

    def do_it(self, say, save):
        """Do the steps."""
        work = self.work
        name = self.name
        driver = None
        usual = work.route

        try:
            driver = work.connect(name)
            state = driver.read()
            errors = self.check(state)[1]

            if errors:
                work.keep(name, state)
                raise SwitchError(" ".join(line.strip() for line in errors))

            now = place_now(state)
            self.steps = self.plan_steps(now, save)
            self.step()
            work.backup(name, driver, state, say, "before a move")

            if self.together:
                driver = self.both(driver, state, say)
            elif now.address != self.target.address or now.gateway != self.target.gateway:
                driver = self.new_address(driver, state, say)

            if now.vid != self.target.vid and not self.together:
                driver = self.new_vlan(driver, state, say)

            self.step()
            state = self.after or driver.read()
            there = place_now(state)
            work.keep(name, state)

            if there != self.target:
                raise SwitchError(f"the switch did not take all of it: it has {there.address if there else 'no address'} in VLAN {state.management_vlan} now")

            if save:
                self.step()
                driver.save()
                work.keep_saved(name, state)

            self.step()
            say(f"{name}: is at {self.target.host} in VLAN {self.target.vid}, checked" + (" and saved" if save else ", NOT saved on the switch (S saves)"))
        except SwitchError as error:
            work.failed[name] = str(error)
            raise
        finally:
            work.route = usual
            work.leave(driver)

    def both(self, driver, state, say):
        """Give it the address and the VLAN together; return the new driver."""
        target = self.target
        before = self.switch
        old = split_address(self.route().address, port_of(self.switch))
        self.step()
        say(f"{self.name}: address {target.address} and management VLAN {target.vid}, both at once")
        driver.set_place(target.host, str(target.address.netmask), target.gateway or "0.0.0.0", target.vid)
        self.write_address(state)
        found = self.find(driver, state, self.plug_s, lambda left: say(f"{self.name}: looking for it at {target.host} in VLAN {target.vid}, {left} s left"), old)

        if found:
            return found

        # A power cycle brings it back there
        self.put_back(before)

        if answers(*old):
            raise SwitchError(f"the switch answers at {old[0]} again, so it did not take the change or was restarted. Nothing was saved")

        raise SwitchError(f"the switch is not reached at {target.host} in VLAN {target.vid}{self.why}. NOTHING WAS SAVED. Switch its power off and on: it should be back at {old[0]}, which is in switches.conf again. If it is not there either, it kept the new address: then it is at {target.host} in VLAN {state.management_vlan}")

    def new_address(self, driver, state, say):
        """Give it the address, and go on there; return the new driver."""
        target = self.target
        before = self.switch
        host, port = split_address(self.route().address, port_of(self.switch))
        direct = not driver.through
        self.step()
        say(f"{self.name}: address {target.address}")
        driver.set_address(target.host, str(target.address.netmask), target.gateway or "0.0.0.0")
        self.write_address(state)
        found = self.find(driver, state, self.address_s, lambda left: say(f"{self.name}: looking for it at {target.host}, {left} s left"))

        if found:
            return found

        if direct and host != target.host and answers(host, port):
            self.put_back(before)
            raise SwitchError(f"the switch did not take the address, it is still at {host}")

        raise SwitchError(f"the switch got the address {target.host}, but it is not reached there{self.why}. It is still in VLAN {state.management_vlan} and NOTHING WAS SAVED. switches.conf has the new address: when this computer reaches it, do the move again for the rest")

    def new_vlan(self, driver, state, say):
        """Give it the management VLAN, and wait until it is reached in it."""
        target = self.target
        self.step()
        say(f"{self.name}: management VLAN {target.vid}")
        driver.set_management(target.vid)
        words = f"MOVE THE CABLE of this computer to {plug_text(state, target.vid)} (VLAN {target.vid})"

        if own_route(target.host):
            words = f"now: doas ip route del {target.host}/32 (and be in VLAN {target.vid})"

        found = self.find(driver, state, self.plug_s, lambda left: say(f"{words}, waiting {left} s"))

        if not found:
            raise SwitchError(f"the switch is not reached at {target.host} in VLAN {target.vid}{self.why}. It should be there: go into that VLAN, then r asks it and S saves. NOTHING WAS SAVED, so a restart of the switch should bring back VLAN {state.management_vlan}")

        return found

    def find(self, driver, state, seconds, tell, old=None):
        """Look for the switch until it answers; return its new driver.

        None is for when it did not, or when it is back at the OLD place. The
        lock goes on to the new driver.
        """
        self.work.close(driver.through)

        # The old session cannot be ended any more
        self.token, driver.token = driver.token, ""
        end = time.monotonic() + seconds
        self.step()
        self.looking = True

        try:
            return self.look_until(end, driver.held, state, tell, old)
        except Stopped:
            self.why = " (you stopped looking for it)"
            return None
        finally:
            self.looking = False

    def look_until(self, end, held, state, tell, old):
        """Look for it until END, a time."""
        told = None

        while True:
            # It takes a moment until the old place is gone
            self.pause(self.look_s)
            found = self.look()

            if found:
                found.held = held
                return self.same(found, state)

            left = int(end - time.monotonic())

            if left <= 0 or (old and self.answers(*old)):
                return None

            if told is None or told - left >= 30:
                tell(left)
                told = left

    def answers(self, host, port):
        """Tell whether anything answers there, and tick meanwhile."""
        return patiently(lambda: answers(host, port), LOOK_S + 1, self.tick)

    def look(self):
        """Log in at the new place; return the driver, None for no answer."""
        route = self.route()

        # If the setup uses no jump host, we can look for an answer first: that is
        # much faster than a login that fails
        if not route.via and not self.answers(*split_address(route.address, port_of(self.switch))):
            return None

        try:
            return self.work.enter(self.name)
        except Stopped:
            raise
        except (LoginError, LoginUnclear) as error:
            raise SwitchError(f"something answers at {self.target.host}, but the login failed: {error}") from error
        except SwitchError as error:
            self.why = f" ({error})"
            return self.old_session()

    def old_session(self):
        """Go on with the login from before the change, None when it is over.

        That is for a switch that lets nobody else in as long as it lasts.
        """
        driver = None

        try:
            driver = self.work.reach(self.name)
            driver.token = self.token
            driver.read()
            return driver
        except Stopped:
            raise
        except SwitchError:
            if driver:
                self.work.close(driver.through)

            return None

    def same(self, driver, state):
        """Return the driver when it is the same switch."""
        self.after = driver.read()
        there = self.after.info.get("MAC address")

        if there != state.info.get("MAC address"):
            self.work.close(driver.through)
            raise SwitchError(f"another device answers at {self.target.host}, with the MAC address {there}. NOTHING WAS SAVED on the switch")

        return driver

    def put_back(self, before):
        """Put the address from before the move into switches.conf again."""
        config = self.work.config
        config.sync()
        config.put_switch(self.name, before.address, before.options)

    def write_address(self, state):
        """Put the new address into switches.conf, and use that route only."""
        work = self.work

        # Somebody may have changed the files since the move began
        work.config.sync()
        self.switch = work.config.switches.get(self.name, self.switch)
        record = work.record(self.name)
        name = self.route().name
        routes = self.switch.routes
        used = next(route for route in routes if route.name == name)
        port = split_address(used.address)[1]
        used.address = join_address(self.target.host, port) if port else self.target.host

        # Another way that had this address before is the same now
        routes = [route for route in routes if route is used or (route.address, route.via) != (used.address, used.via)]

        try:
            work.config.put_switch(self.name, routes[0].address, {**self.switch.options, **write_routes(routes)})
        except ConfigError as error:
            raise SwitchError(f"the new address was sent to the switch, but it could not be put into switches.conf: {error}. Put {self.target.host} there by hand. NOTHING WAS SAVED on the switch") from error

        self.switch = work.config.switches[self.name]
        name = next(route.name for route in self.switch.routes if (route.address, route.via) == (used.address, used.via))
        work.route = work.taken[self.name] = name

        # What was last saved is known by the address, and is still that
        if record:
            work.put_record(self.name, dataclasses.replace(state, settings=record["settings"]), record["saved"])
        else:
            work.put_record(self.name, state, False)
