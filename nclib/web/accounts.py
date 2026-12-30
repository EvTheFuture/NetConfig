"""Who may use the web page: accounts, failed logins and sessions."""

import hashlib
import hmac
import ipaddress
import math
import os
import re
import secrets
import threading
import time

from ..config import write_private

USER_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,31}$")

# What a password is hashed with, N as a power of 2
SCRYPT = (15, 8, 1)

# Failed logins in a row before the first pause, and how long that is
TRIES = 5
PAUSE_S = 300
PAUSE_MAX_S = 3600
FORGET_S = 24 * 3600

# A session ends without use, and after the longer time in any case
IDLE_S = 30 * 60
LONGEST_S = 12 * 3600

# So long the password counts as given again
STEP_UP_S = 120


def scrypt(password, salt, power, r, p):
    """Return the hash of a password."""
    n = 2 ** power
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=n * r * 256, dklen=32)


class Users:
    """The accounts: a file of lines NAME:scrypt:N:R:P:SALT:HASH."""

    def __init__(self, path):
        self.path = path

    def load(self):
        """Return the accounts of the file, by name."""
        users = {}

        try:
            with open(self.path, encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except FileNotFoundError:
            return users

        for line in lines:
            parts = line.strip().split(":")

            if len(parts) == 7 and parts[1] == "scrypt" and USER_RE.match(parts[0]):
                users[parts[0]] = parts

        return users

    def save(self, users):
        """Write the file, for its owner alone."""
        write_private(self.path, "".join(":".join(users[name]) + "\n" for name in sorted(users)))

    def add(self, name, password):
        """Add an account, or give one a new password."""
        users = self.load()
        salt = secrets.token_bytes(16)
        users[name] = [name, "scrypt", *map(str, SCRYPT), salt.hex(), scrypt(password, salt, *SCRYPT).hex()]
        self.save(users)

    def remove(self, name):
        """Remove an account; tell whether it was there."""
        users = self.load()

        if name not in users:
            return False

        del users[name]
        self.save(users)
        return True

    def verify(self, name, password):
        """Tell whether the password is that of the account."""
        parts = self.load().get(name)

        if not parts:
            # A name without an account takes the same time
            scrypt(password, b"0123456789abcdef", *SCRYPT)
            return False

        try:
            wanted = bytes.fromhex(parts[6])
            got = scrypt(password, bytes.fromhex(parts[5]), *map(int, parts[2:5]))
        except (MemoryError, ValueError):
            return False

        return hmac.compare_digest(wanted, got)


def net_of(address):
    """Return what failed logins of an address are counted for.

    Whoever has an IPv6 address has a whole /64 of them.
    """
    ip = ipaddress.ip_address(address.partition("%")[0])

    if ip.version == 4:
        return str(ip)

    return str(ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False))


class Limiter:
    """Failed logins: after some in a row a pause, longer each time."""

    def __init__(self):
        self.lock = threading.Lock()

        # By key: how many, the time of the next try, whether that was told
        self.seen = {}

    def blocked(self, key):
        """Return the seconds until the next try, 0 for now."""
        with self.lock:
            return max(0, math.ceil(self.seen.get(key, (0, 0, False))[1] - time.time()))

    def fail(self, key):
        """Count one more failure."""
        with self.lock:
            count = self.seen.get(key, (0, 0, False))[0] + 1
            pause = min(PAUSE_S * 2 ** min(count - TRIES, 10), PAUSE_MAX_S) if count >= TRIES else 0
            self.seen[key] = (count, time.time() + pause, False)

    def first(self, key):
        """Tell whether this is the first try in a pause, for the log."""
        with self.lock:
            count, until, told = self.seen.get(key, (0, 0, True))

            if not told:
                self.seen[key] = (count, until, True)

            return not told

    def good(self, key):
        """Forget the failures, after a login that worked."""
        with self.lock:
            self.seen.pop(key, None)

    def sweep(self):
        """Forget what was long ago: there may be many addresses."""
        with self.lock:
            for key in [key for key, (_, until, _) in self.seen.items() if until + FORGET_S < time.time()]:
                del self.seen[key]


class Session:
    """One login. DESK is what it works with, KEY signs its requests."""

    def __init__(self, user, desk, key=""):
        self.user = user
        self.desk = desk
        self.key = key
        self.token = secrets.token_urlsafe(32)

        # The page sends it with every change, another page cannot know it
        self.page_token = secrets.token_urlsafe(24)
        self.made = self.used = time.time()
        self.password_until = 0

        # The key for codes that is being set up, until a code of it was typed
        self.new_totp = ""

        # The signed requests of the last minutes, none is good twice
        self.proofs = {}
        self.proofs_lock = threading.Lock()

    def fresh(self, nonce, seconds):
        """Tell whether a signed request comes for the first time."""
        now = time.time()

        with self.proofs_lock:
            if len(self.proofs) > 1000:
                self.proofs = {one: until for one, until in self.proofs.items() if until > now}

            if self.proofs.get(nonce, 0) > now:
                return False

            self.proofs[nonce] = now + seconds
            return True

    @property
    def over(self):
        """Tell whether it was not used for too long."""
        now = time.time()
        return now - self.used > IDLE_S or now - self.made > LONGEST_S


class Sessions:
    """Who is logged in. It is kept in memory only."""

    def __init__(self):
        self.lock = threading.Lock()
        self.live = {}

    def add(self, session):
        """Keep a new session."""
        with self.lock:
            self.live[session.token] = session

    def get(self, token, use=True):
        """Return the session of a token, None when it is over."""
        self.sweep()

        with self.lock:
            session = self.live.get(token or "")

            if session and use:
                session.used = time.time()

            return session

    def drop(self, session):
        """End a session. What it had opened is closed again."""
        with self.lock:
            self.live.pop(session.token, None)

        session.desk.close()

    def sweep(self):
        """End the sessions that nobody uses any more."""
        with self.lock:
            over = [session for session in self.live.values() if session.over]

        for session in over:
            self.drop(session)

    def drop_where(self, which):
        """End those that a function picks."""
        with self.lock:
            found = [session for session in self.live.values() if which(session)]

        for session in found:
            self.drop(session)

    def clear(self):
        """End all of them."""
        with self.lock:
            every = list(self.live.values())

        for session in every:
            self.drop(session)
