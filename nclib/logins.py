"""The logins of the switches, in one file encrypted with a master password.

The key is made from the master password with scrypt and is never written
down. AES-256-GCM encrypts the file and notices when it was changed.
"""

import base64
import hashlib
import json
import os
import threading

from .config import locked, stamp_of, write_private
from .model import ConfigError

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    # The rest of the program works without it, only nothing is remembered
    AESGCM = InvalidTag = None

FILE = "logins.enc"
MIN_MASTER = 8

# What the key is made with belongs to the version of the file: another
# setting needs another version
VERSION = 1
SCRYPT = {"n": 2 ** 16, "r": 8, "p": 2, "maxmem": 2 ** 27, "dklen": 32}


class WrongMaster(ConfigError):
    """The master password does not open the file."""


def make_key(master, salt):
    """Make the key from the master password."""
    return hashlib.scrypt(master.encode("utf-8"), salt=salt, **SCRYPT)


class Logins:
    """The file with the logins. It is closed until open or create."""

    def __init__(self, path):
        self.path = path
        self.key = None
        self.salt = None
        self.entries = {}

        # The file as it was last read, and who changes it here
        self.stamp = None
        self.lock = threading.RLock()

        # Who asks for the master password now, and how often no answer came
        self.asking = threading.RLock()
        self.unanswered = 0

        # Whether the user wants to go on without one. It is only for when
        # there is no file yet: one that is there has to be opened
        self.skipped = not self.usable

    @property
    def usable(self):
        """Tell whether the package that encrypts is installed."""
        return AESGCM is not None

    @property
    def exists(self):
        """Tell whether there is a file."""
        return os.path.exists(self.path)

    @property
    def is_open(self):
        """Tell whether the master password was given."""
        return self.key is not None

    @staticmethod
    def bound(salt):
        """Return what is not secret but may not be changed either."""
        return f"netconfig logins {VERSION} ".encode("ascii") + salt

    def load(self):
        """Return the salt, the nonce and the encrypted part of the file."""
        self.stamp = stamp_of(self.path)

        try:
            with open(self.path, encoding="ascii") as handle:
                data = json.load(handle)

            if data["version"] != VERSION:
                raise ConfigError(f"{self.path} is from another version of netconfig")

            return tuple(base64.b64decode(data[name], validate=True) for name in ("salt", "nonce", "data"))
        except (KeyError, OSError, TypeError, ValueError) as error:
            raise ConfigError(f"{self.path} cannot be read: {error}") from error

    def saved_salt(self):
        """Return what the key of the file is made with, None without a file."""
        return self.load()[0] if self.exists else None

    def decrypt(self, key, salt, nonce, data):
        """Return the logins in the encrypted part."""
        try:
            return json.loads(AESGCM(key).decrypt(nonce, data, self.bound(salt)))
        except (InvalidTag, ValueError) as error:
            raise WrongMaster("wrong master password, or the file with the logins is damaged") from error

    def open(self, master):
        """Read the file with the master password."""
        salt, nonce, data = self.load()
        key = make_key(master, salt)
        self.entries = self.decrypt(key, salt, nonce, data)
        self.key, self.salt = key, salt

    def create(self, master):
        """Use a new master password from now on, for what is known too."""
        salt = os.urandom(16)
        key = make_key(master, salt)

        with self.lock, locked("logins"):
            # With the old key what another netconfig saved is taken along
            if self.is_open:
                self.reread()
            elif self.exists:
                raise ConfigError("another netconfig chose a master password meanwhile, that one opens the logins")

            self.salt, self.key = salt, key
            self.write()

    def write(self):
        """Encrypt and write the file."""
        # A nonce may never be used twice with the same key
        nonce = os.urandom(12)
        data = AESGCM(self.key).encrypt(nonce, json.dumps(self.entries).encode("utf-8"), self.bound(self.salt))
        parts = {"salt": self.salt, "nonce": nonce, "data": data}
        text = json.dumps({"version": VERSION, **{name: base64.b64encode(part).decode("ascii") for name, part in parts.items()}})

        try:
            write_private(self.path, text + "\n")
        except OSError as error:
            raise ConfigError(f"the logins could not be saved: {error}") from error

        self.stamp = stamp_of(self.path)

    def sync(self):
        """Take in what another netconfig changed.

        When it has another master password now, that is asked for again.
        """
        if not self.is_open or stamp_of(self.path) == self.stamp:
            return

        with self.lock:
            try:
                if self.exists:
                    self.reread()
                    return
            except ConfigError:
                pass

            self.key, self.salt, self.entries = None, None, {}

    def reread(self):
        """Take in what another netconfig saved in the meantime."""
        if self.exists:
            salt, nonce, data = self.load()
            self.entries = self.decrypt(self.key, salt, nonce, data)

    def get(self, name, user):
        """Return the saved password of a user on a switch, or None."""
        entry = self.entries.get(name)
        return entry["password"] if entry and entry["user"] == user else None

    def put(self, name, user, password):
        """Save the login of a switch."""
        if self.get(name, user) != password:
            with self.lock, locked("logins"):
                self.reread()
                self.entries[name] = {"user": user, "password": password}
                self.write()

    def secret(self, name):
        """Return another saved password, like wifi:guest, or None."""
        # No switch can be called like this, so they do not get mixed up
        return self.entries.get(name, {}).get("secret")

    def put_secret(self, name, value):
        """Save another password, or remove it for None."""
        if self.secret(name) != value:
            with self.lock, locked("logins"):
                self.reread()
                self.entries.pop(name, None)

                if value is not None:
                    self.entries[name] = {"secret": value}

                self.write()

    def change(self, entries):
        """Set entries by their name, None removes one; return the former."""
        with self.lock, locked("logins"):
            self.reread()
            old = {name: self.entries.get(name) for name in entries}

            if old == entries:
                return old

            before = dict(self.entries)
            self.entries.update(entries)
            self.entries = {name: entry for name, entry in self.entries.items() if entry is not None}

            try:
                self.write()
            except ConfigError:
                self.entries = before
                raise

            return old

    def clear(self):
        """Delete the file: every login, and with it the master password."""
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise ConfigError(f"the logins could not be deleted: {error}") from error

        self.key = None
        self.salt = None
        self.entries = {}

    def forget(self, names):
        """Remove the logins of switches; return those that had one."""
        with self.lock, locked("logins"):
            self.reread()
            found = [name for name in names if self.entries.pop(name, None)]

            if found:
                self.write()

        return found
