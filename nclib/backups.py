"""The backups of the devices: one file each, encrypted when it is possible.

An encrypted one (.enc) can be opened with nothing but the master password
that was in use when it was made. So it does not depend on the file with the
logins, and stays when that one is cleared. What it is a backup of can be read
without the password, the settings can not.

Without a master password a backup is two files: .cfg is what the web page of
the device takes, .json is what the device told about itself.
"""

import base64
import dataclasses
import difflib
import io
import json
import os
import re
import tarfile
import time
import zlib

from . import logins
from .config import number_list, write_private
from .model import TAGGED, UNTAGGED, ConfigError, State
from .uci import SECRETS

VERSION = 1

# So many are kept of each device, the oldest go
KEEP = 20

STAMP = "%Y%m%d-%H%M%S"
FILE_RE = re.compile(r"(?P<name>.+)-(?P<stamp>\d{8}-\d{6})\.(?P<end>enc|cfg)")

# Where the files of a backup of OpenWrt begin that can be shown
SETTINGS = "etc/config/"
OPTION_RE = re.compile(r"(\s*(?:option|list)\s+['\"]?([A-Za-z0-9_-]+)['\"]?\s+)(.*)")
SECRET_RE = re.compile(r"(^|_)(key|pass|password|passwd|passphrase|psk|secret|token)\d*$")

# Compared in words of their own
OWN_WORDS = ("VLANs", "PVIDs", "management VLAN")


class Locked(ConfigError):
    """The master password that opens a backup is not known yet."""


class Damaged(ConfigError):
    """A backup that cannot be read, whatever the password is."""


@dataclasses.dataclass
class Backup:
    """One backup, as far as it is known without a password."""

    id: str
    name: str
    when: float
    path: str
    encrypted: bool
    size: int = 0

    # Why it was made, the address, kind, model and firmware of the device,
    # and what it had not saved then
    about: dict = dataclasses.field(default_factory=dict)

    # What is wrong with the file
    error: str = ""


def is_archive(data):
    """Tell whether a backup is a .tar.gz, like those of OpenWrt."""
    return data[:2] == b"\x1f\x8b"


def is_rules(data):
    """Tell whether a backup is a rule set of nftables."""
    return data.startswith(b"# nftables")


def file_name(backup, data):
    """Return the name for a backup as the web page of the device takes it."""
    return backup.id + (".tar.gz" if is_archive(data) else ".nft" if is_rules(data) else ".cfg")


class Backups:
    """The directory with the backups."""

    def __init__(self, directory, saved_logins):
        """SAVED_LOGINS has the key of the master password, when it is open."""
        self.directory = directory
        self.logins = saved_logins

        # The keys of earlier master passwords, by what they are made with
        self.keys = {}

    @staticmethod
    def bound(salt, about):
        """Return what is not secret but may not be changed either."""
        text = json.dumps(about, sort_keys=True, separators=(",", ":"))
        return f"netconfig backup {VERSION} ".encode("ascii") + salt + text.encode("utf-8")

    @staticmethod
    def load(path):
        """Return the parts of an encrypted file."""
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)

            if data["version"] != VERSION:
                raise Damaged(f"{path} is from another version of netconfig")

            if not isinstance(data["about"], dict):
                raise ValueError("it does not tell what it is of")

            salt, nonce, secret = (base64.b64decode(data[part], validate=True) for part in ("salt", "nonce", "data"))
            return data["about"], salt, nonce, secret
        except (KeyError, OSError, TypeError, ValueError) as error:
            raise Damaged(f"{path} cannot be read: {error}") from error

    @staticmethod
    def load_plain(path):
        """Return what is known of a backup that is not encrypted, and its state."""
        try:
            with open(path[:-4] + ".json", encoding="utf-8") as handle:
                data = json.load(handle)

            # The first versions of netconfig wrote the state alone
            if "state" not in data:
                data = {"about": {}, "state": data}

            state = data["state"]
            about = {"model": state.get("model", ""), "firmware": state.get("firmware", ""), **data["about"]}
            return about, state
        except FileNotFoundError:
            return {}, {}
        except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
            raise Damaged(f"{path[:-4]}.json cannot be read: {error}") from error

    def list(self, names=None):
        """Return the backups, of all devices or of those named, newest first."""
        found = []

        try:
            files = sorted(os.listdir(self.directory))
        except OSError:
            return []

        for file in files:
            match = FILE_RE.fullmatch(file)

            if not match or (names is not None and match["name"] not in names):
                continue

            path = os.path.join(self.directory, file)

            try:
                when = time.mktime(time.strptime(match["stamp"], STAMP))
                size = os.path.getsize(path)
            except (OSError, OverflowError, ValueError):
                continue

            backup = Backup(file[:-4], match["name"], when, path, match["end"] == "enc", size)

            # Stopped while it was being encrypted, both are there
            if not backup.encrypted and backup.id + ".enc" in files:
                continue

            try:
                backup.about = (self.load if backup.encrypted else self.load_plain)(path)[0]
            except Damaged as error:
                backup.error = str(error)

            found.append(backup)

        return sorted(found, key=lambda backup: (-backup.when, backup.name))

    def files_of(self, name):
        """Return the files of all backups of a device, also damaged ones."""
        try:
            files = sorted(os.listdir(self.directory))
        except OSError:
            return []

        return [file for file in files if re.fullmatch(re.escape(name) + r"-\d{8}-\d{6}\.(enc|cfg|json)", file)]

    def find(self, wanted):
        """Return the backup with an id; the name of a device is its newest."""
        found = self.list()
        good = next((backup for backup in found if backup.id == wanted), None) or next((backup for backup in found if backup.name == wanted), None)

        if not good:
            raise ConfigError(f"there is no backup {wanted!r} (--backups lists them)")

        return good

    def add(self, name, about, state, data):
        """Keep a new backup; encrypted when the master password was given."""
        when = int(time.time())

        # Never over another one of the same second
        while any(os.path.exists(os.path.join(self.directory, f"{name}-{time.strftime(STAMP, time.localtime(when))}{end}")) for end in (".enc", ".cfg", ".json")):
            when += 1

        base = os.path.join(self.directory, f"{name}-{time.strftime(STAMP, time.localtime(when))}")

        try:
            encrypted = self.write(base + ".enc", about, state, data)

            if not encrypted:
                write_private(base + ".json", json.dumps({"about": about, "state": state}, indent=1))
                write_private(base + ".cfg", data)
        except OSError as error:
            raise ConfigError(f"the backup could not be written: {error}") from error

        path = base + (".enc" if encrypted else ".cfg")
        return Backup(os.path.basename(base), name, when, path, encrypted, os.path.getsize(path), about)

    def write(self, path, about, state, data):
        """Encrypt a backup with the master password of now, and write it.

        Returns False, and writes nothing, when there is none.
        """
        # Another thread or netconfig can change it meanwhile
        with self.logins.lock:
            key, salt = self.logins.key, self.logins.salt

        if not key:
            return False

        text = json.dumps({"state": state, "file": base64.b64encode(data).decode("ascii")})

        # A nonce may never be used twice with the same key
        nonce = os.urandom(12)
        secret = logins.AESGCM(key).encrypt(nonce, text.encode("utf-8"), self.bound(salt, about))
        parts = {name: base64.b64encode(part).decode("ascii") for name, part in (("salt", salt), ("nonce", nonce), ("data", secret))}
        write_private(path, json.dumps({"version": VERSION, "about": about, **parts}) + "\n")
        return True

    def key_for(self, salt):
        """Return the key for a backup, None when it is not known."""
        if self.logins.is_open and salt == self.logins.salt:
            return self.logins.key

        return self.keys.get(salt)

    def salt_of(self, backup):
        """Return what the key of an encrypted backup is made with."""
        return self.load(backup.path)[1]

    def read(self, backup):
        """Return what a device told about itself then, and its backup file."""
        if not backup.encrypted:
            state = self.load_plain(backup.path)[1]

            try:
                with open(backup.path, "rb") as handle:
                    return state, handle.read()
            except OSError as error:
                raise Damaged(f"{backup.path} cannot be read: {error}") from error

        about, salt, nonce, secret = self.load(backup.path)
        key = self.key_for(salt)

        if not key:
            raise Locked(f"{backup.id} is encrypted, it needs the master password it was made with")

        return self.decrypt(backup, key, about, salt, nonce, secret)

    def decrypt(self, backup, key, about, salt, nonce, secret):
        """Open the encrypted part of a backup."""
        if not logins.AESGCM:
            raise ConfigError("encrypted backups need a package: apk add py3-cryptography")

        try:
            data = json.loads(logins.AESGCM(key).decrypt(nonce, secret, self.bound(salt, about)))
            return data["state"], base64.b64decode(data["file"], validate=True)
        except (logins.InvalidTag, KeyError, TypeError, ValueError) as error:
            raise Damaged(f"{backup.path} is damaged") from error

    def unlock(self, backup, master):
        """Try an earlier master password; tell whether it is the right one."""
        about, salt, nonce, secret = self.load(backup.path)
        key = logins.make_key(master, salt)

        try:
            self.decrypt(backup, key, about, salt, nonce, secret)
        except Damaged:
            return False

        self.keys[salt] = key
        return True

    def renew(self, key, salt):
        """Encrypt what has an old key with that of the new master password.

        Returns the backups that could not be. They, and those that are left
        when this is stopped halfway, still open with the old password.
        """
        self.keys[salt] = key
        left = []

        for backup in self.list():
            try:
                if backup.encrypted and self.salt_of(backup) == salt:
                    self.write(backup.path, backup.about, *self.read(backup))
            except (ConfigError, OSError):
                left.append(backup)

        return left

    def encrypt(self, backup):
        """Encrypt a backup that is not. The open files go when it is good."""
        state, data = self.read(backup)
        done = dataclasses.replace(backup, path=backup.path[:-4] + ".enc", encrypted=True)

        try:
            if not self.write(done.path, backup.about, state, data) or self.read(done) != (state, data):
                raise Damaged(f"{done.path} is not as it was written")
        except (ConfigError, OSError) as error:
            # The open one stays, and is the one that counts
            if os.path.exists(done.path):
                os.unlink(done.path)

            raise ConfigError(f"{backup.id} could not be encrypted: {error}") from error

        self.remove(backup)
        return done

    @staticmethod
    def remove(backup):
        """Delete a backup."""
        for path in [backup.path] + ([] if backup.encrypted else [backup.path[:-4] + ".json"]):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as error:
                raise ConfigError(f"the backup could not be deleted: {error}") from error

    def prune(self, name, spare=()):
        """Delete the oldest backups of a device; return them.

        SPARE are ids that stay. One that cannot be read is not counted, and
        not deleted either.
        """
        old = [backup for backup in self.list([name]) if not backup.error][KEEP:]
        old = [backup for backup in old if backup.id not in spare]

        for backup in old:
            self.remove(backup)

        return old


# What is different between two backups


def files_of(data):
    """Return the files in a .tar.gz by their path."""
    files = {}

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for entry in archive:
                path = entry.name.lstrip("./")

                if entry.isfile():
                    files[path] = archive.extractfile(entry).read()
                elif entry.issym():
                    files[path] = b"-> " + entry.linkname.encode("utf-8", "replace")
    except (EOFError, OSError, tarfile.TarError, zlib.error) as error:
        raise Damaged(f"the backup file is damaged: {error}") from error

    return files


def without_secrets(text, seen):
    """Return the lines of a file with a number for each secret.

    SEEN has the numbers, so another secret has another one.
    """
    lines = []

    for line in text.decode("utf-8", "replace").splitlines():
        match = OPTION_RE.fullmatch(line)

        if match and match[2] != "public_key" and (match[2] in SECRETS or SECRET_RE.search(match[2])):
            line = f"{match[1]}(secret {seen.setdefault(match[3], len(seen) + 1)})"

        # uci adds and removes empty lines as it likes
        if line.strip():
            lines.append(line.replace("\t", "    "))

    return lines


def compare_files(old, new):
    """Return what is different between two archives, as lines."""
    lines = []
    seen = {}

    for path in sorted(set(old) | set(new)):
        before, after = old.get(path), new.get(path)

        if before == after:
            continue

        what = "is new" if before is None else "is gone" if after is None else "is different"
        # Others can have secrets in them, like /etc/shadow
        if not path.startswith(SETTINGS) or None in (before, after):
            lines.append(f"/{path} {what}")
            continue

        found = list(difflib.unified_diff(without_secrets(before, seen), without_secrets(after, seen), n=3, lineterm=""))

        if found:
            lines.append(f"/{path} {what}")
            lines += ["  " + ("..." if line.startswith("@@") else line) for line in found[2:]]

    return lines


def members(vlan):
    """Return the ports of a VLAN in words."""
    words = []

    for mark, text in ((UNTAGGED, "untagged"), (TAGGED, "tagged")):
        ports = [port for port, one in vlan.ports.items() if one == mark]
        numbers = [port for port in ports if isinstance(port, int)]
        names = [number_list(numbers)] if numbers else []
        names += [str(port) for port in ports if not isinstance(port, int)]
        words += [f"{text} {','.join(names)}"] if names else []

    lags = [f"LAG {lag} {mark}" for lag, mark in sorted(vlan.lags.items())]
    return ", ".join(words + lags) or "no port"


def compare_states(old, new):
    """Return what is different in what a device told, as lines."""
    lines = []

    for what, before, after in (("firmware", old.firmware, new.firmware), ("name", old.hostname, new.hostname), ("management VLAN", old.management_vlan, new.management_vlan)):
        if before != after:
            lines.append(f"{what}: {before or '-'} -> {after or '-'}")

    for vid in sorted(set(old.vlans) | set(new.vlans)):
        before, after = old.vlans.get(vid), new.vlans.get(vid)

        if before == after:
            continue

        if not before or not after:
            lines.append(f"VLAN {vid} {(before or after).name}".rstrip() + f" {'is gone' if before else 'is new'}: {members(before or after)}")
            continue

        if before.name != after.name:
            lines.append(f"VLAN {vid}: name {before.name or '-'} -> {after.name or '-'}")

        if members(before) != members(after):
            lines += [f"VLAN {vid} {after.name}".rstrip() + ":", f"  - {members(before)}", f"  + {members(after)}"]

    for port in [port for port in new.pvids if port in old.pvids and old.pvids[port] != new.pvids[port]]:
        lines.append(f"port {port}: PVID {old.pvids[port]} -> {new.pvids[port]}")

    # JSON has text keys only
    before, after = (json.loads(json.dumps(state.settings)) for state in (old, new))
    lines += [f"{key} is different" for key in after if key not in OWN_WORDS and key != "device description" and key in before and before[key] != after[key]]
    return lines


def compare(old, new):
    """Return what is different between two backups, as lines.

    Both are what read gives. The files themselves are only looked into when
    they are archives; else it is what the device told that is compared.
    """
    if is_archive(old[1]) and is_archive(new[1]):
        return compare_files(files_of(old[1]), files_of(new[1]))

    if is_rules(old[1]) and is_rules(new[1]):
        found = difflib.unified_diff(*(one[1].decode("utf-8", "replace").splitlines() for one in (old, new)), n=3, lineterm="")
        return ["..." if line.startswith("@@") else line for line in found][2:]

    if not old[0] or not new[0]:
        raise ConfigError("nothing is known of what is in one of them")

    try:
        lines = compare_states(State.from_json(old[0]), State.from_json(new[0]))
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ConfigError(f"one of them is from another version of netconfig: {error!r}") from error

    if not lines and old[1] != new[1]:
        lines.append("Nothing that netconfig reads is different, but the files are not the same: it can be the address, QoS or the like.")

    return lines
