"""What makes a login stronger than a password.

- A code from an app (TOTP, RFC 6238), with recovery codes for a lost phone.
- Passkeys (WebAuthn), which are a login of their own.
- A key pair of the browser. The browser never gives its private half away, and
  signs every request with it, so a copied cookie is of no use elsewhere. The
  same key is what a remembered browser logs in with: no cookie does that.

The keys need py3-cryptography. Without it there are codes only.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import shutil
import subprocess
import time
import urllib.parse

from ..config import locked, write_private
from ..model import ConfigError

try:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.serialization import load_der_public_key
except ImportError:
    ec = None

# A code is good for this long, and one step earlier or later
STEP_S = 30

# How many recovery codes there are
CODES = 10

# A remembered browser is forgotten without use, and after the longer time anyway
UNUSED_S = 30 * 24 * 3600
REMEMBER_S = 90 * 24 * 3600
BROWSERS = 20

# How far the time of a signed request may be off
PROOF_S = 60

# So long a passkey may take to answer
CHALLENGE_S = 300

# What the authenticator says: somebody was there, and it knew who
PRESENT, VERIFIED = 1, 4


def usable():
    """Tell whether the package for the keys is installed."""
    return ec is not None


def pack(data):
    """Return bytes as base64 for a URL."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unpack(text):
    """Return the bytes of such a text."""
    if not isinstance(text, str) or len(text) > 8192 or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("no base64")

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# Codes

def totp(key, step):
    """Return the code of a step in time."""
    digest = hmac.new(base64.b32decode(key), step.to_bytes(8, "big"), hashlib.sha1).digest()
    start = digest[-1] & 15
    return f"{(int.from_bytes(digest[start:start + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def step_of(key, code, last=0):
    """Return the step a code belongs to, None when it is wrong or was used."""
    now = int(time.time() // STEP_S)
    found = None

    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp(key, step), code) and step > last:
            found = step

    return found


def totp_link(key, user, host):
    """Return the address that an app takes the key from."""
    label = urllib.parse.quote(f"netconfig:{user}@{host}")
    return f"otpauth://totp/{label}?secret={key}&issuer=netconfig"


def qr_rows(text):
    """Return a QR code as rows of 0 and 1, none without the package for it."""
    if not shutil.which("qrencode"):
        return []

    # The key goes in through its input, a command line can be seen
    done = subprocess.run(["qrencode", "-t", "ASCII", "-m", "2"], input=text, capture_output=True, text=True, check=False)

    # Every dot is two signs wide
    return ["".join("1" if char == "#" else "0" for char in row[::2]) for row in done.stdout.splitlines()]


def plain_code(code):
    """Return a code without what makes it easier to read."""
    return re.sub(r"[\s-]", "", code).lower()


def code_sum(code):
    """Return what is kept of a recovery code."""
    return hashlib.sha256(plain_code(code).encode("utf-8")).hexdigest()


# The key of a browser

def browser_id(key):
    """Return the short name of the key of a browser."""
    return hashlib.sha256(key.encode("ascii")).hexdigest()[:24]


def browser_key(key):
    """Return the public key of a browser, or raise ValueError."""
    public = public_key(key)

    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise ValueError("not a key of this kind")

    return public


def public_key(key):
    """Return a public key from its text, or raise ValueError."""
    try:
        return load_der_public_key(unpack(key))
    except (TypeError, UnsupportedAlgorithm) as error:
        raise ValueError("no key") from error


def signed_text(method, path, when, nonce, body):
    """Return what a browser signs of a request."""
    return "\n".join(("netconfig-request", method, path, when, nonce, hashlib.sha256(body).hexdigest())).encode("utf-8")


def check_proof(key, proof, method, path, body):
    """Return (time, nonce) of a request signed by the key, or raise ValueError.

    Whether the time is right is for the caller to say.
    """
    when, nonce, signature = proof.split(".")
    raw = unpack(signature)

    if not re.fullmatch(r"[0-9]{1,12}", when) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", nonce) or len(raw) != 64:
        raise ValueError("no proof")

    # A browser gives the two numbers one after the other
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))

    try:
        browser_key(key).verify(der, signed_text(method, path, when, nonce, body), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as error:
        raise ValueError("not signed by this key") from error

    return int(when), nonce


def browser_name(agent):
    """Return in words which browser this is, as it says itself."""
    browsers = (("Edg", "Edge"), ("OPR/", "Opera"), ("SamsungBrowser", "Samsung Internet"), ("Firefox", "Firefox"), ("FxiOS", "Firefox"), ("Chrome", "Chrome"), ("CriOS", "Chrome"), ("Safari", "Safari"))
    systems = (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"), ("Mac OS", "macOS"), ("CrOS", "ChromeOS"), ("Linux", "Linux"))
    browser = next((name for part, name in browsers if part in agent), "A browser")
    system = next((name for part, name in systems if part in agent), "")
    return f"{browser} on {system}" if system else browser


# Passkeys

class Challenges:
    """What a passkey has to sign. Only the used ones have to be remembered."""

    def __init__(self):
        self.secret = secrets.token_bytes(32)
        self.used = {}

    def tag(self, purpose, head):
        """Return the part that nobody else can make."""
        return hmac.new(self.secret, purpose.encode("utf-8") + b"\0" + head, hashlib.sha256).digest()

    def new(self, purpose):
        """Return a new one."""
        head = int(time.time()).to_bytes(8, "big") + secrets.token_bytes(16)
        return pack(head + self.tag(purpose, head))

    def take(self, purpose, text):
        """Use one up; raise ValueError when it is not good any more."""
        raw = unpack(text)
        now = time.time()

        # One that is too old needs no remembering
        self.used = {one: until for one, until in self.used.items() if until > now}

        if len(raw) != 56 or not hmac.compare_digest(raw[24:], self.tag(purpose, raw[:24])) or int.from_bytes(raw[:8], "big") + CHALLENGE_S < now or raw in self.used:
            raise ValueError("this took too long")

        self.used[raw] = now + CHALLENGE_S


def passkey_host(host):
    """Return the name a passkey is made for, "" when there can be none.

    HOST is the one of a request, with the port. A passkey needs a name.
    """
    name = urllib.parse.urlsplit("//" + host).hostname or ""

    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name

    return ""


def check_client(answer, kind, purpose, challenges, origins, host):
    """Check what the browser says a passkey was asked for; return it raw."""
    raw = unpack(answer.get("client"))
    client = json.loads(raw)

    if not isinstance(client, dict) or client.get("type") != kind or client.get("crossOrigin") is True:
        raise ValueError("not what was asked")

    origin = client.get("origin")

    if origin not in origins or urllib.parse.urlsplit(origin).hostname != host:
        raise ValueError("a passkey for another page")

    challenges.take(purpose, client.get("challenge"))
    return raw


def check_data(answer, host):
    """Check what the passkey itself says; return it raw, and its counter."""
    raw = unpack(answer.get("data"))

    if len(raw) < 37 or not hmac.compare_digest(raw[:32], hashlib.sha256(host.encode("utf-8")).digest()):
        raise ValueError("a passkey for another page")

    if raw[32] & (PRESENT | VERIFIED) != PRESENT | VERIFIED:
        raise ValueError("the passkey did not ask who you are")

    return raw, int.from_bytes(raw[33:37], "big")


def new_passkey(answer, purpose, challenges, origins, host):
    """Return the entry of a passkey that was just made, or raise ValueError."""
    check_client(answer, "webauthn.create", purpose, challenges, origins, host)
    _, count = check_data(answer, host)
    unpack(answer.get("id"))

    if not isinstance(public_key(answer.get("key")), (ec.EllipticCurvePublicKey, rsa.RSAPublicKey)):
        raise ValueError("a passkey of a kind that is not known here")

    return {"id": answer["id"], "key": answer["key"], "host": host, "count": count}


def check_passkey(entry, answer, purpose, challenges, origins, host):
    """Return the new counter of a passkey that signed, or raise ValueError."""
    client = check_client(answer, "webauthn.get", purpose, challenges, origins, host)
    raw, count = check_data(answer, host)
    text = raw + hashlib.sha256(client).digest()
    key = public_key(entry["key"])

    if entry["host"] != host:
        raise ValueError("a passkey for another page")

    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(unpack(answer.get("signature")), text, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(unpack(answer.get("signature")), text, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as error:
        raise ValueError("not signed by this passkey") from error

    # Many always say 0. One that counts and goes back was copied
    if (count or entry["count"]) and count <= entry["count"]:
        raise ValueError("this passkey was used in a copy of it")

    return count


# What is kept

class Strong:
    """The file with all of that, for each account."""

    def __init__(self, path):
        self.path = path

    def load(self):
        """Return what the accounts have, by name."""
        try:
            with open(self.path, encoding="utf-8") as handle:
                accounts = json.load(handle)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as error:
            # Going on without it would let a password alone in
            raise ConfigError(f"{self.path} cannot be read, so nobody can log in: {error}") from error

        if not isinstance(accounts, dict):
            raise ConfigError(f"{self.path} cannot be read, so nobody can log in")

        return accounts

    def of(self, user):
        """Return what one account has."""
        return {"totp": None, "codes": [], "passkeys": [], "browsers": [], **self.load().get(user, {})}

    def change(self, user, how):
        """Change what an account has with a function, and return its answer."""
        with locked("web-strong"):
            accounts = self.load()
            one = {"totp": None, "codes": [], "passkeys": [], "browsers": [], **accounts.get(user, {})}
            answer = how(one)

            # Without another factor there is nothing to recover
            if not one["totp"] and not one["passkeys"]:
                one["codes"] = []

            accounts[user] = one
            write_private(self.path, json.dumps(accounts, indent=1) + "\n")
            return answer

    def remove(self, user):
        """Forget all of an account."""
        with locked("web-strong"):
            accounts = self.load()

            if user in accounts:
                del accounts[user]
                write_private(self.path, json.dumps(accounts, indent=1) + "\n")


    def forget_browsers(self, user):
        """Let every browser of an account log in again."""
        if self.of(user)["browsers"]:
            self.change(user, lambda one: one.update(browsers=[]))

    def needs_second(self, user):
        """Tell whether the password alone is not enough."""
        one = self.of(user)
        return bool(one["totp"] or one["passkeys"])

    def take_code(self, user, code):
        """Use a code up; return how it was, "" for a wrong one."""
        code = plain_code(code)

        def how(one):
            """Look for it among the two kinds."""
            if one["totp"] and re.fullmatch(r"[0-9]{6}", code):
                step = step_of(one["totp"]["key"], code, one["totp"]["step"])

                if step:
                    one["totp"]["step"] = step
                    return "code"

            total = code_sum(code)

            if total in one["codes"]:
                one["codes"].remove(total)
                return "recovery code"

            return ""

        return self.change(user, how)

    @staticmethod
    def new_codes(one):
        """Give an account new recovery codes, and return them."""
        codes = ["-".join((text[:5], text[5:])) for text in (base64.b32encode(secrets.token_bytes(10)).decode("ascii").lower()[:10] for _ in range(CODES))]
        one["codes"] = [code_sum(code) for code in codes]
        return codes

    def recovery(self, user):
        """Replace the recovery codes of an account."""
        return self.change(user, self.new_codes)

    def set_totp(self, user, key, step):
        """Take codes of a key from now on; return new recovery codes, or none."""

        def how(one):
            """Put the key in."""
            one["totp"] = {"key": key, "step": step}
            return [] if one["codes"] else self.new_codes(one)

        return self.change(user, how)

    def add_passkey(self, user, entry):
        """Take a passkey from now on; return new recovery codes, or none."""

        def how(one):
            """Put it in."""
            one["passkeys"].append({**entry, "made": int(time.time()), "used": 0})
            return [] if one["codes"] else self.new_codes(one)

        return self.change(user, how)

    def find_passkey(self, wanted):
        """Return the account and the entry of a passkey."""
        for user, one in self.load().items():
            for entry in one.get("passkeys", []):
                if entry["id"] == wanted:
                    return user, entry

        return None, None

    def use_passkey(self, user, wanted, count):
        """Write down that a passkey was used."""

        def how(one):
            """Find it again, the file may be another one by now."""
            for entry in one["passkeys"]:
                if entry["id"] == wanted:
                    entry.update(count=count, used=int(time.time()))

        self.change(user, how)

    def find_browser(self, key):
        """Return the account that a browser is remembered for, or None."""
        now = time.time()

        for user, one in self.load().items():
            for entry in one.get("browsers", []):
                if entry["key"] == key and now - entry["used"] < UNUSED_S and now - entry["made"] < REMEMBER_S:
                    return user

        return None

    def use_browser(self, user, key, address):
        """Write down that a browser came back."""

        def how(one):
            """Find it again."""
            for entry in one["browsers"]:
                if entry["key"] == key:
                    entry.update(used=int(time.time()), address=address)

        self.change(user, how)

    def forget_key(self, key):
        """Do not remember a browser any more, whoever it was for."""
        for user, one in self.load().items():
            if any(entry["key"] == key for entry in one.get("browsers", [])):
                self.change(user, lambda now: now.update(browsers=[entry for entry in now["browsers"] if entry["key"] != key]))

    def remember(self, user, key, name, address):
        """Remember a browser for an account."""
        now = int(time.time())

        def how(one):
            """Put it in, the oldest ones make room."""
            kept = [entry for entry in one["browsers"] if now - entry["used"] < UNUSED_S and now - entry["made"] < REMEMBER_S]
            kept = sorted(kept, key=lambda entry: entry["used"])[-(BROWSERS - 1):]
            one["browsers"] = [*kept, {"key": key, "name": name, "address": address, "made": now, "used": now}]

        self.change(user, how)
