"""What a browser signs with, for the tests: its key, and a passkey."""

import hashlib
import json
import secrets
import time

from nclib.web import strong

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    ec = None


def text_of(key):
    """Return the public half as the page sends it."""
    return strong.pack(key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


class Key:
    """The key pair of a browser."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1()) if ec else None
        self.text = text_of(self.key) if ec else ""

    def proof(self, method, path, body="", late=0):
        """Sign a request."""
        if not ec:
            return ""

        when, nonce = str(int(time.time()) + late), secrets.token_urlsafe(16)
        numbers = decode_dss_signature(self.key.sign(strong.signed_text(method, path, when, nonce, body.encode("utf-8")), ec.ECDSA(hashes.SHA256())))
        return f"{when}.{nonce}.{strong.pack(b''.join(number.to_bytes(32, 'big') for number in numbers))}"


class Passkey:
    """A passkey in a phone."""

    def __init__(self, origin, host="localhost"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = strong.pack(secrets.token_bytes(16))
        self.origin = origin
        self.host = host
        self.count = 0

    def parts(self, kind, challenge, flags):
        """Return what the browser and the phone say."""
        self.count += 1
        client = json.dumps({"type": kind, "challenge": challenge, "origin": self.origin}).encode("utf-8")
        data = hashlib.sha256(self.host.encode("utf-8")).digest() + bytes([flags]) + self.count.to_bytes(4, "big")
        return client, data

    def make(self, ask, flags=5):
        """Return what the page sends about a new passkey."""
        client, data = self.parts("webauthn.create", ask["challenge"], flags)
        return {"id": self.name, "client": strong.pack(client), "data": strong.pack(data), "key": text_of(self.key)}

    def sign(self, ask, flags=5, kind="webauthn.get"):
        """Return what the page sends for a login."""
        client, data = self.parts(kind, ask["challenge"], flags)
        signature = self.key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": self.name, "client": strong.pack(client), "data": strong.pack(data), "signature": strong.pack(signature)}
