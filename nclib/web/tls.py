"""The certificate of the web page: one that is given, or one made here.

It is kept in one file with its key, so that a new one is there as a whole or
not at all. One made here is signed by a CA of its own, for the names of this
page and nothing else, and is made anew before it ends.
"""

import datetime
import ipaddress
import os
import re
import ssl
import tempfile
import threading

from ..config import config_dir, locked, write_private
from ..model import ConfigError

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    # Without it there is no HTTPS, the rest works
    x509 = None

CA_DAYS = 3650

# Phones refuse those that are good for longer than some 13 months
CERT_DAYS = 397
RENEW_DAYS = 30
WARN_DAYS = 14

# What is always this computer, also for the certificate made here
LOCAL = ("localhost", "127.0.0.1", "::1")

LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
NAME_RE = re.compile(rf"{LABEL}(\.{LABEL})*")
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)


def cert_file():
    """Return the path of the certificate, with its key and its chain."""
    return os.path.join(config_dir(), "web-cert.pem")


def ca_file():
    """Return the path of the CA made here, with its key."""
    return os.path.join(config_dir(), "web-ca.pem")


def needed():
    """Say what is missing for HTTPS."""
    if x509 is None:
        raise ConfigError("certificates need a package: apk add py3-cryptography")


def now():
    """Return the time of now, as certificates have it."""
    return datetime.datetime.now(datetime.timezone.utc)


def address(text):
    """Return the IP address of a text, None when it is something else."""
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def clean_names(names):
    """Return names and addresses for a certificate, those of this computer too."""
    found = []

    for name in [*names, *LOCAL]:
        name = name.lower().rstrip(".")
        ip = address(name)

        # What ends in a number is an address with a mistake in it
        if not ip and (len(name) > 253 or not NAME_RE.fullmatch(name) or name.rpartition(".")[2].isdigit()):
            raise ConfigError(f"{name!r} is neither the name of a computer nor an IP address")

        name = str(ip or name)

        if name not in found:
            found.append(name)

    return found


def general(names):
    """Return names as a certificate has them."""
    return [x509.IPAddress(address(name)) if address(name) else x509.DNSName(name) for name in names]


def names_of(cert):
    """Return the names and addresses a certificate is for."""
    try:
        found = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []

    return [name.lower() for name in found.get_values_for_type(x509.DNSName)] + [str(ip) for ip in found.get_values_for_type(x509.IPAddress)]


def days_left(cert):
    """Return for how many days a certificate is still good."""
    return (cert.not_valid_after_utc - now()).total_seconds() / 86400


def as_pem(cert):
    """Return a certificate as text."""
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    """Return a key as text. The file it goes to is for its owner alone."""
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def public(key):
    """Return a public key as bytes, to compare it."""
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def take_apart(data):
    """Return the certificate, the rest of its chain and its key.

    They may be in any order: the key tells which one is the certificate.
    """
    needed()
    certs, keys = [], []

    try:
        for match in PEM_RE.finditer(data):
            kind = match[1].decode("ascii")

            if kind == "CERTIFICATE":
                certs.append(x509.load_pem_x509_certificate(match[0]))
            elif kind.endswith("PRIVATE KEY"):
                keys.append(serialization.load_pem_private_key(match[0], None))
    except TypeError as error:
        raise ConfigError("the key has a password: remove it first, with openssl pkey") from error
    except Exception as error:
        raise ConfigError(f"this is damaged, or of an unknown kind: {error}") from error

    if not certs or len(keys) != 1:
        raise ConfigError(f"a certificate and its key are needed, as PEM: found were {len(certs)} certificates and {len(keys)} keys")

    wanted = public(keys[0].public_key())
    cert = next((one for one in certs if public(one.public_key()) == wanted), None)

    if not cert:
        raise ConfigError("the key does not belong to the certificate")

    return cert, [one for one in certs if one != cert], keys[0]


def read(path):
    """Return a file taken apart, None when there is none."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        return None

    try:
        return take_apart(data)
    except ConfigError as error:
        raise ConfigError(f"{path}: {error}") from error


def context_of(path):
    """Return what TLS connections are made with."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])

    try:
        context.load_cert_chain(path, password=lambda: "")
    except ssl.SSLError as error:
        raise ConfigError(f"the certificate cannot be used: {error.reason or error}") from error

    return context


def install(data):
    """Keep a certificate that was given; return it and its chain."""
    cert, chain, key = take_apart(data)

    if not names_of(cert):
        raise ConfigError("the certificate names no host (subjectAltName), browsers would refuse it")

    if days_left(cert) <= 0:
        raise ConfigError(f"the certificate ended on {cert.not_valid_after_utc:%Y-%m-%d}")

    if cert.not_valid_before_utc > now():
        raise ConfigError(f"the certificate is not good before {cert.not_valid_before_utc:%Y-%m-%d %H:%M} UTC")

    data = b"".join(map(as_pem, [cert, *chain])) + key_pem(key)
    os.makedirs(config_dir(), mode=0o700, exist_ok=True)

    # What the server cannot use does not replace what it has
    with tempfile.NamedTemporaryFile(dir=config_dir(), prefix=".web-cert-") as handle:
        handle.write(data)
        handle.flush()
        context_of(handle.name)

    with locked("web-cert"):
        write_private(cert_file(), data)

    return cert, chain


def sign(subject, key, issuer, issuer_key, days, extensions):
    """Return a certificate."""
    # Clocks differ a little
    start = now() - datetime.timedelta(hours=1)
    builder = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(start).not_valid_after(start + datetime.timedelta(days=days))
    extensions = [
        *extensions,
        (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False),
    ]

    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)

    return builder.sign(issuer_key, hashes.SHA256())


def usage(**wanted):
    """Return what a key may be used for."""
    every = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: wanted.get(name, False) for name in every})


def make_ca(names):
    """Return a new CA that is good for some names only, and its key.

    Devices are told to trust it, so whoever gets hold of its key must not be
    able to pose as anything but this page.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"netconfig {names[0]}"[:64])])
    allowed = [x509.IPAddress(ipaddress.ip_network(address(name))) if address(name) else x509.DNSName(name) for name in names]
    return sign(subject, key, subject, key, CA_DAYS, [
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (usage(key_cert_sign=True, crl_sign=True), True),
        (x509.NameConstraints(allowed, None), True),
    ]), key


def covers(ca, names):
    """Tell whether a CA is good for names, and for long enough."""
    allowed = ca.extensions.get_extension_for_class(x509.NameConstraints).value.permitted_subtrees
    hosts = [one.value for one in allowed if isinstance(one, x509.DNSName)]
    nets = [one.value for one in allowed if isinstance(one, x509.IPAddress)]

    def there(name):
        """Tell whether one name is allowed."""
        ip = address(name)
        return any(ip in net for net in nets) if ip else any(name == host or name.endswith("." + host) for host in hosts)

    return days_left(ca) > CERT_DAYS and all(map(there, names))


def write_own(names, ca, ca_key):
    """Write a new certificate of the CA made here, and return it."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0][:64])])
    cert = sign(subject, key, ca.subject, ca_key, CERT_DAYS, [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (usage(digital_signature=True), True),
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
        (x509.SubjectAlternativeName(general(names)), False),
    ])
    write_private(cert_file(), as_pem(cert) + key_pem(key))
    return cert


def make(names):
    """Make a certificate; return it, the CA and whether that is a new one."""
    needed()
    names = clean_names(names)

    with locked("web-cert"):
        found = read(ca_file())
        new = not found or not covers(found[0], names)

        if new:
            ca, ca_key = make_ca(names)
            write_private(ca_file(), as_pem(ca) + key_pem(ca_key))
        else:
            ca, _, ca_key = found

        return write_own(names, ca, ca_key), ca, new


def signed_by(cert, ca):
    """Tell whether a certificate is one of a CA."""
    try:
        cert.verify_directly_issued_by(ca)
    except Exception:
        return False

    return True


def own_ca(cert):
    """Return the CA made here when the certificate is one of it, else None."""
    found = read(ca_file())
    return found[0] if found and signed_by(cert, found[0]) else None


def renew():
    """Make the certificate anew when it is one made here that ends soon."""
    with locked("web-cert"):
        found, made = read(cert_file()), read(ca_file())

        if not found or not made or days_left(found[0]) > RENEW_DAYS or not signed_by(found[0], made[0]):
            return False

        # A CA at its own end needs a new one, and that is for the user to
        # say: every phone has to be told to trust it
        if days_left(made[0]) <= CERT_DAYS:
            return False

        write_own(names_of(found[0]), made[0], made[2])
        return True


def remove():
    """Remove the certificate and the CA; tell whether there was any."""
    found = False

    with locked("web-cert"):
        for path in (cert_file(), ca_file()):
            if os.path.exists(path):
                os.unlink(path)
                found = True

    return found


def fingerprint(cert):
    """Return the SHA-256 of a certificate as phones and browsers show it."""
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


class Tls:
    """The certificate a running server has. A new file is taken by itself."""

    def __init__(self):
        needed()
        self.lock = threading.Lock()
        self.stamp = None
        self.warned = 0
        self.refresh()

    @staticmethod
    def there():
        """Tell whether there is a certificate."""
        return os.path.exists(cert_file())

    def refresh(self):
        """Renew, and take a file that changed; tell whether there was one."""
        renew()
        found = os.stat(cert_file())
        stamp = (found.st_mtime_ns, found.st_ino, found.st_size)

        if stamp == self.stamp:
            return False

        cert = read(cert_file())[0]
        context, ca = context_of(cert_file()), own_ca(cert)

        with self.lock:
            self.context, self.cert, self.names = context, cert, names_of(cert)
            self.ca = as_pem(ca) if ca else None
            self.stamp = stamp
            self.warned = 0

        return True

    def warning(self):
        """Return a text once a day when the certificate ends soon."""
        left = days_left(self.cert)
        today = now().toordinal()

        if left > WARN_DAYS or self.warned == today:
            return ""

        self.warned = today
        return f"the certificate {'ends' if left > 0 else 'ended'} on {self.cert.not_valid_after_utc:%Y-%m-%d}, and no new one was installed"

    def serves(self, name):
        """Tell whether a name or an address is one of the certificate."""
        with self.lock:
            return name in self.names or "*." + name.partition(".")[2] in self.names
