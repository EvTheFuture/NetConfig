"""TP-Link Omada ES switches without a controller, through their web API.

Worked out from the web pages of the ES210X-M2 firmware 1.0.1 and 1.0.4.
"""

import base64
import hashlib
import http.client
import json
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.request

from ..model import TAGGED, UNTAGGED, LoginError, LoginUnclear, State, SwitchError, Vlan
from ..routes import ANSWER_S, split_address

TIMEOUT_S = 20

# The web page asks for 8 VLANs at a time
PAGE_SIZE = 8

# Settings that are only watched for a change that was not saved
WATCHED = {
    "802.1Q VLAN": "/qvlan/vlan_switch_status",
    "MTU VLAN": "/mtu_vlan/mtu_vlan_switch_status",
    "port based VLAN": "/port_based_vlan/port_based_vlan_switch_status",
    "loop prevention": "/loop_detection/loop_prevention_status",
    "IGMP snooping": "/igmp_snooping/igmp_snooping_status",
    "mirroring": "/monitoring/mirroring_status",
}

# How the switch writes the membership of a port
MARKS = {UNTAGGED: "0", TAGGED: "1", None: "2"}

# So many wrong logins, then the switch takes none for a while
LOGIN_TRIES = 5

LOGIN_ERRORS = {
    7401: "the user name or the password is wrong",
    7402: "the user is not allowed to log in",
    7403: "too many users are logged in",
    7404: "too many users are logged in",
    7405: "the session timed out",
    7414: "the switch is managed by an Omada Controller",
}


# What the page of the system shows, by what it is called there
ABOUT = {"MAC address": "sys_mac_addr", "Serial number": "serial_number", "IP address": "sys_ipv4", "Subnet mask": "subnet", "Gateway": "gateway", "DNS server": "dns_server"}


class HttpError(SwitchError):
    """An answer with an HTTP error, and what the switch said in it."""

    def __init__(self, path, code, raw):
        super().__init__(f"{path}: HTTP {code}")
        self.code = code
        self.raw = raw


class NoAnswer(SwitchError):
    """Nothing came back, or nothing that can be read."""


def form_file(name, data):
    """Return a file as the form of a web page sends it, and its type."""
    # With the names and the order of a browser, the switch reads it itself
    boundary = "----WebKitFormBoundary" + secrets.token_hex(8)
    head = f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'
    return head.encode("ascii") + data + f"\r\n--{boundary}--\r\n".encode("ascii"), f"multipart/form-data; boundary={boundary}"


def through_tunnel(tunnel, context):
    """Return the handlers that open every address through a tunnel.

    The requests, and the certificate that is expected, stay those of the
    address of the switch.
    """
    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", tunnel.port), self.timeout)

    def connect_tls(self):
        connect(self)
        self.sock = context.wrap_socket(self.sock, server_hostname=self.host)

    plain = type("Plain", (http.client.HTTPConnection,), {"connect": connect})
    tls = type("Tls", (http.client.HTTPSConnection,), {"connect": connect_tls})

    class Http(urllib.request.HTTPHandler):
        """HTTP through the tunnel."""

        def http_open(self, req):
            """Open a request."""
            return self.do_open(plain, req)

    class Https(urllib.request.HTTPSHandler):
        """HTTPS through the tunnel."""

        def https_open(self, req):
            """Open a request."""
            return self.do_open(tls, req)

    return [Http(), Https()]


def rsa_encrypt(text, modulus_hex, exponent_hex):
    """Encrypt with RSA PKCS#1 v1.5, as firmware 1.0.4 wants it over HTTP."""
    modulus = int(modulus_hex, 16)
    size = (modulus.bit_length() + 7) // 8
    message = text.encode("ascii")

    if len(message) > size - 11:
        raise SwitchError("the RSA key of the switch is too short")

    # The padding has to be random bytes without any zero
    padding = bytes(secrets.randbelow(255) + 1 for _ in range(size - len(message) - 3))
    block = b"\x00\x02" + padding + b"\x00" + message
    cipher = pow(int.from_bytes(block, "big"), int(exponent_hex, 16), modulus)
    return base64.b64encode(cipher.to_bytes(size, "big")).decode("ascii")


class OmadaEs:
    """One switch and its login session."""

    TYPE = "omada-es"
    MAX_VLANS = 32

    # How long a restore may take, as on the web page, and how often to look
    restart_s = 240
    look_s = 3

    @staticmethod
    def PORT(switch):
        """Return the port of the web page."""
        return 443 if switch.options.get("https") == "yes" else 80

    def __init__(self, switch):
        self.switch = switch
        self.user = switch.options.get("user") or "admin"
        self.https = switch.options.get("https") == "yes"
        self.base = f"{'https' if self.https else 'http'}://{switch.address}"
        self.token = ""
        self.lag_ids = []
        self.free_ports = []
        handlers = [urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor()]

        context = ssl.create_default_context() if self.https else None

        if self.https:
            if switch.options.get("insecure") == "yes":
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

            if not switch.through:
                handlers.append(urllib.request.HTTPSHandler(context=context))

        if switch.through:
            handlers += through_tunnel(switch.through, context)

        self.opener = urllib.request.build_opener(*handlers)

    @staticmethod
    def check_name(name):
        """Return what is wrong with a VLAN name, or an empty text."""
        if re.fullmatch(r"[A-Za-z0-9_]{0,10}", name):
            return ""

        return f"the name {name!r} does not fit: at most 10 letters, digits and _"

    def probe(self, wait):
        """Look if a web page answers at all."""
        if not self.switch.through:
            try:
                socket.create_connection(split_address(self.switch.address, self.PORT(self.switch)), wait).close()
            except OSError as error:
                raise SwitchError(f"no answer: {error}") from error

        try:
            self.fetch("/", timeout=wait + ANSWER_S)
        except HttpError:
            pass
        except SwitchError as error:
            # A certificate that does not hold is an answer too
            if not isinstance(getattr(error.__cause__, "reason", None), ssl.SSLCertVerificationError):
                raise

    def fetch(self, path, body=None, timeout=TIMEOUT_S, kind="application/json;charset=utf-8"):
        """Send one request and return the raw answer.

        A BODY of bytes is sent as it is, KIND tells what it is.
        """
        if self.switch.through:
            self.switch.through.ensure()

        data = body if body is None or isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        headers = {
            "Content-Type": kind,
            "Cache-Control": "no-cache",
            "X-Requested-With": "XMLHttpRequest",
            "SourceType": "switch_web",
        }

        if self.token:
            headers["Authorization"] = self.token

        request = urllib.request.Request(self.base + path, data=data, headers=headers)

        try:
            with self.opener.open(request, timeout=timeout) as reply:
                return reply.read()
        except urllib.error.HTTPError as error:
            try:
                raw = error.read()
            except OSError:
                raw = b""

            raise HttpError(path, error.code, raw) from error
        except (OSError, http.client.HTTPException) as error:
            raise NoAnswer(f"no answer: {getattr(error, 'reason', error)}") from error

    def call(self, path, body=None, **how):
        """Send one request and return the result of its JSON answer."""
        refused = None

        try:
            raw = self.fetch(path, body, **how)
        except HttpError as error:
            # The reason can be in it, the web page looks there too
            refused = error
            raw = error.raw

        try:
            answer = json.loads(raw)
        except ValueError as error:
            raise refused or NoAnswer(f"{path}: the answer is not JSON") from error

        if not isinstance(answer, dict):
            raise refused or SwitchError(f"{path}: unexpected answer")

        code = answer.get("error_code")

        if refused and not code:
            raise refused

        if code == 7416:
            raise self.failed_login(answer.get("result") or {})

        if code in (7401, 7402):
            raise LoginError(LOGIN_ERRORS[code])

        if code:
            raise SwitchError(LOGIN_ERRORS.get(code, f"{path}: error code {code}"))

        return answer.get("result") or {}

    def failed_login(self, result):
        """Return the error for a login that the switch counted as wrong."""
        try:
            tries, wait = int(result.get("attempt") or 0), int(result.get("wait_time") or 0)
        except (AttributeError, TypeError, ValueError):
            tries, wait = 0, 0

        # While it is locked the right password is not taken either
        if tries >= LOGIN_TRIES:
            return LoginUnclear(f"locked after too many wrong logins, wait {wait} seconds before the next try")

        left = f", {LOGIN_TRIES - tries} tries left before it locks" if tries else ""
        return LoginError(f"wrong user or password, tried as {self.user}{left} (l changes it)")

    def secret(self, password):
        """Return the password in the form this firmware expects."""
        hashed = hashlib.md5(password.encode("utf-8")).hexdigest().upper()

        # Over HTTPS the hash is sent as it is, by every firmware
        if self.https:
            return hashed

        # Only newer firmware has a key. Older firmware takes the plain hash
        try:
            key = self.call("/get_rsa_key")
        except SwitchError:
            return hashed

        if key.get("nn") and key.get("ee"):
            return rsa_encrypt(hashed, key["nn"], key["ee"])

        return hashed

    def login(self, password):
        """Log in once. There is no retry, because the switch locks out."""
        body = {"login_user": self.user, "login_pwd": self.secret(password)}

        try:
            answer = self.call("/login/status", body)
        except HttpError as error:
            # Seen with a computer that may not manage the switch, so it says
            # nothing about the password
            raise LoginUnclear(f"no login (HTTP {error.code}): may this computer manage the switch? Is the address right?") from error

        self.token = answer.get("token", "")

        if not self.token:
            raise SwitchError("the login gave no token")

    def logout(self):
        """End the session on the switch."""
        if self.token:
            self.call("/show_up/logout_status", {"username": self.user, "token": self.token})
            self.token = ""

    def read_vlans(self):
        """Return the VLANs with their members, page by page."""
        vlans = {}

        for index in range(self.MAX_VLANS // PAGE_SIZE + 1):
            page = self.call("/qvlan/vlan_config_page_status", {"page": {"idx": index, "psize": PAGE_SIZE}})
            entries = page.get("vlan_list") or []
            ports = int(page["port_num"])

            for entry in entries:
                vlan = Vlan(int(entry["vid"]), entry.get("name") or "")

                # One bit for each port, the LAGs come after the last port
                for mark, key in ((UNTAGGED, "untag"), (TAGGED, "tag")):
                    mask = int(entry[key])

                    for bit in range(32):
                        if mask >> bit & 1:
                            side = vlan.ports if bit < ports else vlan.lags
                            side[bit + 1 if bit < ports else bit - ports + 1] = mark

                vlans[vlan.vid] = vlan

            if not entries or len(vlans) >= int(page["page"]["total"]):
                break

        # The other list has the ids alone: a VLAN missing here would be
        # taken for one that has to be made
        listed = {int(vlan["vid"]) for vlan in self.call("/qvlan/vlan_config_status")["vlan_list"]}

        if listed != set(vlans):
            raise SwitchError("the two VLAN lists of the switch do not agree")

        return vlans

    def watched(self):
        """Return the settings that are only compared."""
        found = {}

        for name, path in WATCHED.items():
            try:
                found[name] = self.call(path)
            except HttpError:
                # Not every model has every page
                continue

        return found

    def read(self):
        """Return the state of the switch."""
        try:
            info = self.call("/system_summary/system_information_status")
            settings = self.call("/switching/port_settings_status")
            pvids = self.call("/qvlan/port_config_status")
            lags = self.call("/lag/lag_configuration_status")
            choice = self.call("/port_list/port_and_lag_list_status")
            self.lag_ids = [int(lag["lag_id"]) for lag in choice["lag_list"]]
            self.free_ports = [int(port["port_id"]) for port in choice["port_list"]]
            enabled = self.call("/qvlan/vlan_switch_status")["qvlan_enable"] == "1"
            links = {}

            for port in settings["port_list"]:
                speed = port["port_speed_actual"]
                links[int(port["port_id"])] = "" if speed == "Link Down" else speed

            management = int(self.call("/qvlan/management_vlan_status")["management_vlan_id"]) if enabled else 1
            vlans = self.read_vlans() if enabled else {}

            # What a port does at the moment, like its speed, is no setting
            chosen = [{key: value for key, value in port.items() if key == "port_id" or key.endswith("_cfg")} for port in settings["port_list"]]

            return State(
                model=info.get("hw_ver", ""),
                firmware=info.get("fw_ver", ""),
                hostname=info.get("des", ""),
                management_vlan=management,
                vlan_enabled=enabled,
                ports=sorted(links),
                lag_ports=sorted({int(port) for lag in lags["lag_list"] for port in lag["lag_group"]}),
                links=links,
                pvids={int(port["port_id"]): int(port["pvid"]) for port in pvids["port_list"]},
                vlans=vlans,
                info={label: str(info[key]) for label, key in ABOUT.items() if info.get(key)},
                settings={
                    "VLANs": {vid: [vlan.name, vlan.ports, vlan.lags] for vid, vlan in vlans.items()},
                    "PVIDs": pvids["port_list"],
                    "management VLAN": management,
                    "LAGs": lags["lag_list"],
                    "port settings": chosen,
                    "device description": info.get("des", ""),
                    **self.watched(),
                },
            )
        except (KeyError, TypeError, ValueError) as error:
            raise SwitchError(f"an answer of the switch is not as expected: {error!r}") from error

    def backup(self):
        """Return the backup file the web page would download."""
        # The page asks this before. Firmware 1.0.4 has another question, and
        # would encrypt it with a password if it was told to
        try:
            self.call("/system_tools/get_backup_status")
        except HttpError:
            try:
                self.call("/system_tools/post_backup_status", {"is_encrypt": "0", "password": ""})
            except HttpError:
                # Then the file itself tells if it is good
                pass

        data = self.fetch("/system_tools/get_backup_file")

        if not data or data.lstrip()[:14] == b'{"error_code":':
            raise SwitchError("the switch gave no backup file")

        return data

    def restore(self, data, say):
        """Give the switch a backup file, as its web page does.

        It takes over all of its settings and restarts by itself.
        """
        self.call("/system_tools/get_restore_status")

        # Firmware 1.0.4 looks at the first bytes before it takes the rest
        try:
            body, kind = form_file("user-config.cfg", data[:100])
            answer = self.call("/system_tools/check_restore_file_chunk", body, kind=kind)
        except HttpError:
            answer = {}

        if answer.get("is_encrypted") == 1:
            raise SwitchError("this backup file is encrypted by the switch itself: export it and use the web page")

        body, kind = form_file("user-config.cfg", data)
        say("giving it the backup, do not switch it off")

        try:
            self.call("/system_tools/post_restore_file", body, kind=kind, timeout=self.restart_s)
        except NoAnswer:
            # It may have restarted already, the web page does not wait for
            # an answer either
            pass

        # The login ends with the restart
        self.token = ""
        self.wait_restart(say)

    def wait_restart(self, say):
        """Wait until the switch says that it restarted."""
        end = time.monotonic() + self.restart_s
        gone = False
        say(f"waiting for its restart, {self.restart_s // 60} minutes at most")

        while time.monotonic() < end:
            time.sleep(self.look_s)

            try:
                done = self.call("/system_tools/get_restore_loop_status", timeout=10).get("reboot")
            except NoAnswer:
                gone = True
                continue
            except SwitchError as error:
                if not gone and not isinstance(error, HttpError):
                    raise SwitchError(f"the switch did not take the backup: {error}") from error

                done = False

            # It was away and answers again: that is a restart too
            if done or gone:
                return

        raise SwitchError("not reached after the restore. It has the address of the time of the backup now" if gone else "the switch did not restart, so the backup may not be active")

    def apply(self, step):
        """Make one change."""
        if step.kind == "pvid":
            self.call("/qvlan/port_config_status", {"port_list": [step.port], "lag_list": [], "pvid": str(step.vid)})
            return

        # The members have every port in them, also those that are not in the
        # VLAN: the switch takes the list as the whole truth
        body = {
            "action": step.kind,
            "params": {
                "vlan_id": str(step.vid),
                "vlan_name": step.name,
                "port_list": [{"port_id": port, "port_status": MARKS[step.ports.get(port)]} for port in self.free_ports],
                "lag_list": [{"lag_id": lag, "port_status": MARKS[step.lags.get(lag)]} for lag in self.lag_ids],
            },
        }
        self.call("/qvlan/vlan_config_status", body)

    def save(self):
        """Do what the Save button of the web page does."""
        self.call("/show_up/save_status", {})


DRIVER = OmadaEs
