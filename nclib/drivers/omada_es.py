"""TP-Link Omada ES switches without a controller, through their web API.

Worked out from the web pages of the ES210X-M2 firmware 1.0.1 and 1.0.4.
"""

import base64
import hashlib
import json
import re
import secrets
import time

from .. import detect
from ..model import TAGGED, UNTAGGED, LoginError, LoginUnclear, State, SwitchError, Vlan
from ..webswitch import HttpError, NoAnswer, WebSwitch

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

# Seconds for an answer after which the switch may be somewhere else
LAST_S = 4

# Where the address and the management VLAN are set
ADDRESS = "/system_summary/ip_settings_status"
MANAGEMENT = "/qvlan/management_vlan_status"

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


def form_file(name, data):
    """Return a file as the form of a web page sends it, and its type."""
    # With the names and the order of a browser, the switch reads it itself
    boundary = "----WebKitFormBoundary" + secrets.token_hex(8)
    head = f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'
    return head.encode("ascii") + data + f"\r\n--{boundary}--\r\n".encode("ascii"), f"multipart/form-data; boundary={boundary}"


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


class OmadaEs(WebSwitch):
    """One switch and its login session."""

    TYPE = "omada-es"
    LABEL = "TP-Link Omada ES switch"
    MAX_VLANS = 32

    # How long a restore may take, as on the web page, and how often to look
    restart_s = 240
    look_s = 3

    def __init__(self, switch):
        super().__init__(switch)
        self.token = ""
        self.lag_ids = []
        self.free_ports = []

    @staticmethod
    def recognise(seen):
        """Tell if it is one: the first page of all of them is the same."""
        page = seen.page()
        return detect.SURE if b"<title>Easy Managed Switch</title>" in page and b"js/main.js" in page else 0

    @staticmethod
    def check_name(name):
        """Return what is wrong with a VLAN name, or an empty text."""
        if re.fullmatch(r"[A-Za-z0-9_]{0,10}", name):
            return ""

        return f"the name {name!r} does not fit: at most 10 letters, digits and _"

    def headers(self, path, body):
        """Return the headers of a request, like those of the web page."""
        headers = {
            "Content-Type": "application/json;charset=utf-8",
            "Cache-Control": "no-cache",
            "X-Requested-With": "XMLHttpRequest",
            "SourceType": "switch_web",
        }

        if self.token:
            headers["Authorization"] = self.token

        return headers

    def call(self, path, body=None, **how):
        """Send one request and return the result of its JSON answer."""
        refused = None
        data = body if body is None or isinstance(body, bytes) else json.dumps(body).encode("utf-8")

        try:
            raw = self.fetch(path, data, **how)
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
            # If the setup limits which computers may manage the switch, it
            # answers others like this, so it says nothing about the password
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

            management = int(self.call(MANAGEMENT)["management_vlan_id"]) if enabled else 1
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

    def set_address(self, address, mask, gateway):
        """Give the switch a fixed address. It answers there from then on."""
        self.last_call(ADDRESS, self.address_body(address, mask, gateway))

    def address_body(self, address, mask, gateway):
        """Return what sets the address."""
        now = self.call(ADDRESS)
        return {"dhcp_settings": "0", "auto_dns": "0", "ip_address": address, "subnet_mask": mask, "default_gateway": gateway, "dns_server": now.get("dns_server") or "0.0.0.0"}

    def set_management(self, vid):
        """Let the switch be managed from another VLAN only."""
        self.last_call(MANAGEMENT, {"management_vlan_id": str(vid)})

    def set_place(self, address, mask, gateway, vid):
        """Set both without being reached in between.

        The VLAN is sent first: when the switch takes that one only, a restart
        takes it back. In which order it does them is up to the switch, both
        are there by then.
        """
        bodies = {MANAGEMENT: {"management_vlan_id": str(vid)}, ADDRESS: self.address_body(address, mask, gateway)}

        # Only asking, to see that it takes two requests together
        for raw in self.at_once([(path, None) for path in bodies]):
            if raw is None or b'"error_code"' not in raw:
                raise SwitchError("the switch does not take two requests at once, so nothing was changed")

        self.at_once([(path, json.dumps(body).encode("utf-8")) for path, body in bodies.items()], LAST_S)

    def last_call(self, path, body):
        """Send what may end the connection before the answer is here."""
        try:
            self.call(path, body, timeout=LAST_S)
        except NoAnswer:
            pass

    def enable_vlans(self):
        """Turn on 802.1Q VLAN, and wait for it as the web page does."""
        path = "/qvlan/vlan_switch_status"
        end = time.monotonic() + self.restart_s

        try:
            self.call(path, {"qvlan_enable": "1"})
        except NoAnswer:
            pass

        while True:
            try:
                if self.call(path, timeout=10).get("qvlan_enable") == "1":
                    return
            except NoAnswer:
                pass

            if time.monotonic() > end:
                raise SwitchError("the switch did not turn on 802.1Q VLAN")

            time.sleep(self.look_s)

    def apply(self, step):
        """Make one change."""
        if step.kind == "8021q":
            self.enable_vlans()
            return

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
