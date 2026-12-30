#!/usr/bin/env python3
"""A stand-in for an ES210X-M2 with firmware 1.0.1, as far as it is known."""

import copy
import hashlib
import http.server
import json
import re
import threading

PORTS = 10


class FakeSwitch:
    """The settings of a switch and a web server that changes them."""

    def __init__(self, hostname, vlans, pvids=None, password="Secret-12345"):
        self.hostname = hostname
        self.password = password
        self.vlans = vlans
        self.pvids = {port: 1 for port in range(1, PORTS + 1)}
        self.pvids.update(pvids or {})
        self.links = {9: "10Gbps"}
        self.management = 20
        self.user = "admin"
        self.igmp = "1"
        self.refusal = b'{"error_code": 7401}'
        self.refusal_code = 200
        self.saved = 0
        self.logins = 0

        # With one session only, nobody else gets in before the logout
        self.one_session = False
        self.session = False
        self.writes = []
        self.ignore_writes = False
        self.lose_after = None
        self.no_backup = False

        # Firmware 1.0.4 asks about backups in another way
        self.newer = False
        self.backups = {}
        self.restored = 0
        self.refuse_restore = False
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            """Hand every request to the switch."""

            def log_message(self, *args):
                """Stay quiet."""

            def do_GET(self):
                """Answer a question."""
                owner.answer(self, None)

            def do_POST(self):
                """Answer a question or make a change."""
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                form = re.fullmatch("multipart/form-data; boundary=(.+)", self.headers["Content-Type"])
                owner.answer(self, owner.file_in(raw, form[1]) if form else json.loads(raw))

        self.handler = Handler
        self.busy = threading.Lock()
        self.server = None
        self.open = False
        self.serve("127.0.0.1", 0)
        self.address = f"127.0.0.1:{self.server.server_port}"

        # Where it is managed; HERE is the VLAN with the computer of the
        # tests, None when that does not count
        self.enabled = True
        self.place = {"dhcp_settings": "1", "auto_dns": "1", "ip_address": "10.0.0.1", "subnet_mask": "255.255.255.0", "default_gateway": "", "dns_server": "0.0.0.0"}
        self.here = None

        # The only places it is reached at, as (address, VLAN)
        self.seen = ()
        self.ignore_places = False
        self.after_enable = {port: "U" for port in range(1, PORTS + 1)}

    def serve(self, host, port):
        """Listen at an address."""
        self.server = http.server.ThreadingHTTPServer((host, port), self.handler)
        self.open = True
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def go(self):
        """Be where the settings say, or not be there."""
        host, port = self.server.server_address
        wanted = self.place["ip_address"] if self.here in (None, self.management) else ""

        if self.seen and (wanted, self.management) not in self.seen:
            wanted = ""

        # A new one at the same place could find it still in use
        if self.open and host == wanted:
            return

        if self.open:
            self.server.shutdown()
            self.server.server_close()
            self.open = False

        if wanted:
            self.serve(wanted, port)

    def plug(self, vid):
        """Bring the computer of the tests into another VLAN."""
        self.here = vid
        self.go()

    @staticmethod
    def file_in(raw, boundary):
        """Return the file in a form, which has to be like that of a browser."""
        head, _, rest = raw.partition(b"\r\n\r\n")
        assert head.startswith(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename='.encode())
        data, _, end = rest.rpartition(f"\r\n--{boundary}--\r\n".encode())
        assert end == b""
        return data

    def system_tools(self, path, body):
        """Return the raw answer about backups and restores."""
        if path == "/system_tools/get_backup_status" and not self.newer:
            return b'{"error_code": 0}'

        if path == "/system_tools/post_backup_status" and self.newer:
            assert body == {"is_encrypt": "0", "password": ""}
            return b'{"error_code": 0}'

        if path == "/system_tools/get_restore_status":
            return b'{"error_code": 0, "result": {}}'

        if path == "/system_tools/check_restore_file_chunk" and self.newer:
            assert len(body) <= 100
            return b'{"error_code": 0, "result": {"is_encrypted": 2}}'

        if path == "/system_tools/get_backup_file":
            if self.no_backup:
                return b'{"error_code":1}'

            data = f"BACKUP {len(self.backups)}".encode()
            self.backups[data] = copy.deepcopy((self.vlans, self.pvids, self.password))
            return data

        if path == "/system_tools/post_restore_file":
            if self.refuse_restore or body not in self.backups:
                return b'{"error_code": 1}'

            self.vlans, self.pvids, self.password = copy.deepcopy(self.backups[body])
            self.restored += 1
            return b'{"error_code": 0}'

        return None

    def answer(self, handler, body):
        """Send what the switch says to one request."""
        lost = self.lose_after is not None and len(self.writes) >= self.lose_after

        # A switch does one thing after the other too
        with self.busy:
            raw = b"" if lost else self.reply(handler.path, body, handler.headers.get("Authorization"))

        if raw is None or lost:
            handler.send_error(404 if raw is None else 500)
            return

        handler.send_response(self.refusal_code if raw == self.refusal else 200)
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)

    def reply(self, path, body, token):
        """Return the raw answer, None for a path the switch does not have."""
        if path == "/get_rsa_key":
            return None

        if path == "/":
            return b'<!doctype html><html><head><title>Easy Managed Switch</title><script defer="defer" src="js/main.js"></script></head><body><div id="app"></div></body></html>'

        if path == "/login/status":
            self.logins += 1
            good = hashlib.md5(self.password.encode()).hexdigest().upper()

            if body["login_user"] != self.user or body["login_pwd"] != good:
                return self.refusal

            if self.one_session and self.session:
                return b'{"error_code": 7403}'

            self.session = True
            return b'{"error_code": 0, "result": {"token": "tok"}}'

        if path == "/system_tools/get_restore_loop_status":
            return json.dumps({"error_code": 0, "result": {"reboot": bool(self.restored)}}).encode()

        if token != "tok":
            return b'{"error_code": 7405}'

        if path.startswith("/system_tools/"):
            return self.system_tools(path, body)

        result = self.read(path) if body is None else self.write(path, body)
        return None if result is None else json.dumps({"error_code": 0, "result": result}).encode()

    def read(self, path):
        """Return the result of a GET."""
        ports = range(1, PORTS + 1)
        return {
            "/system_summary/system_information_status": {"des": self.hostname, "hw_ver": "ES210X-M2 1.0", "fw_ver": "1.0.1 Build 20251128 Rel.41332", "sys_mac_addr": "02-00-00-00-00-01", "serial_number": "EXAMPLE1", "sys_ipv4": self.place["ip_address"], "subnet": self.place["subnet_mask"], "gateway": self.place["default_gateway"]},
            "/switching/port_settings_status": {"lag_list": [], "port_list": [{"port_id": port, "port_speed_actual": self.links.get(port, "Link Down"), "port_state_cfg": "3"} for port in ports]},
            "/qvlan/port_config_status": {"lag_list": [], "port_list": [{"port_id": port, "pvid": str(self.pvids[port]), "ingress_checking": "1"} for port in ports]},
            "/lag/lag_configuration_status": {"lag_list": [{"lag_id": 1, "lag_group": []}]},
            "/port_list/port_and_lag_list_status": {"lag_list": [], "port_list": [{"port_id": port} for port in ports]},
            "/igmp_snooping/igmp_snooping_status": {"igmp_snooping": self.igmp},
            "/qvlan/vlan_switch_status": {"qvlan_enable": "1" if self.enabled else "0"},
            "/system_summary/ip_settings_status": self.place,
            "/qvlan/management_vlan_status": {"management_vlan_id": str(self.management)},
            "/qvlan/vlan_config_status": {"vlan_list": [{"vid": str(vid)} for vid in sorted(self.vlans)]},
        }.get(path)

    def write(self, path, body):
        """Return the result of a POST."""
        if path == "/qvlan/vlan_config_page_status":
            index, size = body["page"]["idx"], body["page"]["psize"]
            entries = []

            for vid in sorted(self.vlans)[index * size:(index + 1) * size]:
                name, marks = self.vlans[vid]
                masks = {mark: sum(1 << port - 1 for port in range(1, PORTS + 1) if marks.get(port) == mark) for mark in ("U", "T", None)}
                entries.append({"vid": str(vid), "name": name, "untag": masks["U"], "tag": masks["T"], "non": masks[None]})

            return {"vlan_list": entries, "port_num": PORTS, "page": {"idx": index, "psize": size, "total": len(self.vlans)}}

        if path == "/show_up/save_status":
            self.saved += 1
            return {}

        if path == "/show_up/logout_status":
            self.session = False
            return {}

        self.writes.append((path, body))

        if self.ignore_writes:
            return {}

        if path == "/qvlan/vlan_config_status":
            params = body["params"]
            vid = int(params["vlan_id"])
            assert body["action"] == ("edit" if vid in self.vlans else "add")
            assert [port["port_id"] for port in params["port_list"]] == list(range(1, PORTS + 1))
            marks = {port["port_id"]: {"0": "U", "1": "T"}.get(port["port_status"]) for port in params["port_list"]}
            self.vlans[vid] = (params["vlan_name"], {port: mark for port, mark in marks.items() if mark})
            return {}

        if path == "/qvlan/vlan_switch_status":
            assert body == {"qvlan_enable": "1"}
            self.enabled = True
            self.management = 1
            self.vlans = {1: ("Default", dict(self.after_enable))}
            self.pvids = dict.fromkeys(range(1, PORTS + 1), 1)
            return {}

        if path == "/system_summary/ip_settings_status":
            assert set(body) == {"dhcp_settings", "auto_dns", "ip_address", "subnet_mask", "default_gateway", "dns_server"}

            if not self.ignore_places:
                self.place = body
                self.go()

            return {"giaddr": body["ip_address"]}

        if path == "/qvlan/management_vlan_status":
            assert self.enabled and int(body["management_vlan_id"]) in self.vlans

            if not self.ignore_places:
                self.management = int(body["management_vlan_id"])
                self.go()

            return {}

        if path == "/qvlan/port_config_status":
            for port in body["port_list"]:
                self.pvids[port] = int(body["pvid"])

            return {}

        return None
