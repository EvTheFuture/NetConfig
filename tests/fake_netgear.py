#!/usr/bin/env python3
"""A stand-in for a GS108Tv2 with firmware 5.4, as far as it is known.

The pages have the fields, the headings and the nested tables of the real ones,
without the rest. It is as picky as the real one: a form without what its
button puts in it is answered as if all was well, and changes nothing.
"""

import html
import http.server
import threading
import urllib.parse

PORTS = 8
LAGS = 4
DIGITS = {"T": "1", "U": "2", None: "3"}


def field(name, value="", kind="hidden", more=""):
    """Return an input of a form."""
    return f'<INPUT type="{kind}" NAME="{name}" VALUE="{html.escape(str(value))}" {more}>'


def row(*cells):
    """Return a row of a table."""
    return "<TR>" + "".join(f"<td class=x>{cell}</TD>" for cell in cells) + "</tr>\n"


class FakeNetgear:
    """The settings of a switch and a web server that changes them."""

    def __init__(self, password="Secret-12345"):
        self.password = password

        # By id: the name, the type, and the members; a LAG is ("lag", number)
        everyone = {**{port: "U" for port in range(1, PORTS + 1)}, **{("lag", lag): "U" for lag in range(1, LAGS + 1)}}
        self.vlans = {1: ["Default", "Default", everyone], 2: ["Voice VLAN", "Default", {}], 3: ["Auto-Video", "Default", {}]}
        self.pvids = {port: 1 for port in range(1, PORTS + 1)}
        self.priorities = {port: 0 for port in range(1, PORTS + 1)}
        self.links = {1: "1000 Mbps Full Duplex", 3: "100 Mbps Half Duplex"}
        self.lag_ports = ""
        self.tagged_only = ()
        self.config_file = b"!Current Configuration:\n" + b"! some line\n" * 20
        self.saved = 0
        self.logins = 0
        self.writes = []
        self.ignore = ()
        self.sessions = set()
        self.login_error = "Login failure"

        # What other firmware writes instead, on the pages about VLANs
        self.other = {}
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            """Hand every request to the switch."""

            def log_message(self, *args):
                """Stay quiet."""

            def do_GET(self):
                """Show a page."""
                owner.answer(self, None)

            def do_POST(self):
                """Take a form."""
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode("ascii")
                assert self.headers["Referer"].startswith(f"http://{owner.address}/")
                owner.answer(self, dict(urllib.parse.parse_qsl(raw, keep_blank_values=True, encoding="latin-1")))

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.address = f"127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, handler, form):
        """Send what the switch says to one request."""
        cookie = ""
        session = (handler.headers.get("Cookie") or "").partition("SID=")[2]

        if handler.path == "/":
            reply = self.login_page()
        elif handler.path == "/base/main_login.html" and form is not None:
            self.logins += 1

            if form["pwd"] == self.password:
                cookie = f"s{self.logins}"
                self.sessions.add(cookie)
                reply = "<html>ok</html>"
            else:
                reply = self.login_page(1, self.login_error)
        elif session not in self.sessions:
            # The real one sends it to the first page
            handler.send_response(302)
            handler.send_header("Location", "/")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        else:
            reply = self.page(handler.path, form)

        if isinstance(reply, int):
            handler.send_error(reply)
            return

        if isinstance(reply, str) and "/dot1q/" in handler.path:
            for old, new in self.other.items():
                reply = reply.replace(old, new)

        raw = reply if isinstance(reply, bytes) else reply.encode("latin-1")
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(raw)))

        if cookie:
            handler.send_header("Set-Cookie", f"SID={cookie};PATH=/;HttpOnly")

        handler.end_headers()
        handler.wfile.write(raw)

    @staticmethod
    def login_page(flag=0, message=""):
        """Return the page of the login."""
        return '<FORM METHOD="post" ACTION="/base/main_login.html">' + field("pwd", "", "password") + field("err_flag", flag) + field("err_msg", message) + "</FORM>"

    def page(self, path, form):
        """Return a page after taking its form, or the code of an error."""
        name = path.rpartition("/")[2].removesuffix(".html")
        error = ""

        if name == "vlan_port_cfg_rw":
            return self.members(form or {})

        if name == "vlan_port_cfg":
            return self.members({}) if form is None else 405

        if name not in ("sysInfo", "net_conn_cfg", "port_cfg", "trunk_info", "vlan_cfg", "qnp_port_cfg_rw", "save_changes", "http_file_upload"):
            return 404

        if form is not None:
            if name == "http_file_upload":
                assert form["file_type"] == "txtcfg"

                # It ends the session when that goes wrong
                if not self.config_file:
                    self.sessions.clear()
                    return b" "

                return self.config_file

            self.writes.append((name, form))
            error = "" if name in self.ignore else getattr(self, "take_" + name)(form)

        return "<html><script>var x = '<td>no cell</td>';</script><FORM method=post>" + getattr(self, "show_" + name)() + field("err_flag", 1 if error else 0) + field("err_msg", error) + "</FORM></html>"

    @staticmethod
    def show_sysInfo():
        """Return the page of the system."""
        versions = "<table>" + row("Model Name", "Boot Version", "Software Version") + row("GS108Tv2", "B5.4.0.1", "5.4.2.30") + "</table>"
        return "<table>" + row("System Name", field("sysName", "closet", "text")) + row("Serial Number", "EXAMPLE2") + row("Base MAC Address", "02:00:00:00:00:02") + "</table>" + versions

    @staticmethod
    def show_net_conn_cfg():
        """Return the page of the address."""
        return field("ipaddr", "10.0.0.8") + field("subnet", "255.255.255.0") + field("mgmt_vlan", 1)

    def show_port_cfg(self):
        """Return the page of the ports."""
        frame = "<table><tr><td>Maximum</td></tr><tr><td nowrap>Frame Size</td></tr></table>"
        rows = row("&nbsp;", "Port", "Description", "Port Type", "Admin Mode", "Port Speed", "Physical Status", "Link Status", "Link Trap", frame, "MAC Address")

        for port in range(1, PORTS + 1):
            link = self.links.get(port)
            rows += row("", f"g{port}", "", "", "Enable", "Auto", link or "Unknown", "Link Up" if link else "Link Down", "Enable", "1518", "02:00:00:00:00:02 ")

        return f"<table><tr><td><table>{rows}</table></td></tr></table>"

    def show_trunk_info(self):
        """Return the page of the LAGs."""
        return field("lag_name", "", "text") + "<table>" + row("LAG Name", "Configured Ports", "LAG State") + row("ch1", self.lag_ports, "Link Down") + "</table>"

    def show_vlan_cfg(self):
        """Return the page of the VLANs."""
        rows = row("", "VLAN ID", "VLAN Name", "VLAN Type") + row(field("CBox", "on", "checkbox"), field("vlan_id", "", "text"), field("vlan_name", "", "text"), '<SELECT name="vlan_type"><OPTION value="Static" >Static</SELECT>')

        for index, vid in enumerate(sorted(self.vlans)):
            name, kind, _ = self.vlans[vid]
            front = f"1.{index}.3"
            rows += row(field(front + ".CBox_1", "checkbox", "checkbox"), field(front + ".vlanId", vid, "text"), field(front + ".vlanName", name, "text"), field(front + ".vlanType", kind, "text"))

        return f"<table>{rows}</table>" + field("vlan_reset", "checkbox", "checkbox") + field("reset_flag", 0) + field("add") + field("submt") + field("delete") + field("mgmtvlan", 1)

    def take_vlan_cfg(self, form):
        """Add a VLAN or change its name; return what is wrong."""
        assert "vlan_reset" not in form and form["reset_flag"] == "0" and not form["delete"]
        rows = [name.removesuffix(".CBox_1") for name in form if name.endswith(".CBox_1")]

        if form["add"] == "16":
            if int(form["vlan_id"]) in self.vlans:
                return "VLAN exists"

            self.vlans[int(form["vlan_id"])] = [form["vlan_name"], "Static", {}]
        elif form["submt"] == "16" and rows:
            vid = int(form[rows[0] + ".vlanId"])
            assert len(rows) == 1 and form["vlan_id"] == str(vid)

            if self.vlans[vid][1] == "Default":
                return "Default VLANs cannot be changed"

            self.vlans[vid][0] = form["vlan_name"]

        return ""

    def show_qnp_port_cfg_rw(self):
        """Return the page of the PVIDs."""
        rows = row("&nbsp;", "Interface", "PVID Configured  (1 to 4093)", "Current PVID", "Acceptable Frame Types", "Ingress Filtering", "Port Priority  (0 to 7)")
        rows += row(field("CBox_1", "on", "checkbox"), field("phys_port", "", "text", "readonly disabled"), field("pvid", "", "text"), "", '<SELECT name="ftype"><OPTION value="Blank" selected="selected" ><OPTION value="all" >Admit All</SELECT>', "", field("priority", "", "text"))

        for port, pvid in self.pvids.items():
            rows += row(field("CBox_1", "checkbox", "checkbox"), f"g{port}", pvid, pvid, "VLAN Only" if port in self.tagged_only else "Admit All", "Disable", self.priorities[port])

        return f"<table>{rows}</table>" + field("multiple_ports", 0) + field("inputBox_interface1", "", "text") + field("selectedPorts") + field("submt")

    def take_qnp_port_cfg_rw(self, form):
        """Set the PVID of ports; return what is wrong."""
        assert "phys_port" not in form and form["ftype"] == "Blank"

        if form["submt"] != "16":
            return ""

        ports = [int(port[1:]) for port in form["selectedPorts"].split(";")[:-1]]
        assert form["multiple_ports"] == str(len(ports))

        for port in ports:
            self.pvids[port] = int(form["pvid"])

            if form["priority"]:
                self.priorities[port] = int(form["priority"])

        return "" if form["priority"] else "Error: Port Priority format is invalid."

    def members(self, form):
        """Return the page with the members of a VLAN, after taking its form."""
        vid = int(form.get("vlanid", 1))
        columns = list(range(1, PORTS + 1)) + [("lag", lag) for lag in range(1, LAGS + 1)]

        if form.get("submt") == "16":
            self.writes.append(("members", form))
            marks = {digit: mark for mark, digit in DIGITS.items()}
            assert form["hiddenTagged"] == form["hiddenUnTagged"] == ""

            if "members" not in self.ignore:
                found = {column: marks[digit] for column, digit in zip(columns, form["hiddenMem"].split(","), strict=True)}
                self.vlans[vid][2] = {column: mark for column, mark in found.items() if mark}

        # The end of an option is left out, as the real one does
        options = "".join(f'<OPTION class="x" value="{one}"{" SELECTED" if one == vid else ""}>{one}\n' for one in sorted(self.vlans))
        name, _, members = self.vlans[vid]
        rows = row("VLAN ID", f'<SELECT name="vlanid">{options}</SELECT>', "Group Operation")

        for title, count in (("Port", PORTS), ("LAG", LAGS)):
            rows += row(f"<table>{row('', title.upper())}</table>")
            rows += row("<table>" + row(title, *(f'<a href="#">{one}</a>' for one in range(1, count + 1)), "&nbsp;", "&nbsp;") + row("&nbsp;", *["<img>"] * count) + "</table>")

        digits = ",".join(DIGITS[members.get(column)] for column in columns)
        return f"<FORM><table>{rows}</table>" + field("vlan_name", name) + field("err_flag", 0) + field("err_msg") + field("hiddenTagged", "0/1") + field("hiddenUnTagged", "0/2") + field("hiddenMem", digits) + field("submt", 0) + "</FORM>"

    @staticmethod
    def show_save_changes():
        """Return the page to save."""
        return field("SaveChanges", "checkbox", "checkbox") + field("submt")

    def take_save_changes(self, form):
        """Save; return what is wrong."""
        if form["submt"] == "16" and form.get("SaveChanges"):
            self.saved += 1

        return ""

    @staticmethod
    def show_http_file_upload():
        """Return the page that gives the file with the settings."""
        return '<SELECT name="file_type"><OPTION value="code">Code<OPTION value="txtcfg">Text Configuration</SELECT>'
