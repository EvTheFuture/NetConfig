"""Netgear GS108Tv2 (and GS110TP) smart switches, through their web pages.

They have no API: every change is the form of a page, sent as a browser would.
What the forms want was found out by https://github.com/Netquor/netgear, on a
GS108Tv2 with firmware 5.4.2.30. An answer without an error proves nothing on
these switches, so every change is read back.
"""

import html.parser
import json
import os
import re
import urllib.parse

from .. import detect
from ..config import state_dir, write_private
from ..model import TAGGED, UNTAGGED, Cancelled, LoginError, LoginUnclear, State, SwitchError, Vlan
from ..webswitch import HttpError, NoAnswer, WebSwitch

LOGIN = "/base/main_login.html"
SYSTEM = "/base/system/management/sysInfo.html"
ADDRESS = "/base/system/net_conn_cfg.html"
PORTS = "/base/system/port/port_cfg.html"
LAGS = "/switching/lag/trunk_info.html"
VLANS = "/switching/dot1q/vlan_cfg.html"
PVIDS = "/switching/dot1q/qnp_port_cfg_rw.html"
SAVE = "/base/system/save_changes.html"

# For Netgear an upload is from the switch to the computer
BACKUP = "/base/system/http_file_upload.html"

# The page is asked for at the first address, and only takes forms at the other
MEMBERS = "/switching/dot1q/vlan_port_cfg.html"
MEMBERS_FORM = "/switching/dot1q/vlan_port_cfg_rw.html"

# Another name for the page with the PVIDs, some firmware has only one of them
PVIDS_READ = "/switching/dot1q/qnp_port_cfg.html"

# What is kept to look at when a page is not as expected: nothing in these is
# secret, they have no addresses and no passwords
TO_LOOK_AT = (PVIDS, PVIDS_READ, VLANS, MEMBERS, MEMBERS_FORM, LAGS)

# What the buttons of the pages put in a field. Without it nothing is changed
PRESSED = "16"

# How the switch writes the membership of a port
MARKS = {"0": None, "1": TAGGED, "2": UNTAGGED, "3": None}
DIGITS = {TAGGED: "1", UNTAGGED: "2", None: "3"}

# What the page of the system shows, by how plain() writes it
ABOUT = {"MAC address": "basemacaddress", "Serial number": "serialnumber", "Boot version": "bootversion"}

# The same of the page of the address, by the name of the field
ABOUT_ADDRESS = {"IP address": "ipaddr", "Subnet mask": "subnet", "Gateway": "gateway"}


def plain(text):
    """Return a heading without what differs between versions."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def port_number(text):
    """Return the number of a port like g3, 0 for anything else."""
    found = re.fullmatch(r"g(\d+)", text.strip())
    return int(found[1]) if found else 0


def ports_in(text):
    """Return the ports in a text like "g1, g3-g5", none when it is another."""
    if not re.fullmatch(r"g\d+([\s,;-]+g\d+)*[\s,;]*", text.strip()):
        return set()

    ports = set()

    for first, last in re.findall(r"g(\d+)(?:\s*-\s*g(\d+))?", text):
        ports.update(range(int(first), int(last or first) + 1))

    return ports


class Unexpected(SwitchError):
    """A page is not like those the driver was written after."""


class Page(html.parser.HTMLParser):
    """The fields and the tables of one page. Every page has one form."""

    def __init__(self, raw):
        super().__init__()

        # Every input and select in their order, by name, value and if a
        # browser would send it
        self.fields = []

        # The cells of every row. A table in a cell has rows of its own
        self.rows = []
        self.tables = [[]]

        # The values that each list offers, by its name
        self.options = {}

        # The list that is open: its name, the values, and the chosen one
        self.select = None
        self.feed(raw.decode("latin-1"))
        self.close()
        self.rows = [["".join(cell).split() for cell in row] for row in self.rows]
        self.rows = [[" ".join(cell) for cell in row] for row in self.rows]

    def handle_starttag(self, tag, attrs):
        """Take in a tag."""
        attrs = dict(attrs)

        if tag == "table":
            self.tables.append([])
        elif tag == "tr":
            self.tables[-1] = []
            self.rows.append(self.tables[-1])
        elif tag in ("td", "th"):
            self.tables[-1].append([])
        elif tag == "input":
            kind = (attrs.get("type") or "text").lower()
            sent = "disabled" not in attrs and (kind not in ("checkbox", "radio") or "checked" in attrs) and kind not in ("submit", "image", "button", "reset", "file")
            self.fields.append((attrs.get("name") or "", attrs.get("value") or "", sent))

            # Some tables have fields that cannot be changed instead of text
            if kind == "text":
                self.handle_data(attrs.get("value") or "")
        elif tag == "select":
            self.select = (attrs.get("name") or "", [], [])
        elif tag == "option" and self.select:
            self.select[1].append(attrs.get("value") or "")

            if "selected" in attrs:
                self.select[2].append(attrs.get("value") or "")

    def handle_endtag(self, tag):
        """Take in the end of a tag."""
        if tag == "table" and len(self.tables) > 1:
            self.tables.pop()
        elif tag == "select" and self.select:
            name, values, chosen = self.select
            self.fields.append((name, (chosen or values or [""])[0], True))
            self.options[name] = values
            self.select = None

    def handle_data(self, data):
        """Take in text, for the innermost cell."""
        if self.tables[-1]:
            self.tables[-1][-1].append(data)

    def has(self, name):
        """Tell if there is a field of that name."""
        return any(field[0] == name for field in self.fields)

    def value(self, name):
        """Return what is in a field, an empty text when there is none."""
        return next((value for field, value, _ in self.fields if field == name), "")

    def form(self, **changes):
        """Return what a browser would send, with other values for some fields."""
        kept = [(name, value) for name, value, sent in self.fields if sent and name and name not in changes]
        return kept + list(changes.items())

    def table(self, *headings):
        """Return the rows under the headings, each a dict by plain heading.

        HEADINGS are how those that have to be there begin.
        """
        for index, row in enumerate(self.rows):
            names = [plain(cell) for cell in row]

            if all(any(name.startswith(heading) for name in names) for heading in headings):
                return [dict(zip(names, cells)) for cells in self.rows[index + 1:]]

        raise Unexpected(f"the page has no table with {', '.join(headings)}")


def cell(row, heading):
    """Return the cell of a row under what begins with the heading."""
    return row.get(heading) or next((text for name, text in row.items() if name.startswith(heading)), "")


def pvid_rows(page):
    """Return what a page with the PVIDs has for each port, by its number.

    The headings are not the same in every firmware, so it goes by what is in
    the cells: the port, the PVID, more, and the priority as the last one.
    """
    found = {}

    for row in page.rows:
        index = next((index for index, text in enumerate(row) if port_number(text)), None)

        if index is None:
            continue

        cells = [text for text in row[index + 1:] if text]

        if cells and cells[0].isdigit():
            found[port_number(row[index])] = {
                "pvid": cells[0],
                "frames": next((text for text in cells if text.startswith(("Admit", "VLAN"))), ""),
                "filtering": next((text for text in cells if text in ("Enable", "Disable")), ""),
                "priority": cells[-1] if len(cells) > 2 and re.fullmatch("[0-7]", cells[-1]) else "",
            }

    return found


class NetgearGs(WebSwitch):
    """One switch and its login session."""

    TYPE = "netgear-gs"
    LABEL = "Netgear GS108Tv2 or GS110TP switch"

    # From the data sheet
    MAX_VLANS = 64
    MAX_VID = 4093
    NO_USER = True

    def __init__(self, switch):
        super().__init__(switch)
        self.password = ""
        self.settings = {}

        # What the user has to know about the last backup
        self.backup_note = ""

    @staticmethod
    def recognise(seen):
        """Tell if it is one, by its login page.

        Others of Netgear ask for a pwd too, but send it to another page.
        """
        for path in ("/", LOGIN):
            raw = seen.page(path)

            if LOGIN.rpartition("/")[2].encode("ascii") in raw and Page(raw).has("pwd"):
                return detect.SURE

        return 0

    @staticmethod
    def check_name(name):
        """Return what is wrong with a VLAN name, or an empty text."""
        if re.fullmatch(r"[A-Za-z0-9_-]{0,32}", name):
            return ""

        return f"the name {name!r} does not fit: at most 32 letters, digits, - and _"

    def headers(self, path, body):
        """Return the headers of a browser, forms are refused without them."""
        headers = {"Accept": "text/html,*/*;q=0.8"}

        if body is not None:
            headers.update({"Content-Type": "application/x-www-form-urlencoded", "Origin": self.base, "Referer": self.base + ("/" if path == LOGIN else path)})

        return headers

    def ask(self, path, form=None):
        """Get a page, or send a form, and return the page that comes back."""
        data = None if form is None else urllib.parse.urlencode(form, encoding="latin-1").encode("ascii")
        page = Page(self.fetch(path, data))

        # Without a session every page is the one of the login
        if path != LOGIN and page.has("pwd"):
            raise SwitchError("the switch ended the session")

        return page

    def send(self, path, form):
        """Send a form that changes something."""
        page = self.ask(path, form)

        if page.value("err_flag") == "1":
            raise SwitchError(f"the switch says: {page.value('err_msg') or 'error'}")

        return page

    def login(self, password):
        """Log in once. These switches have a password, but no user name."""
        try:
            password.encode("latin-1")
        except UnicodeEncodeError as error:
            raise LoginError("the password has letters that this switch cannot have") from error

        self.cookies.clear()
        self.doing = "the login"

        try:
            # A browser gets a first cookie there
            self.fetch("/")
            page = self.ask(LOGIN, [("pwd", password), ("err_flag", "0"), ("err_msg", ""), ("login.x", "10"), ("login.y", "10")])
        except HttpError as error:
            raise LoginUnclear(f"no login (HTTP {error.code}): is it a GS108Tv2 or GS110TP? Is the address right?") from error

        if page.has("pwd") and page.value("err_flag") == "1":
            why = page.value("err_msg") or "the login failed"

            if re.search("session|maximum|exceed", why, re.IGNORECASE):
                raise LoginUnclear(f"the switch says: {why}")

            raise LoginError(f"wrong password, the switch says: {why} (l changes it)")

        if not any(cookie.name == "SID" for cookie in self.cookies):
            raise LoginUnclear("the login gave no session: is it a GS108Tv2 or GS110TP with firmware 5.4?")

        self.password = password
        self.doing = ""

    def logout(self):
        """Forget the session. The switch ends it when it is not used."""
        self.cookies.clear()

    def read_system(self):
        """Return what the page of the system shows, and the name."""
        page = self.ask(SYSTEM)
        found = {}

        for index, row in enumerate(page.rows):
            names = [plain(one) for one in row]

            if len(row) == 2:
                found.setdefault(names[0], row[1])
            elif "softwareversion" in names and index + 1 < len(page.rows):
                found.update(zip(names, page.rows[index + 1]))

        return found, page.value("sysName")

    def ask_address(self):
        """Return the page of the address, an empty one where there is none."""
        try:
            return self.ask(ADDRESS)
        except HttpError:
            return Page(b"")

    def read_ports(self):
        """Return the settings and the link of each port, by its number."""
        ports, links = {}, {}

        for row in self.ask(PORTS).table("port", "adminmode", "linkstatus"):
            number = port_number(row.get("port", ""))

            if number:
                speed = cell(row, "physicalstatus")
                fast = re.match(r"(\d+) Mbps (Half)?", speed)

                if fast:
                    speed = f"{fast[1]}M half" if fast[2] else "1Gbps" if fast[1] == "1000" else f"{fast[1]}Mbps"

                links[number] = (speed or "up") if cell(row, "linkstatus") == "Link Up" else ""

                # The heading of the frame size is in a table of its own, so
                # it may be found under an empty one
                frame = cell(row, "maximum") or row.get("", "")
                ports[number] = [cell(row, heading) for heading in ("description", "adminmode", "portspeed", "linktrap")] + [frame]

        if not ports:
            raise Unexpected("the switch shows no ports")

        return ports, links

    def read_lag_ports(self):
        """Return the ports that are in a LAG."""
        page = self.ask(LAGS)

        if not page.has("lag_name"):
            raise Unexpected("the page with the LAGs is not as expected")

        return sorted({port for row in page.rows for one in row for port in ports_in(one)})

    def read_pvids(self):
        """Return the row of each port on the page with the PVIDs."""
        for path in (PVIDS, PVIDS_READ):
            try:
                rows = pvid_rows(self.ask(path))
            except HttpError:
                continue

            if rows:
                return rows

        raise Unexpected("the page with the PVIDs is not as expected")

    @staticmethod
    def vlan_rows(page):
        """Return what the page with the VLANs lists: name, type and row by id."""
        found = {}

        for name, value, _ in page.fields:
            front, _, last = name.rpartition(".")

            if front and last == "vlanId":
                # The files have no spaces in names, the VLANs of the factory do
                label = "_".join(page.value(f"{front}.vlanName").split())
                found[int(value)] = (label, page.value(f"{front}.vlanType"), front)

        # Without such fields it is a plain table
        for row in [] if found else page.rows:
            if len(row) >= 3 and row[-3].isdigit() and row[-1] in ("Default", "Static", "Dynamic"):
                found[int(row[-3])] = ("_".join(row[-2].split()), row[-1], "")

        if 1 not in found:
            raise Unexpected("the page with the VLANs is not as expected")

        return found

    def members_page(self, vid, page=None):
        """Return the page with the members of a VLAN.

        PAGE is that of another VLAN, when there is one already.
        """
        page = page or self.ask(MEMBERS)

        if not page.has("hiddenMem"):
            raise Unexpected("the page with the members of a VLAN is not as expected")

        if str(vid) not in page.options.get("vlanid", ()):
            raise SwitchError(f"the switch has no VLAN {vid}")

        # Choosing one in the list of the page sends the form too
        if page.value("vlanid") != str(vid):
            page = self.ask(MEMBERS_FORM, page.form(vlanid=str(vid), hiddenTagged="", hiddenUnTagged=""))

        if page.value("vlanid") != str(vid):
            raise SwitchError(f"the switch does not show the members of VLAN {vid}")

        return page

    @staticmethod
    def members_of(page):
        """Return the columns of the page and the digit in each of them.

        A column is ("port", number) or ("lag", number).
        """
        columns = []

        for row in page.rows:
            what = plain(row[0]) if row else ""

            if what in ("port", "lag"):
                columns += [(what, int(one)) for one in row[1:] if one.isascii() and one.isdigit()]

        digits = page.value("hiddenMem").split(",")

        if len(digits) != len(columns) or not columns or set(digits) - set(MARKS):
            raise Unexpected("the page with the members of a VLAN is not as expected")

        return columns, digits

    def read_vlans(self, listed):
        """Return the VLANs with their members, by id."""
        vlans = {}
        page = None

        for index, vid in enumerate(sorted(listed), 1):
            self.doing = f"VLAN {vid}, {index} of {len(listed)}"
            page = self.members_page(vid, page)
            vlan = vlans[vid] = Vlan(vid, listed[vid][0])

            for (what, number), digit in zip(*self.members_of(page)):
                if MARKS[digit]:
                    (vlan.ports if what == "port" else vlan.lags)[number] = MARKS[digit]

        return vlans

    def read(self):
        """Return the state of the switch."""
        try:
            return self.read_pages()
        except Unexpected as error:
            raise SwitchError(f"{error}. What it shows is in {self.keep_pages()}") from error
        finally:
            self.doing = ""
            self.keep_times()

    def keep_times(self):
        """Write how long the pages took, to see why a switch is slow."""
        name = os.path.join(state_dir(), "pages", f"{self.switch.name}-times.txt")
        write_private(name, "".join(f"{line}\n" for line in self.times))

    def keep_pages(self):
        """Write the pages that matter to a file, and return its name."""
        self.doing = "the pages to keep"
        found = []
        silent = False

        for path in TO_LOOK_AT:
            # One that went silent is not asked for the others
            if silent:
                break

            try:
                text = self.fetch(path).decode("latin-1")
            except Cancelled:
                raise
            except SwitchError as error:
                text = f"{error}\n"
                silent = isinstance(error, NoAnswer)

            found.append(f"===== {path}\n{text}\n")

        name = os.path.join(state_dir(), "pages", f"{self.switch.name}.txt")
        write_private(name, "".join(found))
        return name

    def read_pages(self):
        """Return the state as the pages have it."""
        try:
            self.doing = "its model"
            system, hostname = self.read_system()
            self.doing = "its ports"
            ports, links = self.read_ports()
            self.doing = "its LAGs"
            lag_ports = self.read_lag_ports()
            self.doing = "its PVIDs"
            pvids = self.read_pvids()
            self.doing = "its list of VLANs"
            page = self.ask(VLANS)
            listed = self.vlan_rows(page)
            self.doing = "its address"
            address = self.ask_address()
            management = int(page.value("mgmtvlan") or address.value("mgmt_vlan"))
            vlans = self.read_vlans(listed)
            self.settings = {
                "VLANs": {vid: [vlan.name, vlan.ports, vlan.lags] for vid, vlan in vlans.items()},
                "PVIDs": {port: list(row.values()) for port, row in pvids.items()},
                "management VLAN": management,
                "LAGs": lag_ports,
                "port settings": ports,
                "device description": hostname,
            }

            return State(
                model=system.get("modelname", ""),
                firmware=system.get("softwareversion", ""),
                hostname=hostname,
                management_vlan=management,
                ports=sorted(ports),
                lag_ports=lag_ports,
                links=links,
                pvids={port: int(row["pvid"]) for port, row in pvids.items()},
                vlans=vlans,
                info={**{label: system[key] for label, key in ABOUT.items() if system.get(key)}, **{label: address.value(name) for label, name in ABOUT_ADDRESS.items() if address.value(name)}},
                settings=self.settings,
                facts={"builtin": [vid for vid, (_, kind, _) in listed.items() if kind == "Default"], "max_vid": self.MAX_VID, "tagged_only": [port for port, row in pvids.items() if row["frames"].startswith("VLAN")]},
            )
        except (IndexError, KeyError, TypeError, ValueError) as error:
            raise Unexpected(f"a page of the switch is not as expected: {error!r}") from error

    def backup(self):
        """Return the file with the settings, as the page gives it.

        A switch that gives none is no reason to change nothing: then it is
        what was read from its pages, and the user is told.
        """
        self.backup_note = ""

        try:
            data = self.fetch(BACKUP, urllib.parse.urlencode(self.ask(BACKUP).form(file_type="txtcfg")).encode("ascii"))

            # A page instead of the file, or the few bytes of an aborted answer
            if len(data) > 100 and not data.lstrip().startswith(b"<"):
                return data
        except (HttpError, NoAnswer):
            pass

        try:
            self.ask(VLANS)
        except SwitchError:
            # Some pages end the session when they go wrong
            self.login(self.password)

        self.backup_note = "the switch gave no file with its settings, the backup has the VLANs, PVIDs and port settings only"
        return ("! What netconfig read, the switch gave no file\n" + json.dumps(self.settings, indent=1) + "\n").encode("utf-8")

    def set_vlan(self, step):
        """Make a VLAN, or give it another name."""
        page = self.ask(VLANS)
        listed = self.vlan_rows(page)

        if step.vid not in listed:
            self.send(VLANS, page.form(vlan_id=str(step.vid), vlan_name=step.name, add=PRESSED))
        elif step.name and listed[step.vid][0] != step.name:
            if not listed[step.vid][2]:
                raise SwitchError(f"another name for VLAN {step.vid} cannot be set from here with this firmware: use the web page of the switch")

            row = {f"{listed[step.vid][2]}.CBox_1": "checkbox"}
            self.send(VLANS, page.form(vlan_id=str(step.vid), vlan_name=step.name, submt=PRESSED, **row))
        else:
            return

        listed = self.vlan_rows(self.ask(VLANS))

        if step.vid not in listed or step.name and listed[step.vid][0] != step.name:
            raise SwitchError(f"the switch did not take VLAN {step.vid} {step.name}".rstrip())

    def set_members(self, step):
        """Set which ports are in a VLAN."""
        page = self.members_page(step.vid)
        columns, digits = self.members_of(page)
        wanted = [(step.ports if what == "port" else step.lags).get(number) for what, number in columns]

        # What is right stays as the switch wrote it
        after = [digit if MARKS[digit] == mark else DIGITS[mark] for digit, mark in zip(digits, wanted)]

        if after == digits:
            return

        self.send(MEMBERS_FORM, page.form(hiddenMem=",".join(after), hiddenTagged="", hiddenUnTagged="", submt=PRESSED))
        _, digits = self.members_of(self.members_page(step.vid))

        if [MARKS[digit] for digit in digits] != wanted:
            raise SwitchError(f"the switch did not take the ports of VLAN {step.vid}")

    def set_pvid(self, step):
        """Set the PVID of a port."""
        row = self.read_pvids()[step.port]
        port = f"g{step.port}"

        # The priority cannot be left empty, the switch refuses that after it
        # has taken the rest
        page = self.ask(PVIDS)

        if not page.has("selectedPorts") or not page.has("pvid") or page.has("priority") and not row["priority"]:
            raise SwitchError("the page with the PVIDs is not as expected")

        priority = {"priority": row["priority"]} if page.has("priority") else {}
        form = page.form(CBox_1="checkbox", inputBox_interface1=port, selectedPorts=f"{port};", multiple_ports="1", pvid=str(step.vid), submt=PRESSED, **priority)
        self.send(PVIDS, form)

        if self.read_pvids()[step.port]["pvid"] != str(step.vid):
            raise SwitchError(f"the switch did not take PVID {step.vid} for port {step.port}")

    def apply(self, step):
        """Make one change."""
        try:
            if step.kind == "pvid":
                self.set_pvid(step)
            else:
                self.set_vlan(step)
                self.set_members(step)
        except (IndexError, KeyError, ValueError) as error:
            raise SwitchError(f"a page of the switch is not as expected: {error!r}") from error

    def save(self):
        """Do what the page to save does."""
        page = self.ask(SAVE)

        if not page.has("SaveChanges"):
            raise SwitchError("the page to save is not as expected")

        self.send(SAVE, page.form(SaveChanges="checkbox", submt=PRESSED))


DRIVER = NetgearGs
