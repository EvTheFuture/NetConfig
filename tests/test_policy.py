#!/usr/bin/env python3
"""Tests of the rules of a firewall as a table: python3 tests/test_policy.py"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_firewall  # noqa: E402
from test_grid import GridScript  # noqa: E402

from nclib.lines import KINDS, Line, read_line  # noqa: E402
from nclib.model import ConfigError  # noqa: E402
from nclib.policy import (  # noqa: E402
    COLUMNS, TABLES, blank_rule, cells_of, copy_of, fields_of, object_groups, services_of, table_rows, takes_objects, users_of, values_of, with_cell, with_not,
)

RULES = """gw/zone/lan networks=lan input=accept output=accept forward=accept
gw/zone/wan networks=wan input=drop output=accept forward=drop masq=yes
gw/forward/out from=lan to=wan
gw/rule/ssh do=accept from=lan to=router proto=tcp port=22,2222 src=@admins  For the admins
gw/rule/dns do=accept from=lan to=router port=53
gw/rule/ping do=accept from=any to=router proto=icmp icmp=echo-request limit=10/sec
gw/rule/night do=reject from=lan to=wan service=@web,udp/123 time=!@work src=!@admins
gw/rule/odd do=drop from=wan to=lan proto=tcp port=!80 sport=1000-2000
gw/redirect/web from=wan proto=tcp port=443 to=lan host=@server toport=8443
gw/nat/keep do=keep to=wan dst=@admins
gw/mark/vpn set=0x10/0xff from=lan proto=udp port=500
"""


def line_of(text):
    """Return a line of firewall.conf."""
    return read_line("firewall.conf", text, "test")


class Rules(test_firewall.Common):
    """A router with these rules in the files."""

    def setUp(self):
        super().setUp()
        self.write("addresses.conf", "admins is=10.0.20.5,10.0.99.0/24\nserver is=10.0.20.10  The server\nall is=@admins,@server\n")
        self.write("services.conf", "web is=tcp/80,tcp/443,udp/443\n")
        self.write("times.conf", "work is=mon-fri/08:00-17:00\n")
        self.write("firewall.conf", RULES)

    def rule(self, name, kind="rule"):
        """Return a line by its name."""
        return next(line for line in self.config.of_kind(kind, "gw") if line.name == name)


class Table(Rules):
    """The table, and what its cells write."""

    def words(self, name, key, kind="rule"):
        """Return the texts in a cell."""
        return [item.text for item in cells_of(self.config, self.rule(name, kind))[key]]

    def test_cells(self):
        self.assertEqual(self.words("ssh", "service"), ["tcp/22", "tcp/2222"])
        self.assertEqual(self.words("ssh", "src"), ["admins"])
        self.assertEqual(self.words("ssh", "dst"), ["Any"])
        self.assertEqual(self.words("dns", "service"), ["tcp/53", "udp/53"])
        self.assertEqual(self.words("ping", "service"), ["icmp/echo-request"])
        self.assertEqual((self.words("ping", "from"), self.words("ping", "more")), (["Any"], ["at most 10/sec"]))
        self.assertEqual((self.words("night", "src"), self.words("night", "time")), (["not admins"], ["not work"]))
        self.assertEqual(self.words("odd", "service"), ["tcp not 80"])
        self.assertEqual((self.words("web", "newdst", "redirect"), self.words("web", "newport", "redirect")), (["server"], ["8443"]))
        self.assertEqual((self.words("keep", "newsrc", "nat"), self.words("keep", "from", "nat")), (["as it is"], ["-"]))
        self.assertEqual(self.words("vpn", "to", "mark"), ["-"])
        self.assertIn("10.0.20.5", cells_of(self.config, self.rule("ssh"))["src"][0].title)

    def test_all_kinds_have_their_cells(self):
        """Every field is in a cell, or in the form with all of them."""
        for table, kinds in TABLES.items():
            for kind in kinds:
                fields = {field for column in COLUMNS[table] for field in fields_of(kind, column.key)}
                self.assertEqual({field.key for field in KINDS[kind].fields} - fields, {"proto", "port", "off"} | ({"icmp"} if kind == "rule" else set()))

    def test_the_same_cell_changes_nothing_on_the_device(self):
        """A cell that is written as it was gives OpenWrt the same rules."""
        self.apply()
        self.assertEqual(self.plan().steps, [])

        for kinds in TABLES.values():
            for kind in kinds:
                for line in self.config.of_kind(kind, "gw"):
                    for column in COLUMNS[next(table for table, some in TABLES.items() if kind in some)]:
                        if takes_objects(kind, column.key) and not (column.key == "service" and line.name == "odd"):
                            self.config.put(with_cell(line, column.key, values_of(line, column.key)))

        self.assertEqual([step.text for step in self.plan().steps], [])

    def test_a_service_object_for_the_same_ports(self):
        """proto= and port= or service=: the device gets the same rule."""
        self.write("services.conf", "web is=tcp/80,tcp/443,udp/443\nssh is=tcp/22,tcp/2222\n")
        self.apply()
        self.config.put(with_cell(self.rule("ssh"), "service", ["@ssh"]))
        self.assertEqual(self.rule("ssh")["service"], "@ssh")
        self.assertEqual([step.text for step in self.plan().steps], [])

    def test_services(self):
        ssh = self.rule("ssh")

        for values, options in (
            (["tcp/22"], {"proto": "tcp", "port": "22"}),
            (["tcp/53", "udp/53"], {"proto": "tcp,udp", "port": "53"}),
            (["icmp/echo-request", "icmp/echo-reply"], {"proto": "icmp", "icmp": "echo-request,echo-reply"}),
            (["esp"], {"proto": "esp"}),
            (["tcp/80", "udp/443"], {"service": "tcp/80,udp/443"}),
            (["icmp/echo-request", "tcp/80"], {"service": "icmp/echo-request,tcp/80"}),
            (["@web"], {"service": "@web"}),
            ([], {"proto": "any"}),
        ):
            with self.subTest(values):
                line = with_cell(ssh, "service", values)
                self.assertEqual({key: line[key] for key in ("proto", "port", "icmp", "service") if line[key]}, options)
                self.assertEqual(sorted(services_of(line)), sorted(values))

        with self.assertRaisesRegex(ConfigError, "all fields"):
            with_cell(self.rule("odd"), "service", ["tcp/80"])

        with self.assertRaisesRegex(ConfigError, "services like"):
            with_cell(ssh, "service", ["80"])

    def test_not(self):
        line = with_not(self.rule("ssh"), "src")
        self.assertEqual(line["src"], "!@admins")
        self.assertEqual(with_not(line, "src")["src"], "@admins")

        for key, words in (("dst", "it is Any"), ("service", "only source")):
            with self.assertRaisesRegex(ConfigError, words):
                with_not(line, key)

    def test_zones(self):
        line = with_cell(self.rule("ssh"), "from", ["lan", "wan"])
        self.assertEqual(line["from"], "lan,wan")
        self.assertEqual(with_cell(line, "from", [])["from"], "any")
        self.assertEqual(with_cell(self.rule("vpn", "mark"), "to", [])["to"], "")

        with self.assertRaisesRegex(ConfigError, "takes no objects"):
            with_cell(self.rule("web", "redirect"), "to", ["lan", "wan"])

    def test_rows(self):
        self.write("firewall.conf", RULES + "\n[servers]\nrule/web do=accept from=any to=router proto=tcp port=80\n")
        self.config.put_fw("gw", ["servers"])
        rows = table_rows(self.work, "gw", "rule")
        self.assertEqual([(row.sort, row.label or row.number) for row in rows if row.sort in ("rule", "head")], [
            ("head", "Of gw"), ("rule", "ssh"), ("rule", "dns"), ("rule", "ping"), ("rule", "night"), ("rule", "odd"),
            ("head", "All of the group servers"), ("rule", "web [servers]"), ("head", "After the rules")])
        after = [("+".join(item.text for item in row.cells["from"]), "+".join(item.text for item in row.cells["to"]), row.cells["do"][0].text) for row in rows if row.sort == "fixed"]
        self.assertEqual(after, [
            ("lan", "wan", "accept"), ("wan", "port forwards", "accept"), ("lan", "router", "accept"), ("wan", "router", "drop"),
            ("router", "lan+wan", "accept"), ("lan", "the same zone", "accept"), ("wan", "the same zone", "drop"), ("Any", "another zone", "stop")])
        self.assertEqual([row.label for row in table_rows(self.work, "gw", "nat") if row.sort == "rule"], ["web", "keep"])

    def test_new_and_copy(self):
        ssh = self.rule("ssh")
        new = blank_rule(self.config, "gw", ssh)
        self.config.put_beside(new, ssh, below=False)
        self.assertEqual((new.key, new["off"]), ("gw/rule/rule1", "yes"))
        self.assertEqual(self.keys("rule")[:2], ["gw/rule/rule1", "gw/rule/ssh"])
        self.assertEqual(blank_rule(self.config, "gw").name, "rule2")
        named = Line("rule", ssh.key, {**ssh.options, "name": "Allow ssh"}, ssh.text)
        self.config.put(named)
        copy = copy_of(self.config, named)
        self.config.put_beside(copy, named)
        self.assertEqual((copy.name, copy["name"], copy["src"], copy.text), ("ssh1", "", "@admins", "For the admins"))
        self.assertEqual(self.keys("rule")[:3], ["gw/rule/rule1", "gw/rule/ssh", "gw/rule/ssh1"])

        # A rule goes over several others in one step
        self.config.put_beside(self.rule("odd"), self.rule("rule1"), below=False)
        self.assertEqual(self.keys("rule")[:3], ["gw/rule/odd", "gw/rule/rule1", "gw/rule/ssh"])

        with self.assertRaisesRegex(ConfigError, "come before"):
            self.config.put_beside(line_of("other/rule/x do=drop from=any to=any"), ssh)

        with self.assertRaisesRegex(ConfigError, "no place"):
            self.config.put_beside(ssh, ssh)

    def test_rename_an_object(self):
        self.config.put(Line("address", "staff", {"is": "10.0.20.5"}, "People"), "admins")
        self.assertEqual(self.config.lines_of["addresses.conf"]["all"]["is"], "@staff,@server")
        self.assertEqual((self.rule("ssh")["src"], self.rule("night")["src"], self.rule("keep", "nat")["dst"]), ("@staff", "!@staff", "@staff"))
        self.config.put(Line("time", "office", {"is": "mon"}), "work")
        self.assertEqual(self.rule("night")["time"], "!@office")

        with self.assertRaisesRegex(ConfigError, "there already"):
            self.config.put(Line("address", "server", {"is": "10.0.20.5"}), "staff")

        self.assertEqual([line.key for line in users_of(self.config, self.config.lines_of["addresses.conf"]["server"])], ["all", "gw/redirect/web"])

    def test_objects(self):
        groups = {sort: [value for value, _, _, _ in entries] for sort, _, entries in object_groups(self.work, "gw")}
        self.assertEqual((groups["zone"], groups["address"], groups["service"], groups["time"]), (["router", "lan", "wan"], ["@admins", "@server", "@all"], ["@web"], ["@work"]))


class Page(Rules):
    """The page of the text UI."""

    def setUp(self):
        super().setUp()
        self.screen = GridScript(self.work)
        self.screen.backdrop = None

    def press(self, *keys, table="rule"):
        """Press keys on the page, all of them have to be used."""
        self.screen.keys = [*keys, "esc"]
        self.screen.policy("gw", table)
        self.assertEqual(self.screen.keys, [])

    def test_draw(self):
        self.press()
        page = [text.rstrip() for _, text in sorted(self.screen.page.items())]
        self.assertRegex(page[0], r"Name +From +Source +To +Destination +Service")
        self.assertRegex(page[1], r"1\*? +ssh +lan +admins +router +Any +tcp/22")
        self.assertRegex(page[2], r"^ +tcp/2222")

        # The last columns come into sight, the name stays
        self.press("end")
        page = [text.rstrip() for _, text in sorted(self.screen.page.items())]
        self.assertIn("Comment", page[0])
        self.assertRegex(page[1], r"1\*? +ssh .*For the admins")

    def test_change_cells(self):
        # Another object for the source
        self.press("right", "enter", " ", "enter")
        self.assertEqual(self.rule("ssh")["src"], "")
        self.config.put(with_cell(self.rule("ssh"), "src", ["@admins"]))
        self.press("right", "!")
        self.assertEqual(self.rule("ssh")["src"], "!@admins")
        self.press("right", "delete")
        self.assertEqual(self.rule("ssh")["src"], "")

        # From the list, with more than one: the first row is for everything
        self.press("right", "enter", "down", " ", " ", "enter")
        self.assertEqual(self.rule("ssh")["src"], "@admins,@server")

        # A new object, from the cell
        self.press("right", "right", "right", "n", "enter", "printer", "enter", "end", "enter", "10.0.20.30", "enter", "end", "enter")
        self.assertEqual(self.rule("ssh")["dst"], "@printer")

    def test_whole_rules(self):
        self.press("down", "a", "ntp")
        self.assertEqual(self.keys("rule")[:3], ["gw/rule/ssh", "gw/rule/dns", "gw/rule/ntp"])
        self.assertEqual(self.rule("ntp")["off"], "yes")

        # The new one is chosen, so x is for it
        self.press("A", "first", "x")
        self.assertEqual((self.keys("rule")[0], self.rule("first")["off"]), ("gw/rule/first", ""))
        self.press("+", "+")
        self.assertEqual(self.keys("rule")[:3], ["gw/rule/ssh", "gw/rule/dns", "gw/rule/first"])
        self.press("c", "D", "y")
        self.assertNotIn("gw/rule/ssh1", self.keys("rule"))
        self.press("home", "enter", "shell")
        self.assertEqual(self.keys("rule")[0], "gw/rule/shell")

    def test_nat(self):
        self.press("c", "+", "x", table="nat")
        self.assertEqual(self.keys("redirect"), ["gw/redirect/web", "gw/redirect/web1"])
        self.press("down", "-", table="nat")
        self.assertEqual(self.keys("redirect"), ["gw/redirect/web1", "gw/redirect/web"])


if __name__ == "__main__":
    unittest.main()
