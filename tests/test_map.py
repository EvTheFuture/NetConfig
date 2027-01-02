#!/usr/bin/env python3
"""Tests of positions and of the map: python3 tests/test_map.py"""

import gzip
import http.client
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

# The path has to be set before these can be found
import test_all  # noqa: E402
import test_web  # noqa: E402

from nclib import places, ui, view  # noqa: E402
from nclib.config import Config  # noqa: E402
from nclib.model import ConfigError  # noqa: E402
from nclib.work import Work  # noqa: E402

MAP = os.path.join(os.path.dirname(HERE), "nclib", "web", "static", "map")
SWITCHES = """\
sw1    10.0.0.1  stack=st1/1 folder="North/Big town/Switches"
sw2    10.0.0.2  stack=st1/2 folder="North/Big town/Switches"
ap1    10.0.0.3  type=openwrt folder="North/Big town"
ap2    10.0.0.4  type=openwrt folder="North/Small"
alone  10.0.0.5  location="Attic"
"""


class Positions(unittest.TestCase):
    """What is a position, and how cities are found."""

    def test_read(self):
        for text, position in {"12.5,-7": "12.5,-7", " 12.5000 , 7.1234567 ": "12.5,7.123457", "-0.0 180": "0,180", "": "", "90,-180": "90,-180", "100": None}.items():
            if position is not None:
                self.assertEqual(places.read_position(text), position)

        for text in ("100", "91,0", "0,181", "a,b", "1,2,3", "1;2", "nan,1", "1e1,2"):
            with self.subTest(text), self.assertRaisesRegex(ConfigError, "no position"):
                places.read_position(text)

    def test_cities(self):
        self.assertEqual(places.find_cities("paris")[0][1], "Paris, Île-de-France, France")
        self.assertIn("Göteborg", places.find_cities("gothenb")[0][1])
        self.assertEqual(places.find_cities("GOTEBORG"), places.find_cities("göteborg"))
        self.assertIn("Canada", places.find_cities("london, can")[0][1])
        self.assertEqual(places.find_cities(""), [])
        self.assertEqual(places.find_cities(", france"), [])
        self.assertEqual(places.find_cities("no such town"), [])
        self.assertLessEqual(len(places.find_cities("s")), places.MOST)

    def test_data(self):
        for name in ("world.json", "detail.json"):
            with open(os.path.join(MAP, name), encoding="utf-8") as file:
                data = json.load(file)

            self.assertLess(data["borders"] + data["coasts"], len(data["lines"]))
            self.assertGreater(len(data["countries"]), 200)

            for country, land in data["countries"]:
                for ring in [ring for rings in land for ring in rings]:
                    points = []

                    for index in ring:
                        line = data["lines"][index if index >= 0 else ~index]
                        x = y = 0
                        part = []

                        for dx, dy in zip(line[::2], line[1::2]):
                            x, y = x + dx, y + dy
                            part.append((x, y))

                        part = part if index >= 0 else part[::-1]

                        # Each line goes on where the one before ended
                        self.assertTrue(not points or points[-1] == part[0], country)
                        points += part

                    self.assertEqual(points[0], points[-1], country)

                    # None goes around the world, that would be a band over it
                    for one, other in zip(points, points[1:]):
                        self.assertTrue(abs(one[0] - other[0]) < 180 * data["unit"] or min(one[1], other[1]) <= -85 * data["unit"], country)


class Files(unittest.TestCase):
    """Positions in the files."""

    answer, write = test_all.Case.answer, test_all.Case.write

    def setUp(self):
        test_all.Case.setUp(self)
        self.write("switches.conf", SWITCHES)
        self.config = Config()

    def put(self, name, text):
        """Write a file and read all again."""
        self.write(name, text)
        self.config = Config()

    def where(self):
        """Return the position of each device that has one."""
        return {name: self.config.position_of(switch) for name, switch in self.config.switches.items() if self.config.position_of(switch)}

    def test_folder(self):
        self.config.put_folder_position("North", "1, 2")
        self.assertEqual(self.where(), {name: "1,2" for name in ("sw1", "sw2", "ap1", "ap2")})

        # The nearest folder counts, and before it what a device has itself
        self.config.put_folder_position("North/Big town", "3,4")
        self.config.put_position(["sw2"], "5,6")
        self.assertEqual(self.where(), {"sw1": "3,4", "sw2": "5,6", "ap1": "3,4", "ap2": "1,2"})
        self.assertIn('"North/Big town"         position=3,4', self.config.lines("folders.conf"))
        self.assertEqual(Config().folder_positions, {"North": "1,2", "North/Big town": "3,4"})
        self.config.put_position(["sw2"], "")
        self.config.put_folder_position("North/Big town", "")
        self.assertEqual(set(self.where().values()), {"1,2"})
        self.assertNotIn("position", "".join(self.config.lines("switches.conf")[:5]))

        with self.assertRaisesRegex(ConfigError, "no folder South"):
            self.config.put_folder_position("South", "1,2")

    def test_moved_folder(self):
        self.put("folders.conf", '# Mine\nNorth position=1,2\n"North/Big town" position=3,4\nEast/Town position=7,8\nNorthern position=9,9\n')
        self.config.move_folder("North/Big town", "East/Town", merge=True)

        # The one that stays has its own position
        self.assertEqual(self.config.folder_positions, {"North": "1,2", "East/Town": "7,8", "Northern": "9,9"})
        self.config.move_folder("North", "South")
        self.assertEqual(self.config.folder_positions, {"South": "1,2", "East/Town": "7,8", "Northern": "9,9"})
        self.assertEqual(self.config.lines("folders.conf")[0], "# Mine")

    def test_mistakes(self):
        for text in ("North x", "North order=0", "North position=", "North place=1,2", "North/Big town position=1,2", "North position=91,2", "/ position=1,2", "North position=1,2\nNorth/ position=1,2"):
            with self.subTest(text), self.assertRaisesRegex(ConfigError, "folders.conf line [12]: "):
                self.put("folders.conf", text + "\n")

        self.write("folders.conf", "")

        with self.assertRaisesRegex(ConfigError, "switches.conf line 1: 'here' is no position"):
            self.put("switches.conf", "sw1 10.0.0.1 position=here\n")

    def test_names(self):
        self.put("folders.conf", "North/Small position=1,2\n")
        self.config.put_position(["sw1", "sw2"], "3,4")
        self.config.put_position(["ap1"], "5,6")
        self.config.put_position(["alone"], "7,8")
        self.assertEqual(places.positions(self.config), [
            ("3,4", "North/Big town/Switches", ["sw1", "sw2"]),
            ("5,6", "North/Big town", ["ap1"]),
            ("1,2", "North/Small", ["ap2"]),
            ("7,8", "Attic", ["alone"]),
        ])

        # Two places never have the same name
        self.config.put_position(["sw2"], "3,5")
        self.assertEqual([name for _, name, _ in places.positions(self.config)][:2], ["sw1", "sw2"])

    def test_info(self):
        work = Work(self.config, lambda *_: "")
        facts = lambda name: {label: text for label, text, _ in view.info_facts(work, name)}  # noqa: E731
        self.assertNotIn("Position", facts("sw1"))
        self.config.put_folder_position("North", "1,2")
        self.assertEqual(facts("sw1")["Position"], "1,2, of its folder")
        self.config.put_position(["sw1"], "3,4")
        self.assertEqual(facts("sw1")["Position"], "3,4")

    def test_text_ui(self):
        screen = ui.Overview.__new__(ui.Overview)
        screen.work = Work(self.config, lambda *_: "")
        typed = ["nowhere at all", "paris", "99,0", "1,2"]
        asked = []
        screen.prompt = lambda title, question, value="", wrong=False: asked.append(question) or typed.pop(0)
        screen.pick = lambda title, question, known, value="", **_: typed.pop(0)
        screen.choose = lambda *_, **__: None if len(typed) == 2 else 0
        screen.set_position(["ap2"], "ap2")
        self.assertEqual(self.where(), {"ap2": "1,2"})
        self.assertIn("No city begins with", asked[0])
        typed = ["paris"]
        screen.choose = lambda *_, **__: 0
        screen.set_position(["ap1"], "North/Big town", "North/Big town")
        self.assertTrue(self.where()["ap1"].startswith("48.8"))
        self.assertEqual(self.config.switches["ap1"].position, "")


class Page(test_web.Web, unittest.TestCase):
    """The same over the web page."""

    write = test_all.Case.write

    def setUp(self):
        test_all.Case.setUp(self)
        self.write("switches.conf", SWITCHES)
        self.serve()

    def raw(self, path, **headers):
        """Return the answer to a request without a login."""
        connection = http.client.HTTPConnection("127.0.0.1", self.page.port, timeout=30)
        connection.request("GET", path, headers={"Host": f"localhost:{self.page.port}", **{name.replace("_", "-"): value for name, value in headers.items()}})
        answer = connection.getresponse()
        content = answer.read()
        connection.close()
        return answer, content

    def test_files_of_the_map(self):
        for name in ("world", "detail", "names"):
            answer, content = self.raw(f"/map/{name}.json")
            self.assertEqual((answer.status, answer.getheader("Content-Encoding")), (200, "gzip"))
            self.assertEqual(answer.headers.get_all("Cache-Control"), ["no-cache"])
            self.assertIn("countries", json.loads(gzip.decompress(content)))
            again, content = self.raw(f"/map/{name}.json", If_None_Match=answer.getheader("ETag"))
            self.assertEqual((again.status, content), (304, b""))

        self.assertEqual(self.raw("/map.js")[0].status, 200)
        self.assertEqual(self.raw("/map.js")[0].headers.get_all("Cache-Control"), ["no-store"])
        self.assertEqual(self.raw("/map/other.json")[0].status, 404)

    def test_positions(self):
        self.bad(401, "", "/api/position", {"names": ["sw1"], "position": "1,2"})
        self.page.login()
        self.assertIn("Göteborg", self.good("/api/cities?text=gothenburg")["cities"][0]["name"])
        self.good("/api/position", {"folder": "North/Big town", "position": "1,2"})
        self.good("/api/position", {"names": ["sw1", "sw2"], "position": "3, 4"})
        state = self.good("/api/state")
        self.assertEqual(state["positions"], [{"position": "3,4", "name": "North/Big town/Switches", "members": ["sw1", "sw2"]}, {"position": "1,2", "name": "North/Big town", "members": ["ap1"]}])
        self.assertEqual([(one["position"], one["placed"]) for one in state["switches"]], [("3,4", True), ("3,4", True), ("1,2", False), ("", False), ("", False)])
        self.assertEqual([one["position"] for one in state["tree"] if one["name"] == "North/Big town"], ["1,2"])
        self.assertIn("folders.conf", state["files"])
        self.bad(409, "no position", "/api/position", {"names": ["sw1"], "position": "x"})
        self.bad(409, "no folder", "/api/position", {"folder": "South", "position": "1,2"})
        self.bad(404, "no such device", "/api/position", {"names": ["sw9"], "position": "1,2"})


if __name__ == "__main__":
    unittest.main()
