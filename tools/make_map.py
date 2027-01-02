#!/usr/bin/env python3
"""Make the data of the map: python3 tools/make_map.py FOLDER

Only needed for newer data, what it makes is in nclib/web/static/map/. All of
it comes from Natural Earth, which is in the public domain. FOLDER has:

  countries-50m.json, countries-10m.json
      of the npm package world-atlas: borders that neighbours share are in
      there once, so they still fit after they were made simpler
  ne_50m_lakes.geojson, ne_10m_lakes.geojson, ne_50m_admin_0_countries.geojson,
  ne_10m_populated_places.geojson
      of the folder geojson of the repository natural-earth-vector
"""

import json
import math
import os
import sys
import unicodedata

HERE = os.path.dirname(os.path.realpath(__file__))
TARGET = os.path.join(HERE, "..", "nclib", "web", "static", "map")

# For each file of shapes: where it comes from, what a unit is as a part of a
# degree, and how far off a line may be, in degrees
LEVELS = {
    "world.json": ("50m", 100, 0.03),
    "detail.json": ("10m", 1000, 0.003),
}

# Countries with a newer name in the one source than in the other
RENAMED = {"Macedonia": "North Macedonia"}

# The languages that a city can be found in, besides its own name
LANGUAGES = ("EN", "DE", "ES", "FR", "IT", "NL", "PL", "PT", "SV")


def read(folder, name):
    """Return what a file of FOLDER has."""
    with open(os.path.join(folder, name), encoding="utf-8") as file:
        return json.load(file)


def write(name, values):
    """Write one of the files of the map."""
    os.makedirs(TARGET, exist_ok=True)

    with open(os.path.join(TARGET, name), "w", encoding="utf-8") as file:
        json.dump(values, file, ensure_ascii=False, separators=(",", ":"))
        file.write("\n")

    print(f"{name}: {os.path.getsize(os.path.join(TARGET, name)) // 1024} KB")


def distance(point, start, end):
    """Return how far a point is from a line, squared."""
    (x, y), (x1, y1), (x2, y2) = point, start, end
    dx, dy = x2 - x1, y2 - y1
    length = dx * dx + dy * dy
    along = max(0, min(1, ((x - x1) * dx + (y - y1) * dy) / length)) if length else 0
    return (x - x1 - along * dx) ** 2 + (y - y1 - along * dy) ** 2


def simpler(points, off):
    """Return a line with less points, nowhere further away than OFF."""
    keep = {0, len(points) - 1}
    left = [(0, len(points) - 1)]

    while left:
        first, last = left.pop()

        if last - first < 2:
            continue

        far, index = max((distance(points[index], points[first], points[last]), index) for index in range(first + 1, last))

        if far > off * off:
            keep.add(index)
            left += [(first, index), (index, last)]

    return [points[index] for index in sorted(keep)]


def packed(points, unit):
    """Return a line as whole numbers: its start, then the steps from there."""
    found = []
    before = (0, 0)

    for x, y in points:
        now = (round(x * unit), round(y * unit))

        if not found or now != before:
            found += [now[0] - before[0], now[1] - before[1]]
            before = now

    return found


def unpacked(line, unit):
    """Return the points of such a line in degrees."""
    x = y = 0
    found = []

    for dx, dy in zip(line[::2], line[1::2]):
        x, y = x + dx, y + dy
        found.append((x / unit, y / unit))

    return found


def arcs_of(topology):
    """Return the lines of a file of world-atlas in degrees."""
    (sx, sy), (tx, ty) = topology["transform"]["scale"], topology["transform"]["translate"]
    found = []

    for arc in topology["arcs"]:
        x = y = 0
        points = []

        for dx, dy in arc:
            x, y = x + dx, y + dy
            points.append((x * sx + tx, y * sy + ty))

        found.append(points)

    return found


def polygons_of(geometry, key):
    """Return the polygons of a shape, each with its rings."""
    return {"Polygon": [geometry.get(key)], "MultiPolygon": geometry.get(key)}.get(geometry.get("type"), [])


def clipped(points, edge, side):
    """Return the part of a ring that is on one SIDE of a longitude."""
    found = []

    for before, now in zip(points[-1:] + points[:-1], points):
        if (before[0] - edge) * side < 0 < (now[0] - edge) * side or (now[0] - edge) * side < 0 < (before[0] - edge) * side:
            found.append((edge, before[1] + (edge - before[0]) / (now[0] - before[0]) * (now[1] - before[1])))

        if (now[0] - edge) * side >= 0:
            found.append(now)

    return found


def cut(points):
    """Return the parts of a ring that goes over the 180th meridian.

    One that does not is returned as None.
    """
    if all(abs(one[0] - other[0]) <= 180 for one, other in zip(points, points[1:])):
        return None

    whole = points[:1]

    for before, now in zip(points, points[1:]):
        step = (now[0] - before[0] + 180) % 360 - 180
        whole.append((whole[-1][0] + step, now[1]))

    # One around the pole has to go there, else it has no inside
    if abs(whole[-1][0] - whole[0][0]) > 180:
        pole = math.copysign(90, points[0][1])
        whole += [(whole[-1][0], pole), (whole[0][0], pole)]

    found = []

    for turn in (-360, 0, 360):
        part = clipped(clipped([(x + turn, y) for x, y in whole], -180, 1), 180, -1)

        if len(part) >= 3:
            found.append(part + part[:1])

    return found


def shapes(topology, unit, off):
    """Return the lines, how many are borders and how many coasts, and the
    countries with the polygons made of them.

    The lines after the coasts are parts of rings that had to be cut. They are
    for the areas only, as the coasts of them are there already.
    """
    arcs = arcs_of(topology)
    countries = []
    uses = {}

    for country in topology["objects"]["countries"]["geometries"]:
        polygons = polygons_of(country, "arcs")
        small = []
        land = []

        for rings in polygons:
            points = [point for index in rings[0] for point in arcs[index if index >= 0 else ~index]]
            size = max(max(axis) - min(axis) for axis in zip(*points))
            small.append((size < 2 * off, size))

        biggest = max(small, key=lambda one: one[1])

        for rings, one in zip(polygons, small):
            # Of a country made of tiny islands one has to stay
            if not one[0] or one is biggest:
                land.append(rings)

                for index in [index for ring in rings for index in ring]:
                    uses[index if index >= 0 else ~index] = uses.get(index if index >= 0 else ~index, 0) + 1

        name = country["properties"]["name"]
        countries.append((RENAMED.get(name, name), land))

    # Borders are first. They have a country on both sides, a coast has one
    order = sorted(uses, key=lambda index: (uses[index] < 2, index))
    places = {index: place for place, index in enumerate(order)}
    lines = []

    for index in order:
        line = packed(simpler(arcs[index], off), unit)

        # A ring needs three corners, whatever it may be off
        lines.append(line if arcs[index][0] != arcs[index][-1] or len(line) >= 8 else packed(arcs[index], unit))

    borders = sum(uses[index] > 1 for index in order)
    coasts = len(lines) - borders
    shaped = []

    for name, land in countries:
        polygons = []

        for rings in land:
            whole = [[places[index] if index >= 0 else ~places[~index] for index in ring] for ring in rings]
            corners = [point for index in whole[0] for point in unpacked(lines[index if index >= 0 else ~index], unit)[::1 if index >= 0 else -1]]
            parts = cut(corners)

            for part in parts or []:
                polygons.append([[len(lines)]])
                lines.append(packed(part, unit))

            if parts is None:
                polygons.append(whole)

        shaped.append([name, polygons])

    return lines, borders, coasts, shaped


def lakes(collection, unit, off):
    """Return the lakes, each as its rings."""
    found = []

    for feature in collection["features"]:
        for rings in polygons_of(feature["geometry"], "coordinates"):
            lines = [packed(simpler([tuple(point[:2]) for point in ring], off), unit) for ring in rings]

            if len(lines[0]) >= 8:
                found.append([line for line in lines if len(line) >= 8])

    return found


def plain(text):
    """Return a name without accents, in small letters."""
    return "".join(char for char in unicodedata.normalize("NFKD", text) if not unicodedata.combining(char)).casefold()


def cities(collection):
    """Return the cities, the biggest first.

    Each is its name, region, country, latitude, longitude, the zoom it is
    shown from, and its other names.
    """
    found = []

    for feature in collection["features"]:
        about = feature["properties"]
        others = {}

        for name in [about["NAMEALT"], about["NAMEASCII"], *(about[f"NAME_{one}"] for one in LANGUAGES)]:
            if name and plain(name) != plain(about["NAME"]):
                others.setdefault(plain(name), name)

        row = [about["NAME"], about["ADM1NAME"] or "", about["ADM0NAME"], round(about["LATITUDE"], 4), round(about["LONGITUDE"], 4), about["MIN_ZOOM"], "|".join(others.values())]
        found.append((-about["POP_MAX"], about["NAME"], row))

    return [row for _, _, row in sorted(found)]


def main():
    """Make all files."""
    if len(sys.argv) != 2:
        sys.exit(__doc__)

    folder = sys.argv[1]
    names = [[about["NAME"], round(about["LABEL_Y"], 2), round(about["LABEL_X"], 2), about["MIN_LABEL"], about["MAX_LABEL"], about["NAME_LONG"]] for about in (feature["properties"] for feature in read(folder, "ne_50m_admin_0_countries.geojson")["features"])]

    for name, (source, unit, off) in LEVELS.items():
        lines, borders, coasts, countries = shapes(read(folder, f"countries-{source}.json"), unit, off)
        write(name, {"unit": unit, "borders": borders, "coasts": coasts, "lines": lines, "countries": countries, "lakes": lakes(read(folder, f"ne_{source}_lakes.geojson"), unit, off)})

    write("names.json", {"countries": names, "cities": cities(read(folder, "ne_10m_populated_places.geojson"))})


if __name__ == "__main__":
    main()
