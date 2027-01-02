// netconfig-web: the map. It is loaded when it is opened for the first time.
// All it draws comes from this server, no other one learns what is looked at.
"use strict";

window.netconfigMap = (function () {
    // Pixels for the whole world at zoom 0, as the cities count their zoom
    const TILE = 256;
    const ZOOM_MAX = 19;

    // From this zoom on the coasts and borders with all their details are used
    const ZOOM_DETAIL = 4.5;

    // How close pins may be, in pixels, before they become one
    const NEAR = 40;
    const EQUATOR_M = 40075016;

    // The map ends here to the north and south, it would go on without end
    const LATITUDE_MAX = 85;

    const files = new Map();

    // Each file is asked for once, and again when that did not work
    function load(name, prepare) {
        if (!files.has(name)) {
            files.set(name, fetch(`/map/${name}.json`, { credentials: "same-origin" }).then((answer) => {
                if (!answer.ok) {
                    throw new Error("the map did not load");
                }

                return answer.json();
            }).then(prepare).catch((error) => {
                files.delete(name);
                throw error;
            }));
        }

        return files.get(name);
    }

    // --- from degrees to the plane, where the world is 1 wide and high ---------

    const limit = (value, low, high) => Math.max(low, Math.min(high, value));

    const toX = (longitude) => longitude / 360 + 0.5;

    function toY(latitude) {
        const sine = Math.sin(limit(latitude, -LATITUDE_MAX, LATITUDE_MAX) * Math.PI / 180);
        return 0.5 - Math.log((1 + sine) / (1 - sine)) / (4 * Math.PI);
    }

    const toLongitude = (x) => (x - 0.5) * 360;
    const toLatitude = (y) => Math.atan(Math.sinh((0.5 - y) * 2 * Math.PI)) * 180 / Math.PI;

    // Lines are whole numbers: where they start, then the steps from there
    function unpackLine(numbers, unit) {
        const points = new Float64Array(numbers.length);
        const box = [1, 1, 0, 0];
        let longitude = 0;
        let latitude = 0;

        for (let index = 0; index < numbers.length; index += 2) {
            longitude += numbers[index];
            latitude += numbers[index + 1];
            const x = toX(longitude / unit);
            const y = toY(latitude / unit);
            points[index] = x;
            points[index + 1] = y;
            box[0] = Math.min(box[0], x);
            box[1] = Math.min(box[1], y);
            box[2] = Math.max(box[2], x);
            box[3] = Math.max(box[3], y);
        }

        return { points, box };
    }

    const around = (boxes) => [Math.min(...boxes.map((one) => one[0])), Math.min(...boxes.map((one) => one[1])), Math.max(...boxes.map((one) => one[2])), Math.max(...boxes.map((one) => one[3]))];

    // Where most of a country is: its largest part, and all that is near to
    // it. What lies on the other side of the world is not in it
    function mainBox(boxes) {
        const size = (box) => (box[2] - box[0]) * (box[3] - box[1]);
        let left = [...boxes].sort((one, other) => size(other) - size(one));
        let found = left.shift();

        while (left.length) {
            const reach = Math.max(found[2] - found[0], found[3] - found[1]) * 0.25;
            const isNear = (box) => box[0] < found[2] + reach && box[2] > found[0] - reach && box[1] < found[3] + reach && box[3] > found[1] - reach;
            const near = left.filter(isNear);

            if (!near.length) {
                break;
            }

            found = around([found, ...near]);
            left = left.filter((box) => !isNear(box));
        }

        return found;
    }

    // Is a point in an area: a line from it to the left crosses its rings an
    // odd number of times
    function isIn(area, x, y) {
        if (x < area.box[0] || y < area.box[1] || x > area.box[2] || y > area.box[3]) {
            return false;
        }

        let inside = false;

        for (const { line } of area.rings.flat()) {
            const { points } = line;

            if (y < line.box[1] || y > line.box[3] || x < line.box[0]) {
                continue;
            }

            for (let index = 2; index < points.length; index += 2) {
                const y1 = points[index - 1];
                const y2 = points[index + 1];

                if ((y1 > y) !== (y2 > y) && points[index - 2] + (y - y1) / (y2 - y1) * (points[index] - points[index - 2]) < x) {
                    inside = !inside;
                }
            }
        }

        return inside;
    }

    const countryIn = (shapes, x, y) => shapes.countries.find((one) => x >= one.box[0] && x <= one.box[2] && y >= one.box[1] && y <= one.box[3] && one.areas.some((area) => isIn(area, x, y)));

    function unpackShapes(data) {
        const lines = data.lines.map((one) => unpackLine(one, data.unit));
        const lineOf = (index) => index < 0 ? { line: lines[~index], back: true } : { line: lines[index], back: false };
        return {
            borders: lines.slice(0, data.borders),
            coasts: lines.slice(data.borders, data.borders + data.coasts),
            countries: data.countries.map(([name, land]) => {
                const areas = land.map((rings) => ({ rings: rings.map((ring) => ring.map(lineOf)), box: around(rings[0].map((index) => lineOf(index).line.box)) }));
                return { name, areas, box: around(areas.map((one) => one.box)), main: mainBox(areas.map((one) => one.box)) };
            }),
            lakes: data.lakes.map((rings) => {
                const found = rings.map((ring) => [{ line: unpackLine(ring, data.unit), back: false }]);
                return { rings: found, box: found[0][0].line.box };
            }),
        };
    }

    function unpackNames(data) {
        return {
            countries: data.countries.map(([name, latitude, longitude, from, to, long]) => ({ name, long, x: toX(longitude), y: toY(latitude), from, to })),
            cities: data.cities.map(([name, , , latitude, longitude, from]) => ({ name, x: toX(longitude), y: toY(latitude), from })),
        };
    }

    // --- the map in a part of the page -------------------------------------------

    // TELL has what the page wants to know: onPick(key) for a pin that was
    // pressed, onCountry(name) for the country under the pointer, empty for
    // none, onLoad() when there is more to show, and onError(text)
    function create(node, tell) {
        const canvas = document.createElement("canvas");
        const layer = document.createElement("div");
        const bar = document.createElement("div");
        const context = canvas.getContext("2d");
        const style = getComputedStyle(document.documentElement);
        const colour = (name) => style.getPropertyValue(`--${name}`).trim();
        const colours = { land: colour("deck"), lit: colour("deck-lit"), sea: colour("ink"), border: colour("seam-high"), coast: colour("coast"), country: colour("fog"), city: colour("foam") };
        const font = colour("ui");
        const calm = window.matchMedia("(prefers-reduced-motion: reduce)");

        const self = { node };
        const view = { x: 0.5, y: 0.4, scale: TILE };
        const loaded = { world: null, detail: null, names: null };
        const fingers = new Map();
        const buttons = new Map();
        let pins = [];
        let selected = "";
        let lit = "";
        let over = null;
        let flying = "";
        let width = 0;
        let height = 0;
        let waiting = false;
        let moves = null;
        let dragged = false;
        let pointing = null;
        let framed = false;

        canvas.tabIndex = 0;
        canvas.setAttribute("role", "application");
        canvas.setAttribute("aria-label", "Map. Arrows move it, + and - zoom, 0 shows all devices");
        layer.className = "map-pins";
        bar.className = "map-scale";
        node.replaceChildren(canvas, layer, bar);

        const zoomOf = (scale) => Math.log2(scale / TILE);
        const scaleMin = () => Math.min(width, height * 1.5);
        const toScreen = (x, y) => [(x - view.x) * view.scale + width / 2, (y - view.y) * view.scale + height / 2];

        // Keep the map in sight, and as large as the place for it
        function settle() {
            view.scale = limit(view.scale, scaleMin(), TILE * 2 ** ZOOM_MAX);
            const halfX = width / 2 / view.scale;
            const halfY = height / 2 / view.scale;
            view.x = halfX >= 0.5 ? 0.5 : limit(view.x, halfX, 1 - halfX);
            view.y = halfY >= 0.5 ? 0.5 : limit(view.y, halfY, 1 - halfY);
        }

        function redraw() {
            if (!waiting) {
                waiting = true;
                requestAnimationFrame(frame);
            }
        }

        function frame(now) {
            waiting = false;

            if (!width || !height) {
                return;
            }

            if (moves) {
                move(now);
            }

            settle();
            wantDetail();
            lightUp();
            context.setTransform(canvas.width / width, 0, 0, canvas.height / height, 0, 0);
            context.fillStyle = colours.sea;
            context.fillRect(0, 0, width, height);
            drawShapes();
            drawLabels(placePins());
            drawScale();
        }

        // --- what is on it -------------------------------------------------------

        // Is a box in sight, and large enough to be seen
        function inSight(box) {
            const [left, top] = toScreen(box[0], box[1]);
            const [right, bottom] = toScreen(box[2], box[3]);
            return right >= 0 && bottom >= 0 && left <= width && top <= height && Math.max(right - left, bottom - top) >= 0.7;
        }

        // Points that fall on the same pixel are left out
        function trace(points, back, start) {
            const last = points.length - 2;
            let beforeX = 0;
            let beforeY = 0;

            for (let step = 0; step <= last; step += 2) {
                const index = back ? last - step : step;
                const [x, y] = toScreen(points[index], points[index + 1]);

                if (start && step === 0) {
                    context.moveTo(x, y);
                } else if (step === last || Math.abs(x - beforeX) + Math.abs(y - beforeY) >= 0.7) {
                    context.lineTo(x, y);
                } else {
                    continue;
                }

                beforeX = x;
                beforeY = y;
            }
        }

        function areas(shapes) {
            context.beginPath();

            for (const { rings, box } of shapes) {
                if (!inSight(box)) {
                    continue;
                }

                for (const ring of rings) {
                    ring.forEach(({ line, back }, index) => trace(line.points, back, index === 0));
                    context.closePath();
                }
            }
        }

        // The shapes are cut at the edges of the world, that is no coast. A
        // line from one edge to the other goes around behind it
        const isEdge = (x1, y1, x2, y2) => Math.abs(x1 - x2) > 0.5 || (x1 === x2 && (x1 <= 0.00001 || x1 >= 0.99999)) || (y1 > 0.9985 && y2 > 0.9985);

        function strokes(lines) {
            context.beginPath();

            for (const { points, box } of lines) {
                if (!inSight(box)) {
                    continue;
                }

                if (box[2] - box[0] < 0.5 && box[0] > 0.00001 && box[2] < 0.99999 && box[3] < 0.9985) {
                    trace(points, false, true);
                    continue;
                }

                for (let index = 0; index < points.length - 2; index += 2) {
                    if (!isEdge(points[index], points[index + 1], points[index + 2], points[index + 3])) {
                        context.moveTo(...toScreen(points[index], points[index + 1]));
                        context.lineTo(...toScreen(points[index + 2], points[index + 3]));
                    }
                }
            }
        }

        const shapesNow = () => (zoomOf(view.scale) >= ZOOM_DETAIL && loaded.detail) || loaded.world;

        // Find the country under the pointer, for a mouse that is not dragging
        function lightUp() {
            const shapes = shapesNow();
            let name = "";

            if (over && shapes && !pointing) {
                const found = countryIn(shapes, view.x + (over[0] - width / 2) / view.scale, view.y + (over[1] - height / 2) / view.scale);
                name = found ? found.name : "";
            }

            if (name !== lit) {
                lit = name;
                tell.onCountry(name);
            }
        }

        function drawShapes() {
            const shapes = shapesNow();

            if (!shapes) {
                return;
            }

            context.lineJoin = "round";
            context.fillStyle = colours.land;
            areas(shapes.countries.flatMap((one) => one.areas));
            context.fill("evenodd");
            const on = shapes.countries.find((one) => one.name === lit);

            // Inside of it, with nothing else in sight, the name is enough
            if (on && scaleFor(on.main) * 4 > view.scale) {
                context.fillStyle = colours.lit;
                areas(on.areas);
                context.fill("evenodd");
            }

            context.strokeStyle = colours.border;
            context.lineWidth = 1;
            strokes(shapes.borders);
            context.stroke();
            context.strokeStyle = colours.coast;
            strokes(shapes.coasts);
            context.stroke();
            context.fillStyle = colours.sea;
            areas(shapes.lakes);
            context.fill("evenodd");
            context.stroke();
        }

        const overlaps = (one, other) => one[0] < other[2] && one[2] > other[0] && one[1] < other[3] && one[3] > other[1];

        // Names go where there is room: the pins first, then what is largest
        function drawLabels(taken) {
            if (!loaded.names) {
                return;
            }

            const zoom = zoomOf(view.scale);
            context.textBaseline = "middle";
            context.lineWidth = 3;
            context.strokeStyle = colours.sea;

            const write = (one, size, fill, dot) => {
                const [x, y] = toScreen(one.x, one.y);

                if (x < 0 || y < 0 || x > width || y > height) {
                    return;
                }

                const long = context.measureText(one.name).width;
                const left = dot ? x + 6 : x - long / 2;
                const box = [left - 4, y - size * 0.7, left + long + 4, y + size * 0.7];

                if (taken.some((other) => overlaps(box, other))) {
                    return;
                }

                taken.push(box);
                context.fillStyle = fill;

                if (dot) {
                    context.beginPath();
                    context.arc(x, y, 2, 0, 2 * Math.PI);
                    context.fill();
                }

                context.globalAlpha = 0.6;
                context.strokeText(one.name, left, y);
                context.globalAlpha = 1;
                context.fillText(one.name, left, y);
            };

            context.font = `600 12px ${font}`;
            loaded.names.countries.filter((one) => one.name === lit).forEach((one) => write(one, 12, colours.city, false));
            loaded.names.countries.filter((one) => one.name !== lit && zoom >= one.from - 0.5 && zoom <= one.to).forEach((one) => write(one, 12, colours.country, false));
            context.font = `12px ${font}`;
            context.globalAlpha = 1;
            loaded.names.cities.filter((one) => zoom >= one.from).forEach((one) => write(one, 12, colours.city, true));
        }

        function drawScale() {
            const metres = EQUATOR_M * Math.cos(toLatitude(view.y) * Math.PI / 180) / view.scale;
            const most = metres * 110;
            const ten = 10 ** Math.floor(Math.log10(most));
            const long = [5, 2, 1].find((one) => one * ten <= most) * ten;
            bar.style.width = `${Math.round(long / metres)}px`;
            bar.textContent = long >= 1000 ? `${long / 1000} km` : `${long} m`;
        }

        // --- the pins ---------------------------------------------------------------

        // Pins that would lie on each other become one; the largest leads
        function clusters() {
            const found = [];

            for (const pin of [...pins].sort((one, other) => other.count - one.count)) {
                const [x, y] = toScreen(pin.x, pin.y);
                const near = found.find((one) => Math.hypot(one.x - x, one.y - y) < NEAR);

                if (near) {
                    near.pins.push(pin);
                } else {
                    found.push({ x, y, pins: [pin] });
                }
            }

            return found;
        }

        // Put the pins where they belong; return the room that they take
        function placePins() {
            // The scale and the name of the country are in the corners below
            const taken = [[0, height - 42, 140, height], [width - 180, height - 42, width, height]];
            const used = new Set();

            const all = clusters().filter((one) => one.x > -60 && one.y > -60 && one.x < width + 60 && one.y < height + 60);
            const spots = all.map(({ x, y }) => [x - 18, y - 18, x + 18, y + 18]);

            for (const { x, y, pins: inside } of all) {
                const key = inside.map((one) => one.key).sort().join(" ");
                const button = buttons.get(key) || makePin(key);
                const severity = Math.max(...inside.map((one) => one.severity));
                const name = inside.length > 1 ? `${inside.length} places` : inside[0].name;
                const count = inside.reduce((sum, one) => sum + one.count, 0);
                const on = inside.some((one) => one.key === selected);
                used.add(key);
                button.inside = inside;
                button.className = `map-pin sev-${severity}${on ? " on" : ""}${inside.length > 1 ? " many" : ""}`;
                button.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)`;
                button.firstChild.textContent = String(count);
                button.lastChild.textContent = name;
                const about = `${inside.map((one) => one.name).join(", ")}: ${count} ${count === 1 ? "device" : "devices"}${["", ", something to look at", ", a problem"][severity]}`;
                button.title = about;
                button.setAttribute("aria-label", about);

                // The name is below, if it does not lie on another one
                const half = Math.min(name.length * 3.9 + 8, 90);
                const box = [x - half, y + 18, x + half, y + 38];
                const room = ![...taken, ...spots].some((other) => overlaps(box, other));
                button.lastChild.hidden = !room;

                if (room) {
                    taken.push(box);
                }
            }

            for (const [key, button] of buttons) {
                if (!used.has(key)) {
                    button.remove();
                    buttons.delete(key);
                }
            }

            return [...taken, ...spots];
        }

        function makePin(key) {
            const button = document.createElement("button");
            button.type = "button";
            button.append(document.createElement("b"), document.createElement("span"));
            button.addEventListener("click", (event) => {
                // The end of a drag that began on a pin
                if ((dragged && event.detail) || pointing) {
                    return;
                }

                if (button.inside.length > 1) {
                    self.show(button.inside.map((one) => one.key));
                } else {
                    tell.onPick(button.inside[0].key);
                }
            });
            buttons.set(key, button);
            layer.append(button);
            return button;
        }

        // --- moving -------------------------------------------------------------------

        function wantDetail() {
            if (zoomOf(view.scale) >= ZOOM_DETAIL && !loaded.detail && !loaded.failed) {
                fetchPart("detail", unpackShapes);
            }
        }

        function fetchPart(name, prepare) {
            load(name, prepare).then((found) => {
                loaded[name] = found;
                redraw();
                tell.onLoad();
            }).catch((error) => {
                if (!loaded.failed) {
                    loaded.failed = true;
                    tell.onError(error.message);
                }
            });
        }

        // The place under the pointer stays where it is
        function zoomAt(factor, x, y) {
            const before = view.scale;
            view.scale = limit(before * factor, scaleMin(), TILE * 2 ** ZOOM_MAX);
            view.x += (x - width / 2) * (1 / before - 1 / view.scale);
            view.y += (y - height / 2) * (1 / before - 1 / view.scale);
            moves = null;
            redraw();
        }

        function pan(byX, byY) {
            view.x -= byX / view.scale;
            view.y -= byY / view.scale;
            moves = null;
            redraw();
        }

        // The scale that a box fits into the map with
        function scaleFor(box) {
            const room = (size) => Math.max(size - 120, size / 2);
            return Math.min(room(width) / Math.max(box[2] - box[0], 1e-9), room(height) / Math.max(box[3] - box[1], 1e-9));
        }

        // Go to another view. Over a long way it first goes far enough out
        function fly(x, y, scale) {
            flying = "";

            if (calm.matches || !framed) {
                Object.assign(view, { x, y, scale });
                moves = null;
                redraw();
                return;
            }

            const far = Math.max(Math.abs(x - view.x), Math.abs(y - view.y), 1e-9);
            const both = Math.max(Math.min(width, height) * 0.5 / far, scaleMin());
            const stops = [{ x, y, scale, ms: 700 }];

            if (both < Math.min(view.scale, scale) * 0.5) {
                stops.unshift({ x: (x + view.x) / 2, y: (y + view.y) / 2, scale: both, ms: 500 });
            }

            moves = { stops, from: null, start: 0 };
            redraw();
        }

        function move(now) {
            const stop = moves.stops[0];

            if (!moves.from) {
                moves.from = { ...view };
                moves.start = now;
            }

            const { from } = moves;
            const part = limit((now - moves.start) / stop.ms, 0, 1);
            const eased = part < 0.5 ? 2 * part * part : 1 - (2 - 2 * part) ** 2 / 2;
            view.scale = from.scale * (stop.scale / from.scale) ** eased;

            // So that it goes straight to the place, and does not swing
            const turn = 1 / from.scale - 1 / stop.scale;
            const left = Math.abs(Math.log(stop.scale / from.scale)) < 0.01 ? 1 - eased : (1 / view.scale - 1 / stop.scale) / turn;
            view.x = stop.x + (from.x - stop.x) * left;
            view.y = stop.y + (from.y - stop.y) * left;

            if (part === 1) {
                moves.stops.shift();
                moves.from = null;

                if (!moves.stops.length) {
                    moves = null;
                }
            }

            redraw();
        }

        node.addEventListener("wheel", (event) => {
            event.preventDefault();
            const box = node.getBoundingClientRect();
            const by = event.deltaY * (event.deltaMode === 1 ? 20 : 1) * (event.ctrlKey ? 5 : 1);
            zoomAt(Math.exp(-limit(by, -400, 400) * 0.002), event.clientX - box.left, event.clientY - box.top);
        }, { passive: false });

        node.addEventListener("pointerdown", (event) => {
            if (event.button === 0) {
                // What was dragged before is of no meaning for this one
                dragged = fingers.size > 0 && dragged;
                fingers.set(event.pointerId, { x: event.clientX, y: event.clientY, startX: event.clientX, startY: event.clientY });
            }
        });

        node.addEventListener("pointerleave", () => {
            over = null;
            redraw();
        });

        node.addEventListener("pointermove", (event) => {
            if (event.pointerType === "mouse") {
                // A pin is no country, and a drag takes the country along
                const box = node.getBoundingClientRect();
                over = event.target === canvas && !fingers.size ? [event.clientX - box.left, event.clientY - box.top] : over;
                redraw();
            }

            const one = fingers.get(event.pointerId);

            if (!one) {
                return;
            }

            const before = { ...one };
            one.x = event.clientX;
            one.y = event.clientY;

            if (!dragged && Math.hypot(one.x - one.startX, one.y - one.startY) < 5) {
                return;
            }

            if (!dragged) {
                // From here on it is a drag, also when it leaves the map
                dragged = true;
                node.setPointerCapture(event.pointerId);
                node.classList.add("dragged");
            }

            const other = [...fingers.values()].find((finger) => finger !== one);

            if (!other) {
                pan(one.x - before.x, one.y - before.y);
                return;
            }

            // Two fingers: what is between them stays between them
            const box = node.getBoundingClientRect();
            const wide = (finger) => Math.max(20, Math.hypot(finger.x - other.x, finger.y - other.y));
            pan((one.x - before.x) / 2, (one.y - before.y) / 2);
            zoomAt(wide(one) / wide(before), (one.x + other.x) / 2 - box.left, (one.y + other.y) / 2 - box.top);
        });

        // Zoom to a country that was pressed, unless it is that large already
        function pressCountry(x, y) {
            const shapes = shapesNow();
            const found = shapes && countryIn(shapes, x, y);

            if (found && scaleFor(found.main) > view.scale * 1.15) {
                self.showCountry(found.name);
            }
        }

        const release = (event) => {
            if (!fingers.delete(event.pointerId)) {
                return;
            }

            node.classList.toggle("dragged", fingers.size > 0);

            if (event.type === "pointerup" && !dragged && !fingers.size && !pointing && event.target === canvas) {
                const box = node.getBoundingClientRect();
                pressCountry(view.x + (event.clientX - box.left - width / 2) / view.scale, view.y + (event.clientY - box.top - height / 2) / view.scale);
            }

            if (event.type === "pointerup" && !dragged && !fingers.size && pointing) {
                const box = node.getBoundingClientRect();
                const x = view.x + (event.clientX - box.left - width / 2) / view.scale;
                const y = view.y + (event.clientY - box.top - height / 2) / view.scale;

                if (x >= 0 && x <= 1 && y >= 0 && y <= 1) {
                    pointing(toLatitude(y), toLongitude(x));
                }
            }
        };
        node.addEventListener("pointerup", release);
        node.addEventListener("pointercancel", release);

        canvas.addEventListener("dblclick", (event) => {
            // The first press of the two may have gone to a country already
            if (!pointing && !(moves && flying)) {
                const box = node.getBoundingClientRect();
                zoomAt(2, event.clientX - box.left, event.clientY - box.top);
            }
        });

        node.addEventListener("keydown", (event) => {
            const steps = { ArrowLeft: [1, 0], ArrowRight: [-1, 0], ArrowUp: [0, 1], ArrowDown: [0, -1] };

            if (event.ctrlKey || event.altKey || event.metaKey) {
                return;
            }

            if (steps[event.key]) {
                pan(steps[event.key][0] * width / 6, steps[event.key][1] * height / 6);
            } else if (event.key === "+" || event.key === "=") {
                self.zoom(2);
            } else if (event.key === "-") {
                self.zoom(0.5);
            } else if (event.key === "0") {
                self.show();
            } else {
                return;
            }

            event.preventDefault();
            event.stopPropagation();
        });

        new ResizeObserver(() => {
            const first = !width;
            width = node.clientWidth;
            height = node.clientHeight;

            if (!width || !height) {
                return;
            }

            const ratio = window.devicePixelRatio || 1;
            canvas.width = Math.round(width * ratio);
            canvas.height = Math.round(height * ratio);

            if (first) {
                self.show();
                framed = true;
            }

            redraw();
        }).observe(node);

        // --- what the page can do with it ------------------------------------------------

        // Each pin is {key, name, position, count, severity}
        self.setPins = (list) => {
            pins = list.map((one) => {
                const [latitude, longitude] = one.position.split(",").map(Number);
                return { ...one, x: toX(longitude), y: toY(latitude) };
            });
            redraw();
        };

        self.select = (key) => {
            selected = key;
            redraw();
        };

        self.zoom = (factor) => zoomAt(factor, width / 2, height / 2);

        // Show these pins, or all of them; without any the whole world
        self.show = (keys) => {
            const list = keys ? pins.filter((one) => keys.includes(one.key)) : pins;

            if (!width || !list.length) {
                fly(0.5, 0.4, Math.max(scaleMin(), 1));
                return;
            }

            const box = around(list.map((one) => [one.x, one.y, one.x, one.y]));

            // A single place is shown with the towns around it
            const most = list.length > 1 ? TILE * 2 ** ZOOM_MAX : Math.max(view.scale, TILE * 2 ** 9);
            const scale = Math.min(scaleFor(box), framed ? most : TILE * 2 ** 9);
            fly((box[0] + box[2]) / 2, (box[1] + box[3]) / 2, limit(scale, scaleMin(), TILE * 2 ** ZOOM_MAX));
        };

        // The countries with a name like this, those that begin so first
        self.findCountries = (text) => {
            const plain = (name) => name.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
            const words = plain(text);
            const names = loaded.names ? loaded.names.countries : [];
            const rank = (one) => Math.min(...[one.name, one.long].map((name) => plain(name).startsWith(words) ? 0 : plain(name).split(/[\s-]/).some((word) => word.startsWith(words)) ? 1 : 2));
            return names.map((one) => [rank(one), one.name, one.long]).filter(([place]) => place < 2).sort((one, other) => one[0] - other[0] || one[1].localeCompare(other[1])).map(([, name, long]) => ({ name, long }));
        };

        // The country of a position, empty for none. One at a coast can be in
        // the water here, then the country next to it counts
        self.countryOf = (position) => {
            const shapes = loaded.world;
            const [latitude, longitude] = position.split(",").map(Number);
            const x = toX(longitude);
            const y = toY(latitude);

            for (const far of shapes ? [0, 0.0002, 0.0006, 0.0012] : []) {
                for (let turn = 0; turn < 8; turn += 1) {
                    const found = countryIn(shapes, x + far * Math.cos(turn * Math.PI / 4), y + far * Math.sin(turn * Math.PI / 4));

                    if (found) {
                        return found.name;
                    }
                }
            }

            return "";
        };

        self.showCountry = (name) => {
            const found = loaded.world && loaded.world.countries.find((one) => one.name === name);
            const label = loaded.names && loaded.names.countries.find((one) => one.name === name);

            if (found) {
                const box = found.main;
                fly((box[0] + box[2]) / 2, (box[1] + box[3]) / 2, limit(scaleFor(box), scaleMin(), TILE * 2 ** 11));
            } else if (label) {
                // Too small for a shape of its own
                fly(label.x, label.y, TILE * 2 ** 9);
            }

            flying = name;
        };

        // The next press on the map is a position, null ends that
        self.point = (what) => {
            pointing = what;
            node.classList.toggle("pointing", Boolean(what));
        };

        // How much of it is there, for a page that waits for more
        self.loads = () => Object.values(loaded).filter(Boolean).length;

        self.retry = () => {
            loaded.failed = false;
            fetchPart("world", unpackShapes);
            fetchPart("names", unpackNames);
        };

        self.retry();
        return self;
    }

    return { create };
}());
