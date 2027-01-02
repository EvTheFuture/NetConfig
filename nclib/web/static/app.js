// netconfig-web: the page. It asks the server over /api and listens to its
// event stream. Text from files and switches is put in as text, never as
// markup.
"use strict";

(function () {
    // The kinds of devices that have lines of their own, and are asked over ssh
    const ROUTERS = ["openwrt", "linux"];
    const $ = (id) => document.getElementById(id);

    const state = {
        token: "",
        user: "",
        data: null,
        // Seconds the clock of the server is ahead of this one
        skew: 0,
        // The same for the times of signed requests, known before any login
        clockOff: 0,
        // This browser can come in again without the password
        remembered: false,
        filter: "all",
        query: "",
        // The switches picked in the overview, and the ports of a stack
        picked: new Set(),
        ports: new Set(),
        // What is marked in the grid and not set yet: by stack, then by port
        // {base, marks, moved}
        drafts: new Map(),
        // {type: "fleet"}, {type: "device", stack, tab}, {type: "backups", name}
        // or {type: "map", name}
        view: { type: "fleet" },
        // The position that is open on the map, and what was typed there
        spot: "",
        mapQuery: "",
        // The country under the pointer
        country: "",
        // What the next press on the map is for, {names} or {folder}, and the
        // device that was just put somewhere
        pointing: null,
        placed: null,
        // What was asked for the tab that is open
        device: null,
        // {type: "about", name}, {type: "group", name} or {type: "jobs"}
        panel: null,
        events: null,
        // The box that follows a job, and the one with its question
        jobBox: null,
        questionBox: null,
        // The jobs that were running, to tell how they end
        running: new Set(),
        // What is dragged to a folder: {names}, {group} or {folder}
        drag: null,
        // What the parts of the page were drawn from
        drawn: {},
    };

    const FILTERS = [
        ["all", "All devices", () => true, ""],
        ["look", "Need attention", (one) => one.severity >= 1, "warn"],
        ["bad", "Problems", (one) => one.severity === 2, "bad"],
        ["unsaved", "Not saved", (one) => one.saved === false, "warn"],
    ];

    const KEYS = [
        ["Everywhere", [
            [["↑", "↓"], "the row above, below"],
            [["Enter"], "open the row"],
            [["Space"], "pick the row, then the next"],
            [["c"], "nothing picked"],
            [["Esc"], "back, or close what is open"],
            [["R"], "ask every device"],
            [["B"], "make a backup of every device"],
            [["v"], "what was done since you logged in"],
            [["l"], "the saved logins and the master password"],
            [["A"], "your own login here: codes, passkeys, remembered browsers"],
            [["M"], "the map with the devices"],
            [["e"], "the files as text"],
            [["?"], "these keys"],
        ]],
        ["For the devices picked, or the row", [
            [["r"], "ask how they are configured"],
            [["p", "u"], "show what would change, and deploy it"],
            [["f"], "the files of an OpenWrt device or Linux host, as a deploy and a save would write them"],
            [["S"], "save on the device what it runs now"],
            [["i"], "about the device: its place, model, addresses"],
            [["g"], "its VLAN groups"],
            [["o"], "the folder it is in, like A/B/C. On the row of a folder: move it into another one"],
            [["N"], "another name for it. For a stack or a folder: on its row, or a stack picked as a whole"],
            [["I"], "take its VLANs and ports into the files"],
            [["C"], "copy the VLANs and ports of another switch to it, in the files"],
            [["D"], "a new device that is a copy of it, with another name and address"],
            [["m"], "move an Omada switch: another address and management VLAN"],
            [["w"], "the way to it"],
            [["t"], "the grid: which port is in which VLAN, and change it"],
            [["b"], "its backups: make, compare, restore, download"],
        ]],
        ["On the map", [
            [["←", "↑", "→", "↓"], "move it"],
            [["+", "-"], "zoom in, out"],
            [["0"], "show all devices"],
            [["/"], "find a place, a device or a country"],
        ]],
        ["In the grid", [
            [["←", "↑", "→", "↓"], "another cell"],
            [["Space"], "T tagged, U untagged, then empty"],
            [["t", "u", "Del"], "one of them at once"],
            [["a"], "U, and the other U of the port stays"],
        ]],
        ["In the rules of a firewall", [
            [["←", "↑", "→", "↓"], "another cell"],
            [["Enter"], "change the cell"],
            [["Del"], "empty it, then it is Any"],
            [["!"], "all but what is in the cell, and back"],
            [["a", "A"], "a new rule below, above"],
            [["c"], "copy the rule"],
            [["x"], "switch it off or on"],
            [["+", "-"], "move it down, up"],
            [["f"], "all fields of the rule"],
            [["D"], "remove it"],
        ]],
        ["In the overview", [
            [["a"], "add a device, on the row of a folder into that"],
            [["←", "→"], "fold the folder, open it"],
            [["+", "-"], "put the folder further down, up"],
            [["m"], "on the row of a folder: merge it into another one"],
            [["z"], "take the last change of the folders back"],
            [["n"], "a new VLAN group, on the row of a folder in that"],
            [["/"], "find a device"],
        ]],
    ];

    // --- small helpers ------------------------------------------------------

    function el(tag, cls, text) {
        const node = document.createElement(tag);

        if (cls) {
            node.className = cls;
        }

        if (text !== undefined && text !== null) {
            node.textContent = text;
        }

        return node;
    }

    function button(text, onClick, cls, title) {
        const node = el("button", "btn" + (cls ? " " + cls : ""), text);
        node.type = "button";

        if (title) {
            node.title = title;
        }

        node.addEventListener("click", (event) => {
            event.stopPropagation();
            onClick(event);
        });
        return node;
    }

    function add(parent, ...nodes) {
        parent.append(...nodes.filter((node) => node !== null && node !== undefined));
        return parent;
    }

    function plural(count, one, many) {
        return `${count} ${count === 1 ? one : many || one + "s"}`;
    }

    // How long ago a time was, as the full screen has it: 12m, 5h, 3d
    function age(at) {
        const s = Math.max(0, Math.floor(Date.now() / 1000 + state.skew - at));

        if (s < 3600) {
            return Math.floor(s / 60) + "m";
        }

        return s < 172800 ? Math.floor(s / 3600) + "h" : Math.floor(s / 86400) + "d";
    }

    function clock(at) {
        return new Date(at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
    }

    function stamp(at) {
        return new Date(at * 1000).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
    }

    function toast(text, bad, action, onAction) {
        const node = el("div", "toast" + (bad ? " bad" : ""), text);

        if (action) {
            node.append(button(action, () => {
                node.remove();
                onAction();
            }, "quiet"));
        }

        // An open box lies over everything else, so it goes into that
        const boxes = document.querySelectorAll("dialog[open]");
        const top = boxes.length ? boxes[boxes.length - 1] : null;

        if (top) {
            const place = top.querySelector(".toasts") || top.appendChild(el("div", "toasts"));
            place.append(node);
        } else {
            $("toasts").append(node);
        }

        setTimeout(() => node.remove(), bad || action ? 9000 : 5000);
        return node;
    }

    // Draw a part of the page only when what it shows is different
    function draw(name, values, how) {
        const key = JSON.stringify(values);

        if (state.drawn[name] !== key) {
            state.drawn[name] = key;
            keepFocus(how);
        }
    }

    // The row that has the focus keeps it when it is drawn again
    function keepFocus(how) {
        const row = document.activeElement && document.activeElement.closest(".row[data-key]");
        const box = row && row.parentElement.id;
        const key = row && row.dataset.key;
        how();

        if (box && $(box)) {
            const again = [...$(box).querySelectorAll(".row[data-key]")].find((one) => one.dataset.key === key);

            if (again && !document.querySelector("dialog[open]")) {
                again.focus({ preventScroll: true });
            }
        }
    }

    // --- the key of this browser -----------------------------------------------

    // It signs every request, so a copied cookie is of no use elsewhere. The
    // browser keeps the private half and gives it to nobody, this page neither.
    let keyPromise = null;

    function pack(bytes) {
        const text = [...new Uint8Array(bytes)].map((one) => String.fromCharCode(one)).join("");
        return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    }

    function unpack(text) {
        return Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (one) => one.charCodeAt(0));
    }

    function done(request) {
        return new Promise((resolve, reject) => {
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
    }

    async function findKey() {
        if (!window.crypto || !crypto.subtle) {
            return null;
        }

        const make = () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
        let pair;

        try {
            const open = indexedDB.open("netconfig", 1);
            open.onupgradeneeded = () => open.result.createObjectStore("keys");
            const store = await done(open);
            const read = () => done(store.transaction("keys").objectStore("keys").get("browser"));
            pair = await read();

            if (!pair) {
                try {
                    const made = await make();
                    await done(store.transaction("keys", "readwrite").objectStore("keys").add(made, "browser"));
                } catch (error) {
                    // Another tab was faster, its key is there now
                }

                pair = await read();
            }

            store.close();
        } catch (error) {
            pair = null;
        }

        // Without a place to keep it, it is good until the page is loaded again
        pair = pair || await make();
        return { sign: pair.privateKey, text: pack(await crypto.subtle.exportKey("spki", pair.publicKey)) };
    }

    function browserKey() {
        keyPromise = keyPromise || findKey().catch(() => null);
        return keyPromise;
    }

    // What proves that a request comes from this browser
    async function proof(method, path, body) {
        const key = await browserKey();

        if (!key) {
            return "";
        }

        const encode = (text) => new TextEncoder().encode(text);
        const when = Math.floor(Date.now() / 1000 + state.clockOff);
        const nonce = pack(crypto.getRandomValues(new Uint8Array(16)));
        const sum = [...new Uint8Array(await crypto.subtle.digest("SHA-256", encode(body || "")))].map((one) => one.toString(16).padStart(2, "0")).join("");
        const text = ["netconfig-request", method, path, when, nonce, sum].join("\n");
        return `${when}.${nonce}.${pack(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.sign, encode(text)))}`;
    }

    // An address for what the browser fetches by itself
    async function signedPath(path) {
        return `${path}${path.includes("?") ? "&" : "?"}proof=${await proof("GET", path)}`;
    }

    // These tell by themselves what a refused login means
    const LOGIN_PATHS = ["/api/login", "/api/resume", "/api/session"];

    async function api(path, body, again) {
        const options = { credentials: "same-origin", headers: {} };

        if (body !== undefined) {
            options.method = "POST";
            options.headers["Content-Type"] = "application/json";
            options.headers["X-Netconfig-Token"] = state.token;
            options.body = JSON.stringify(body);
        }

        const signed = await proof(options.method || "GET", path, options.body);

        if (signed) {
            options.headers["X-Netconfig-Proof"] = signed;
        }

        let response;

        try {
            response = await fetch(path, options);
        } catch (error) {
            return { ok: false, status: 0, data: { error: "netconfig-web does not answer" } };
        }

        let data = {};

        try {
            data = await response.json();
        } catch (error) {
            data = {};
        }

        // The clock here is wrong: go by that of the server
        if (response.status === 401 && data.clock && !again) {
            state.clockOff = data.clock - Date.now() / 1000;
            return api(path, body, true);
        }

        if (response.status === 401 && !LOGIN_PATHS.includes(path)) {
            showLogin();
        }

        return { ok: response.ok, status: response.status, data };
    }

    // Ask for something; what went wrong is told in a line at the top
    async function get(path) {
        const answer = await api(path);

        if (!answer.ok) {
            if (answer.status !== 401) {
                toast(answer.data.error || "that did not work", true);
            }

            return null;
        }

        return answer.data;
    }

    // Change something. When the server wants the password again it is asked
    // for. Returns the answer, or null; an error goes to WRONG.
    async function send(path, body, wrong) {
        let answer = await api(path, body);

        while (!answer.ok && answer.data.password) {
            const given = await askPassword(answer.data.error, answer.data.passkey);

            if (given === null) {
                return null;
            }

            answer = await api(path, { ...body, ...given });
        }

        if (!answer.ok) {
            if (answer.status !== 401) {
                (wrong || ((text) => toast(text, true)))(answer.data.error || "that did not work");
            }

            return null;
        }

        return answer.data;
    }

    const asked = {};

    // Answers can come in another order than they were asked for. The
    // function that is returned tells whether this is still the last one
    function latest(what) {
        asked[what] = (asked[what] || 0) + 1;
        const mine = asked[what];
        return () => asked[what] === mine;
    }

    function query(values) {
        return "?" + new URLSearchParams(values).toString();
    }

    // --- boxes ----------------------------------------------------------------

    // A box over the page. BUTTONS are [text, class, what it does]; one that
    // returns false leaves the box open. The first button is what Enter does.
    function box(title, body, buttons, options) {
        const node = el("dialog", "confirm" + (options && options.wide ? " wide" : ""));
        const form = el("form");
        const error = el("p", "form-error");
        const foot = el("div", "confirm-buttons");
        const self = { node, form, foot, title: el("h2", "", title), closed: false };
        error.setAttribute("role", "alert");
        error.hidden = true;
        form.method = "dialog";
        form.noValidate = true;
        add(form, self.title, ...body, error, foot);
        node.append(form);

        self.wrong = (text) => {
            error.textContent = text;
            error.hidden = !text;
        };

        self.close = () => {
            if (!self.closed) {
                self.closed = true;
                node.close();
                node.remove();

                if (options && options.onClose) {
                    options.onClose();
                }
            }
        };

        self.buttons = (list, leave) => {
            foot.replaceChildren();
            self.main = null;
            foot.append(button(leave || "Cancel", self.close, "quiet"));

            for (const [text, cls, what] of [...list].reverse()) {
                const press = button(text, async () => {
                    self.wrong("");
                    press.disabled = true;
                    const keep = await what();
                    press.disabled = false;

                    if (keep !== false) {
                        self.close();
                    }
                }, cls);
                foot.append(press);
                self.main = press;
            }
        };

        self.buttons(buttons, options && options.leave);
        form.addEventListener("submit", (event) => event.preventDefault());
        form.addEventListener("keydown", (event) => {
            if (event.key === "Enter" && event.target.matches("input")) {
                event.preventDefault();

                if (self.main && !self.main.disabled && !(options && options.careful)) {
                    self.main.click();
                }
            }
        });
        node.addEventListener("cancel", (event) => {
            event.preventDefault();
            self.close();
        });
        document.body.append(node);
        node.showModal();
        return self;
    }

    function field(label, input, hint) {
        const node = el("label", "field");
        return add(node, el("span", "", label), input, hint ? el("span", "hint", hint) : null);
    }

    // The same for more than one thing to press, which a label cannot hold
    function group(label, input, hint) {
        const node = el("div", "field");
        return add(node, el("span", "", label), input, hint ? el("span", "hint", hint) : null);
    }

    function textInput(value, type) {
        const node = el("input");
        node.type = type || "text";
        node.value = value || "";
        node.spellcheck = false;
        node.autocapitalize = "none";
        node.autocomplete = "off";
        return node;
    }

    function check(text, on) {
        const node = el("label", "check");
        const input = el("input");
        input.type = "checkbox";
        input.checked = Boolean(on);
        add(node, input, el("span", "", text));
        node.input = input;
        return node;
    }

    // A text that can be chosen from a list, or typed. KNOWN are {value, text}.
    // With many the values have commas between them, with only nothing else
    // than what is listed is right.
    function combo(label, value, known, options) {
        const how = options || {};
        const node = el("div", "combo");
        const input = textInput(value);
        const list = el("div", "combo-list");
        input.setAttribute("aria-label", label);
        input.readOnly = Boolean(how.only);
        list.hidden = true;

        const values = () => input.value.split(",").map((one) => one.trim()).filter(Boolean);

        const fill = () => {
            list.replaceChildren();

            for (const one of known) {
                const press = el("button", "", one.name || one.value || one.text);
                const on = how.many ? values().includes(one.value) : input.value.trim() === one.value;
                press.type = "button";
                press.setAttribute("aria-pressed", String(on));

                // As a tree: the last level of a path, moved in
                if (one.name) {
                    press.classList.add("leaf");
                    press.title = one.value;
                    press.style.setProperty("--d", String(one.level));
                }

                if (one.value && one.text) {
                    press.append(el("span", "dim", one.text));
                }

                press.addEventListener("click", () => {
                    if (!how.many) {
                        input.value = one.value;
                        list.hidden = true;
                    } else if (on) {
                        input.value = values().filter((other) => other !== one.value).join(",");
                    } else {
                        // These say all by themselves, so nothing goes with them
                        const alone = ["all", "any"];
                        const rest = alone.includes(one.value) ? [] : values().filter((other) => !alone.includes(other));
                        input.value = [...rest, one.value].join(",");
                    }

                    fill();
                    input.dispatchEvent(new Event("change"));
                });
                list.append(press);
            }
        };

        add(node, input);

        if (known.length) {
            const open = button("Choose", () => {
                list.hidden = !list.hidden;
                fill();
            }, "", "What is likely, to choose from");
            node.append(open);

            if (how.only) {
                input.addEventListener("click", () => open.click());
            }
        }

        node.append(list);
        node.value = () => input.value.trim();
        node.values = values;
        node.input = input;
        return node;
    }

    // The password of the page once more, or a passkey; null for neither
    function askPassword(text, passkey) {
        return new Promise((resolve) => {
            const input = textInput("", "password");
            const first = text.endsWith("to confirm");
            let given = null;
            input.autocomplete = "current-password";
            const self = box("Confirm it", [field("The password you log in here with", input, first ? "It is not asked for again for two minutes." : "")], [
                ["Go on", "primary", () => {
                    given = input.value ? { password: input.value } : null;
                }],
            ], { onClose: () => resolve(given) });

            if (passkey && window.PublicKeyCredential) {
                self.foot.prepend(button("Use a passkey", async () => {
                    try {
                        given = { passkey: await usePasskey(passkey) };
                        self.close();
                    } catch (error) {
                        self.wrong(passkeyError(error));
                    }
                }));
            }

            self.wrong(first ? "" : text);
            input.focus();
        });
    }

    // --- passkeys ----------------------------------------------------------------

    function passkeyError(error) {
        return error.name === "NotAllowedError" ? "No passkey was given." : error.name === "InvalidStateError" ? "That device has a passkey for you already." : `That did not work: ${error.message}`;
    }

    // Let a passkey sign what the server asks for
    async function usePasskey(ask) {
        const one = await navigator.credentials.get({ publicKey: { challenge: unpack(ask.challenge), rpId: ask.host, userVerification: "required" } });
        const { response } = one;
        return { id: pack(one.rawId), client: pack(response.clientDataJSON), data: pack(response.authenticatorData), signature: pack(response.signature) };
    }

    async function makePasskey(ask) {
        const one = await navigator.credentials.create({
            publicKey: {
                challenge: unpack(ask.challenge),
                rp: { id: ask.host, name: "netconfig" },
                user: { id: unpack(ask.account), name: ask.user, displayName: ask.user },
                pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
                excludeCredentials: ask.known.map((id) => ({ type: "public-key", id: unpack(id) })),
                authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
                attestation: "none",
            },
        });
        const { response } = one;
        return { id: pack(one.rawId), client: pack(response.clientDataJSON), data: pack(response.getAuthenticatorData()), key: pack(response.getPublicKey()) };
    }

    // --- jobs -------------------------------------------------------------------

    // The title, and how far it is
    function jobTitle(job) {
        return job.title + (job.state !== "running" ? "" : job.waits ? ", waiting" : job.total ? `, ${job.at} of ${job.total}` : "");
    }

    // Follow a job in a box. It goes on when the box is closed.
    function openJob(id) {
        if (state.jobBox) {
            state.jobBox.close();
        }

        const log = el("pre", "log");
        const one = box("", [log], [], {
            wide: true,
            leave: "Close",
            careful: true,
            onClose: () => {
                if (state.jobBox === one) {
                    state.jobBox = null;
                }
            },
        });
        one.id = id;
        one.log = log;
        state.jobBox = one;

        // A question that was faster than this box would be under it
        if (state.questionBox) {
            state.questionBox.node.close();
            state.questionBox.node.showModal();
            state.questionBox.node.querySelector("input").focus();
        }

        followJob();
    }

    async function followJob() {
        const one = state.jobBox;

        if (!one) {
            return;
        }

        const newest = latest("job");
        const answer = await api("/api/job" + query({ id: one.id }));

        if (!answer.ok || state.jobBox !== one || !newest()) {
            return;
        }

        const job = answer.data;
        const shown = job.state === "running" && job.kind === "changes" && !job.waits ? "Asking" : jobTitle(job);
        const low = one.log.scrollTop + one.log.clientHeight >= one.log.scrollHeight - 8;
        const key = JSON.stringify(job);

        if (one.key === key) {
            return;
        }

        one.key = key;
        one.title.textContent = job.state === "failed" ? `${shown}: stopped` : shown;
        one.title.classList.toggle("turning", job.state === "running");
        one.log.replaceChildren(...(one.whole && job.whole.length ? job.whole : job.lines).map((line) => el("span", line.colour, line.text + "\n")));

        if (job.picture.length) {
            one.log.prepend(drawQr(job.picture), "\n\n");
        }

        // What goes on is followed at its end, a result is read from its start
        if (["changes", "client", "compare", "files"].includes(job.kind)) {
            one.log.scrollTop = 0;
        } else if (low) {
            one.log.scrollTop = one.log.scrollHeight;
        }

        const some = job.ignorable ? [["Ignore some of it", "", () => { ignoreSome(job); }]] : [];

        if (job.with_files.length) {
            some.unshift(["Show the files", "", () => { start("/api/files", { names: job.with_files }, true); }]);
        }

        if (job.kind === "changes" && job.ready) {
            const deploy = (save) => async () => {
                const next = await send("/api/deploy", { job: job.id, save }, one.wrong);

                if (next) {
                    openJob(next.job);
                }

                return false;
            };
            const verb = job.move ? "Move" : "Deploy";
            one.buttons([[verb, "primary", deploy(false)], [`${verb} and save`, "", deploy(true)], ...some], "Cancel");
            one.foot.title = "Without saving, a restart of the device goes back to how it was";
        } else if (job.whole.length) {
            one.buttons([[one.whole ? "Only what is different" : "The whole files", "", () => {
                one.whole = !one.whole;
                one.key = "";
                followJob();
                return false;
            }]], "Close");
        } else if (job.file) {
            one.buttons([["Download", "primary", async () => {
                const link = el("a");
                link.href = await signedPath("/api/download" + query({ id: job.id }));
                link.download = job.file;
                link.click();
            }]], "Close");
        } else {
            const stop = async () => {
                await send("/api/stop", { job: job.id }, one.wrong);
                return false;
            };
            one.buttons(job.stops ? [["Stop", "", stop]] : some, job.state === "running" ? "Leave it running" : "Close");
        }
    }

    // Start a job. SHOW opens a box for it, else only its end is told
    async function start(path, body, show, wrong) {
        const answer = await send(path, body, wrong);

        if (answer && answer.job) {
            state.running.add(answer.job);

            if (show) {
                openJob(answer.job);
            }
        }

        return answer;
    }

    // Mark what netconfig leaves alone, then look again what would change
    async function ignoreSome(job) {
        const answer = await get("/api/ignorable" + query({ id: job.id }));

        if (!answer) {
            return;
        }

        const several = new Set(answer.rows.map((one) => one.name)).size > 1;
        const marks = answer.rows.map((one) => check(`${several ? one.name + " " : ""}${one.label}  (${one.mark}: ${one.words})`, one.ignored));
        box("What to ignore", [el("p", "", "What is marked is left alone: no deploy, save or import has to do with it."), ...marks], [["Done", "primary", async () => {
            const rows = answer.rows.map((one, index) => ({ name: one.name, kind: one.kind, key: one.key, ignored: marks[index].input.checked })).filter((one, index) => one.ignored !== answer.rows[index].ignored);

            if (rows.length && !await send("/api/ignore", { rows })) {
                return false;
            }

            if (rows.length) {
                start("/api/changes", { names: job.names }, true);
            }
        }]], { wide: true });
    }

    function watchJobs() {
        for (const job of state.data.jobs) {
            if (job.kind === "look") {
                // The box that asked for it shows what came out
                continue;
            } else if (job.state === "running") {
                state.running.add(job.id);
            } else if (state.running.delete(job.id) && !(state.jobBox && state.jobBox.id === job.id)) {
                const bad = job.state === "failed";
                toast(job.last || job.title, bad, "Show", () => openJob(job.id));
            }
        }

        askQuestion();
        followJob();
    }

    // A job that needs a password asks for it here
    function askQuestion() {
        const job = state.data.jobs.find((one) => one.question);
        const key = job ? job.id + job.question.title + job.question.text : "";
        const open = state.questionBox;

        if (open && open.key === key) {
            return;
        }

        if (open) {
            open.answered = true;
            open.close();
        }

        if (!job) {
            return;
        }

        const input = textInput("", "password");
        let text = null;
        // Not the password of this page, so the browser shall not offer it
        input.autocomplete = "off";
        const one = box(job.question.title, [field(job.question.text, input)], [
            ["Go on", "primary", () => {
                text = input.value;
            }],
        ], {
            onClose: () => {
                state.questionBox = null;

                if (!one.answered) {
                    api("/api/answer", { job: job.id, text });
                }
            },
        });
        one.key = key;
        state.questionBox = one;
        input.focus();
    }

    // --- logging in and out -------------------------------------------------------

    function showLogin(message) {
        if (state.events) {
            state.events.close();
            state.events = null;
        }

        // Nothing is answered for a login that is over
        if (state.questionBox) {
            state.questionBox.answered = true;
        }

        for (const node of document.querySelectorAll("dialog")) {
            node.remove();
        }

        Object.assign(state, { token: "", data: null, device: null, panel: null, jobBox: null, questionBox: null, drawn: {} });
        state.picked.clear();
        state.ports.clear();
        state.drafts.clear();
        state.running.clear();
        $("fleet").replaceChildren();
        $("device").replaceChildren();
        $("panel").hidden = true;
        $("app").hidden = true;
        $("login").hidden = false;
        $("login-password").value = "";
        $("login-code").value = "";
        $("login-second").hidden = true;
        $("login-resume").hidden = !state.remembered;
        $("login-resume").textContent = `Go on as ${state.user}`;
        loginError(message);
        (state.remembered ? $("login-resume") : $("login-user")).focus();
    }

    function loginError(text) {
        $("login-error").hidden = !text;
        $("login-error").textContent = text || "";
    }

    // Show what the server can do for a login
    function offer(data) {
        $("login-keep").hidden = !data.keys;
        $("login-passkey").hidden = !data.passkey || !window.PublicKeyCredential;
    }

    async function logIn(values) {
        const key = await browserKey();
        const remember = $("login-remember").checked;
        const answer = await api("/api/login", { ...values, key: key ? key.text : "", remember });
        const { data } = answer;

        if (answer.ok) {
            state.remembered = remember && !$("login-keep").hidden;
            $("login-password").value = "";
            $("login-code").value = "";
            enter(data);
        } else if (data.second) {
            // The password was right, that is not all
            $("login-second").hidden = false;
            $("login-second").firstElementChild.textContent = data.second.code ? "Code from your app, or a recovery code" : "Use your passkey, or type a recovery code";
            $("login-passkey").hidden = !data.second.passkey || !window.PublicKeyCredential;
            loginError("");
            $("login-code").focus();
        } else if (data.again) {
            $("login-code").value = "";
            loginError(data.error);
            $("login-code").focus();
        } else {
            state.remembered = false;
            showLogin(data.error || "that did not work");
        }
    }

    async function logInWithPasskey() {
        // What it signs is good for a few minutes only, so it is asked for now
        const { data } = await api("/api/session");

        if (!data.passkey) {
            loginError(data.error || "There is no passkey for this address.");
            return;
        }

        let passkey;

        try {
            passkey = await usePasskey(data.passkey);
        } catch (error) {
            loginError(passkeyError(error));
            return;
        }

        await logIn({ passkey });
    }

    // Come in again with the key of a remembered browser
    async function resume() {
        const key = await browserKey();

        if (!key) {
            return null;
        }

        const answer = await api("/api/resume", { key: key.text });

        // Without an answer it may still be
        state.remembered = answer.ok || (state.remembered && answer.status !== 401);
        return answer;
    }

    function enter(session) {
        state.token = session.token;
        state.user = session.user;
        $("login").hidden = true;
        $("app").hidden = false;
        readPlace();
        listen();
    }

    async function listen() {
        const { token } = state;
        const path = await signedPath("/api/events");

        // Logged out meanwhile
        if (state.token !== token) {
            return;
        }

        const events = new EventSource(path);
        state.events = events;
        events.addEventListener("state", (event) => take(JSON.parse(event.data)));
        events.addEventListener("over", () => showLogin("You were logged out: log in again."));
        events.addEventListener("error", () => {
            // The browser would ask with the same signature, which is used up
            events.close();

            if (state.events === events) {
                $("bar-way").textContent = "no contact, trying again...";
                setTimeout(() => listenAgain(events), 3000);
            }
        });
    }

    async function listenAgain(events) {
        const answer = state.events === events ? await api("/api/session") : null;

        if (!answer || state.events !== events) {
            return;
        }

        if (answer.ok) {
            listen();
        } else if (answer.status === 401) {
            offer(answer.data);
            showLogin("You were logged out: log in again.");
        } else {
            setTimeout(() => listenAgain(events), 3000);
        }
    }

    async function begin() {
        let answer = await api("/api/session");

        if (answer.status === 401) {
            offer(answer.data);
            answer = answer.data.keys && await resume() || answer;
        }

        if (answer.ok) {
            enter(answer.data);
        } else {
            showLogin(answer.status === 401 ? "" : answer.data.error);
        }
    }

    // --- what the server tells -----------------------------------------------------

    // A switch that got another name, here or elsewhere, as [old, new]: one is
    // gone and one is new, at the same address. Else null
    function renamedSwitch(before, after) {
        const without = (some, others) => some.filter((one) => !others.some((other) => other.name === one.name));
        const [gone, fresh] = [without(before.switches, after.switches), without(after.switches, before.switches)];
        const same = gone.length === 1 && fresh.length === 1 && gone[0].address === fresh[0].address && gone[0].kind === fresh[0].kind;
        return same ? [gone[0].name, fresh[0].name] : null;
    }

    // What is picked, marked and open goes on under the new name
    function followSwitch(old, name) {
        const moved = (key) => {
            const [one, port] = JSON.parse(key);
            return one === old ? portKey({ switch: name, port }) : key;
        };

        if (state.picked.delete(old)) {
            state.picked.add(name);
        }

        state.ports = new Set([...state.ports].map(moved));

        for (const [stack, marks] of state.drafts) {
            state.drafts.set(stack, new Map([...marks].map(([key, value]) => [moved(key), value])));
        }

        if (state.panel && state.panel.type === "about" && state.panel.name === old) {
            state.panel = { type: "about", name };
        }

        if (state.view.type === "backups" && state.view.name === old) {
            state.view = { ...state.view, name };
            history.replaceState(null, "", `#/backups/${encodeURIComponent(name)}`);
        }
    }

    // A stack that got another name, here or elsewhere: what is shown and
    // what is marked in its grid go on under the new one. RENAMED is what
    // renamedSwitch found
    function followStacks(before, after, renamed) {
        const now = new Map(after.switches.map((one) => [one.name, one.stack]));
        const there = new Set(now.values());

        for (const { name, members: were } of before.stacks) {
            const names = new Set(were.map((one) => now.get(renamed && one === renamed[0] ? renamed[1] : one)));
            const [other] = names;

            if (there.has(name) || names.size !== 1 || !other) {
                continue;
            }

            if (state.drafts.has(name)) {
                state.drafts.set(other, state.drafts.get(name));
                state.drafts.delete(name);
            }

            if (state.view.type === "device" && state.view.stack === name) {
                state.view = { ...state.view, stack: other };
                history.replaceState(null, "", placeHash(other, state.view.tab));
            }
        }
    }

    function take(data) {
        if (state.data) {
            const renamed = renamedSwitch(state.data, data);

            if (renamed) {
                followSwitch(...renamed);
            }

            followStacks(state.data, data, renamed);
        }

        state.data = data;
        state.skew = data.clock - Date.now() / 1000;
        const names = new Set(data.switches.map((one) => one.name));

        for (const name of [...state.picked]) {
            if (!names.has(name)) {
                state.picked.delete(name);
            }
        }

        render();
        loadSoon();
        watchJobs();
    }

    let loading = null;

    // While a job writes its lines there are many changes a second
    function loadSoon() {
        if (!loading) {
            loading = setTimeout(() => {
                loading = null;
                loadDevice();
                renderPanel();
            }, 120);
        }
    }

    function render() {
        if (!state.data) {
            return;
        }

        const { data } = state;
        const running = data.jobs.filter((job) => job.state === "running");
        $("bar-way").textContent = `${state.user}, ${data.logins.open ? "saved logins open" : data.logins.exists ? "saved logins closed" : "no saved logins"}`;
        $("btn-jobs").textContent = running.length > 1 ? `${running.length} tasks` : running.length ? jobTitle(running[0]) : "Log";
        $("btn-jobs").classList.toggle("turning", running.length > 0);
        $("btn-jobs").classList.toggle("is-busy", running.length > 0);
        $("notice").hidden = !data.broken;
        $("notice").textContent = data.broken ? `A mistake in the files: ${data.broken}. What was read before is shown; Files has the text.` : "";
        $("view-fleet").hidden = state.view.type !== "fleet";
        $("view-device").hidden = state.view.type === "fleet" || state.view.type === "map";
        $("view-map").hidden = state.view.type !== "map";

        if (state.view.type === "fleet") {
            renderFleet();
        } else if (state.view.type === "map") {
            renderMap();
        } else if (state.view.type === "backups") {
            renderBackupPlace();
        } else {
            renderPlace();
        }

        renderTray();
    }

    // --- the overview ----------------------------------------------------------------

    function find(name) {
        return state.data.switches.find((one) => one.name === name);
    }

    function shown(one) {
        const words = [one.name, one.stack, one.address, one.location, one.folder, one.model, one.note, ...one.groups].join(" ").toLowerCase();
        return FILTERS.find((entry) => entry[0] === state.filter)[2](one) && words.includes(state.query.toLowerCase());
    }

    function cell(label, text, cls) {
        const node = el("div", "c" + (cls ? " " + cls : "") + (text ? "" : " empty-cell"), text || "-");
        node.dataset.label = label + " ";
        node.setAttribute("role", "cell");

        if (text) {
            node.title = text;
        }

        return node;
    }

    function pickBox(on, label, onChange) {
        const node = el("div", "pick");
        const input = el("input");
        input.type = "checkbox";
        input.checked = on;
        input.setAttribute("aria-label", label);
        input.addEventListener("click", (event) => event.stopPropagation());
        input.addEventListener("change", onChange);
        node.addEventListener("click", (event) => event.stopPropagation());
        return add(node, input);
    }

    function row(key, cls, onOpen) {
        const node = el("div", "row " + cls);
        node.dataset.key = key;
        node.tabIndex = 0;
        node.setAttribute("role", "row");
        node.addEventListener("click", onOpen);
        node.open = onOpen;
        return node;
    }

    function head(columns) {
        const node = el("div", "row head");
        node.setAttribute("role", "row");

        for (const [text, cls] of columns) {
            const one = el("div", cls || "", text);
            one.setAttribute("role", "columnheader");
            node.append(one);
        }

        return node;
    }

    // --- the widths of columns ------------------------------------------------

    // Kept in this browser, by table: {names, widths}. A table without any
    // has those of app.css.
    const WIDTHS = "netconfig-columns";
    const LEAST = 48;
    // The last column with a title takes the room that is left
    const LEAST_LAST = 96;

    function readWidths() {
        try {
            return JSON.parse(localStorage.getItem(WIDTHS)) || {};
        } catch (error) {
            return {};
        }
    }

    const widths = readWidths();

    function keepWidths() {
        try {
            localStorage.setItem(WIDTHS, JSON.stringify(widths));
        } catch (error) {
            // Without a place to keep them they are good until the next load
        }
    }

    const lastTitled = (names) => names.findLastIndex(Boolean);

    // The columns for the style sheet. They get narrower in a small window.
    // One of them can be as wide as its text, to see how wide that is.
    function tracks(names, sizes, fit) {
        const last = lastTitled(names);
        return sizes.map((size, index) => {
            if (index === fit) {
                return "max-content";
            }

            if (index === last) {
                return `minmax(${LEAST_LAST}px, 1fr)`;
            }

            return names[index] ? `minmax(${LEAST}px, ${size}px)` : `${size}px`;
        }).join(" ");
    }

    // They are set for the whole page, so a table that is drawn again while
    // one is dragged has them too
    function useWidths(key, fit) {
        const kept = widths[key];
        const root = document.documentElement;

        if (kept) {
            root.style.setProperty(`--cols-${key}`, tracks(kept.names, kept.widths, fit));
        } else {
            root.style.removeProperty(`--cols-${key}`);
        }

        for (const one of document.querySelectorAll(`.default-widths[data-key="${key}"]`)) {
            one.hidden = !kept;
        }
    }

    // Make a column wider or narrower. What it gets is taken from those to
    // the right of it, the last one first, so the table fits the page.
    function resize(key, names, from, index, want) {
        const sizes = [...from];
        const last = lastTitled(names);
        let more = Math.max(LEAST, Math.round(want)) - sizes[index];

        if (more < 0) {
            sizes[index] += more;
            sizes[last] -= more;
        }

        for (let other = last; other > index && more > 0; other -= 1) {
            const spare = names[other] ? sizes[other] - (other === last ? LEAST_LAST : LEAST) : 0;
            const taken = Math.max(0, Math.min(more, spare));
            sizes[other] -= taken;
            sizes[index] += taken;
            more -= taken;
        }

        widths[key] = { names, widths: sizes };
        useWidths(key);
    }

    // As wide as the longest text in it
    function fitColumn(list, key, names, from, index) {
        widths[key] = { names, widths: from };
        useWidths(key, index);
        let most = 0;

        for (const line of list.querySelectorAll(".row")) {
            const cells = [...line.children].flatMap((one) => one.classList.contains("cells") ? [...one.children] : [one]);

            // The row of a stack has one cell over all the columns
            if (cells.length === names.length) {
                most = Math.max(most, cells[index].getBoundingClientRect().width);
            }
        }

        resize(key, names, from, index, Math.ceil(most));
        keepWidths();
    }

    // What is at the right edge of the title of a column, to drag it
    function grip(list, key, names, index) {
        const node = el("div", "grip");
        const line = () => node.closest(".row.head");
        const measure = () => [...line().children].slice(0, names.length).map((one) => Math.round(one.getBoundingClientRect().width));
        node.tabIndex = 0;
        node.title = "Drag to change the width, double-click to fit the text";
        node.setAttribute("role", "separator");
        node.setAttribute("aria-orientation", "vertical");
        node.setAttribute("aria-label", `Width of ${names[index]}`);

        const tell = () => node.setAttribute("aria-valuenow", String(measure()[index]));
        node.addEventListener("focus", tell);
        node.addEventListener("dblclick", () => fitColumn(list, key, names, measure(), index));

        node.addEventListener("pointerdown", (event) => {
            if (event.button !== 0) {
                return;
            }

            const from = measure();
            const start = event.clientX;
            const over = new AbortController();
            let moved = false;

            // Listened to on the window, as the table can be drawn again
            // meanwhile
            const listen = (name, what) => window.addEventListener(name, (other) => {
                if (other.pointerId === event.pointerId) {
                    what(other);
                }
            }, { signal: over.signal });

            const end = () => {
                over.abort();
                document.documentElement.classList.remove("resizing");

                if (moved) {
                    keepWidths();
                }
            };

            document.documentElement.classList.add("resizing");
            listen("pointermove", (other) => {
                moved = moved || other.clientX !== start;

                if (moved) {
                    resize(key, names, from, index, from[index] + other.clientX - start);
                }
            });
            listen("pointerup", end);
            listen("pointercancel", end);
        });

        node.addEventListener("keydown", (event) => {
            const step = { ArrowLeft: -16, ArrowRight: 16 }[event.key];

            if (step) {
                const from = measure();
                resize(key, names, from, index, from[index] + step);
                keepWidths();
                tell();
            } else if (event.key === "Enter") {
                fitColumn(list, key, names, measure(), index);
                tell();
            } else {
                return;
            }

            event.preventDefault();
            event.stopPropagation();
        });
        return node;
    }

    // The head of a table with columns that can be resized. The key is what
    // its widths are kept under.
    function sizedHead(list, key, columns) {
        const node = head(columns);
        const names = columns.map(([text]) => text);
        const last = lastTitled(names);

        // Kept by a version with other columns
        if (widths[key] && JSON.stringify(widths[key].names) !== JSON.stringify(names)) {
            delete widths[key];
        }

        names.forEach((name, index) => {
            if (name && index < last) {
                node.children[index].append(grip(list, key, names, index));
            }
        });

        const back = button("↺", () => {
            delete widths[key];
            keepWidths();
            useWidths(key);
        }, "quiet default-widths", "Default widths of the columns");
        back.dataset.key = key;
        back.hidden = !widths[key];
        back.setAttribute("aria-label", "Default widths of the columns");
        node.append(back);
        list.style.setProperty("--cols", `var(--cols-${key})`);
        useWidths(key);
        return node;
    }

    // --- folders --------------------------------------------------------------

    // Kept in this browser: the paths of those that are folded
    const FOLDED = "netconfig-folded";

    function readFolded() {
        try {
            const found = JSON.parse(localStorage.getItem(FOLDED));
            return new Set(Array.isArray(found) ? found : []);
        } catch (error) {
            return new Set();
        }
    }

    const folded = readFolded();

    function keepFolded() {
        try {
            localStorage.setItem(FOLDED, JSON.stringify([...folded]));
        } catch (error) {
            // Without a place to keep them they are good until the next load
        }
    }

    function fold(path, on) {
        if (on) {
            folded.add(path);
        } else {
            folded.delete(path);
        }

        keepFolded();
        render();
    }

    const isInside = (path, folder) => `${path}/`.startsWith(`${folder}/`);

    // So that what was just put somewhere is seen
    function openFolder(folder) {
        for (const path of [...folded].filter((one) => isInside(folder, one))) {
            folded.delete(path);
        }

        keepFolded();
    }

    const groupsIn = (folder) => state.data.groups.filter((one) => one.folder && isInside(one.folder, folder));

    // How much is in a folder: devices, VLAN groups or both
    function insideWords(one) {
        const count = groupsIn(one.name).length;
        return [one.members.length ? plural(one.members.length, "device") : "", count ? plural(count, "VLAN group") : ""].filter(Boolean).join(", ") || "empty";
    }

    const foldersKnown = () => state.data.tree.filter((one) => one.kind === "folder");
    const folderChoice = (known) => known.map((one) => ({ value: one.name, name: one.name.split("/").pop(), level: one.level, text: insideWords(one) }));

    // The same as the server does with it
    const cleanFolder = (text) => text.split("/").map((one) => one.split(/\s+/).filter(Boolean).join(" ")).filter(Boolean).join("/");

    function editFolder(names) {
        const now = new Set(names.map((name) => find(name).folder));
        const input = combo("Folder", now.size === 1 ? [...now][0] : "", folderChoice(foldersKnown()));
        const self = box(`Folder of ${names.length === 1 ? names[0] : plural(names.length, "device", "devices")}`, [group("The folder it is shown in", input, "With as many levels as you like, like A/B/C. Empty: at the top. A stack goes as a whole. Kept here only")], [
            ["Set", "primary", async () => {
                const folder = cleanFolder(input.value());

                if (!await send("/api/folder", { names, folder }, self.wrong)) {
                    return false;
                }

                openFolder(folder);
                render();
                return undefined;
            }],
        ]);
        input.input.focus();
    }

    function editGroupFolder(one) {
        const input = combo("Folder", one.folder, folderChoice(foldersKnown()));
        const self = box(`Folder of the VLAN group ${one.name}`, [group("The folder it is shown in", input, "With as many levels as you like, like A/B/C. Empty: in the list below the devices. Which devices get its VLANs stays as it is")], [
            ["Set", "primary", async () => {
                const folder = cleanFolder(input.value());

                if (!await send("/api/groupfolder", { group: one.name, folder }, self.wrong)) {
                    return false;
                }

                openFolder(folder);
                render();
                return undefined;
            }],
        ]);
        input.input.focus();
    }

    const above = (folder) => folder.split("/").slice(0, -1).join("/");
    const hasFolder = (path) => foldersKnown().some((one) => one.name === path);

    async function undoFolders() {
        if (await send("/api/undofolders", {})) {
            toast("The last change of the folders is taken back");
        }
    }

    let undoable = null;

    // After the box is closed, or the message would go with it. Only the last
    // change can be taken back, so an older message goes
    function toldFolders(text) {
        setTimeout(() => {
            if (undoable) {
                undoable.remove();
            }

            undoable = toast(text, false, "Undo", undoFolders);
        });
    }

    // Two folders become one only on a yes
    function askMerge(old, now) {
        return new Promise((done) => {
            let yes = false;
            box(`There is a folder ${now} already`, [el("p", "", `All that is in ${old} goes into it, and ${old} is gone. Folders in them with the same name become one too.`)], [
                ["Make one of the two", "primary", () => {
                    yes = true;
                }],
            ], { onClose: () => done(yes) });
        });
    }

    // Another path for a folder, here and in what is folded
    async function sendFolder(old, text, wrong, merge) {
        const now = cleanFolder(text);

        if (now === old) {
            return undefined;
        }

        const both = hasFolder(now);

        if (both && !merge && !await askMerge(old, now)) {
            return false;
        }

        if (!await send("/api/foldername", { folder: old, new: now, merge: both }, wrong)) {
            return false;
        }

        toldFolders(both ? `${old} is a part of ${now} now` : `The folder ${old} is ${now} now`);

        for (const path of [...folded].filter((one) => isInside(one, old))) {
            folded.delete(path);
            folded.add(now + path.slice(old.length));
        }

        openFolder(above(now));
        render();
        return undefined;
    }

    function newFolder(folder) {
        const name = textInput("");
        const self = box(folder ? `New folder in ${folder}` : "New folder", [field("Its name", name, "Several levels at once have a / between them, like A/B/C")], [
            ["Make it", "primary", async () => {
                const path = cleanFolder(`${folder}/${name.value}`);

                if (!cleanFolder(name.value)) {
                    self.wrong("a folder needs a name");
                    return false;
                }

                if (!await send("/api/newfolder", { folder: path }, self.wrong)) {
                    return false;
                }

                toldFolders(`The folder ${path} is there now`);
                openFolder(above(path));
                render();
                return undefined;
            }],
        ]);
        name.focus();
    }

    function mergeFolder(old) {
        const input = combo("Folder", "", folderChoice(foldersKnown().filter((one) => !isInside(one.name, old))));
        const self = box(`Merge the folder ${old}`, [group("The folder it becomes a part of", input, `All that is in ${old} goes into that one, and ${old} is gone`)], [
            ["Merge", "primary", () => {
                const now = cleanFolder(input.value());

                if (now === old || !hasFolder(now)) {
                    self.wrong(now ? `there is no other folder ${now}` : "choose the other folder");
                    return false;
                }

                return sendFolder(old, now, self.wrong, true);
            }],
        ]);
        input.input.focus();
    }

    async function shiftFolder(folder, by) {
        await send("/api/shiftfolder", { folder, by });
    }

    async function dropFolder(one) {
        const inside = foldersKnown().filter((other) => above(other.name) === one.name);
        const both = inside.map((other) => other.name.split("/").pop()).filter((name) => hasFolder(cleanFolder(`${above(one.name)}/${name}`)) && cleanFolder(`${above(one.name)}/${name}`) !== one.name);

        const remove = async (wrong) => {
            if (!await send("/api/dropfolder", { folder: one.name }, wrong)) {
                return false;
            }

            toldFolders(`The folder ${one.name} is removed`);
            return undefined;
        };

        // Nothing is lost with an empty one
        if (!one.members.length && !groupsIn(one.name).length && !inside.length) {
            await remove();
            return;
        }

        const self = box(`Remove the folder ${one.name}?`, [
            el("p", "", `What is in it goes to ${above(one.name) || "the top"}: ${[insideWords(one), inside.length ? plural(inside.length, "folder") : ""].filter((text) => text && text !== "empty").join(", ")}. No device and no VLAN group is removed.`),
            ...both.map((name) => el("p", "", `The folder ${name} is there already, the two become one.`)),
        ], [["Remove", "primary", () => remove(self.wrong)]]);
    }

    // All that can be done with a folder, also where nothing can be dragged
    function folderMenu(one) {
        const list = el("div", "menu");
        const self = box(one.name, [list], []);

        const entry = (text, hint, what, stays) => {
            const node = el("button", "menu-entry");
            node.type = "button";
            add(node, el("b", "", text), el("span", "dim", hint));
            node.addEventListener("click", () => {
                if (!stays) {
                    self.close();
                }

                what();
            });
            return node;
        };

        add(list,
            entry("New folder", "in this one", () => newFolder(one.name)),
            entry("Rename", "another name for it", () => renameFolder(one.name)),
            entry("Move", "into another folder, or to the top", () => moveFolder(one.name)),
            entry("Merge", "make one of it and another folder", () => mergeFolder(one.name)),
            entry("Up", "before the folder above it", () => shiftFolder(one.name, -1), true),
            entry("Down", "after the folder below it", () => shiftFolder(one.name, 1), true),
            entry("Add a device", "in this folder", () => addSwitch(one.name)),
            entry("New VLAN group", "in this folder", () => newGroup(one.name)),
            one.members.length ? entry("Position", "where it is on the map, for all devices in it", () => editPosition({ folder: one.name })) : null,
            entry("Remove", "what is in it goes to the folder above", () => dropFolder(one)));
    }

    // --- dragged into a folder ---

    // The folder that a row is, or is in
    function folderOfRow(node) {
        const [kind, name] = node.dataset.key.split(/:(.*)/);

        if (kind === "folder") {
            return name;
        }

        if (kind === "group") {
            return state.data.groups.find((one) => one.name === name).folder;
        }

        return find(kind === "stack" ? state.data.stacks.find((one) => one.name === name).members[0] : name).folder;
    }

    // What is dragged with a row: with a picked device all that are picked
    function dragOf(node) {
        const [kind, name] = node.dataset.key.split(/:(.*)/);

        if (kind === "folder" || kind === "group") {
            return { [kind]: name };
        }

        const names = kind === "stack" ? state.data.stacks.find((one) => one.name === name).members : [name];
        return { names: names.some((one) => state.picked.has(one)) ? [...new Set([...state.picked, ...names])] : names };
    }

    // The folder under the pointer, null when it cannot go there
    function dropPlace(event) {
        const node = event.target.closest && event.target.closest(".row[data-key], #drop-top");

        if (!state.drag || !node) {
            return null;
        }

        const { names, group: vlans, folder } = state.drag;
        const to = node.id === "drop-top" ? "" : folderOfRow(node);

        if (folder) {
            return isInside(to, folder) || to === above(folder) ? null : to;
        }

        const from = names ? names.map((name) => find(name).folder) : [state.data.groups.find((one) => one.name === vlans).folder];
        return from.every((one) => one === to) ? null : to;
    }

    function showDrop(place) {
        for (const node of document.querySelectorAll(".drop")) {
            node.classList.remove("drop");
        }

        if (place !== null) {
            const node = place ? [...$("fleet").querySelectorAll(".row.folder")].find((one) => one.dataset.key === `folder:${place}`) : $("drop-top");

            if (node) {
                node.classList.add("drop");
            }
        }
    }

    function endDrag() {
        state.drag = null;
        $("drop-top").hidden = true;
        showDrop(null);
        render();
    }

    async function dropInto(what, folder) {
        if (what.folder) {
            await sendFolder(what.folder, `${folder}/${what.folder.split("/").pop()}`);
            return;
        }

        if (await send(what.names ? "/api/folder" : "/api/groupfolder", { ...what, folder })) {
            const text = what.group || (what.names.length === 1 ? what.names[0] : plural(what.names.length, "device"));
            toldFolders(folder ? `${text} ${what.names && what.names.length > 1 ? "are" : "is"} in ${folder} now` : `${text} ${what.names && what.names.length > 1 ? "are" : "is"} in no folder now`);
        }
    }

    function listenDrag(area) {
        area.addEventListener("dragstart", (event) => {
            const node = event.target.closest && event.target.closest(".who[draggable]") && event.target.closest(".row[data-key]");

            if (!node) {
                return;
            }

            state.drag = dragOf(node);
            event.dataTransfer.effectAllowed = "move";
            event.dataTransfer.setData("text/plain", node.dataset.key);
            event.dataTransfer.setDragImage(node.querySelector(".name"), 0, 0);

            // A browser can give up when the page changes right away
            setTimeout(() => {
                $("drop-top").hidden = !state.drag;
            });
        });
        area.addEventListener("dragover", (event) => {
            const place = dropPlace(event);
            showDrop(place);

            if (place !== null) {
                event.preventDefault();
                event.dataTransfer.dropEffect = "move";
            }
        });
        area.addEventListener("drop", (event) => {
            const place = dropPlace(event);
            const what = state.drag;

            if (place !== null) {
                event.preventDefault();
                endDrag();
                dropInto(what, place);
            }
        });
        area.addEventListener("dragend", endDrag);
    }

    // Only the name can be dragged, so that other text can be marked
    function makeDraggable(box) {
        for (const node of box.querySelectorAll(".row[data-key] > .who")) {
            node.draggable = true;
        }
    }

    function renameFolder(old) {
        const levels = old.split("/");
        const name = textInput(levels.pop());
        const self = box(`Rename the folder ${old}`, [field("Its new name", name, "Kept here only. What is in it stays in it")], [
            ["Rename", "primary", () => {
                if (!name.value.trim() || name.value.includes("/")) {
                    self.wrong(name.value.trim() ? "the name has no /, Move puts the folder into another one" : "a folder needs a name");
                    return false;
                }

                return sendFolder(old, [...levels, name.value].join("/"), self.wrong);
            }],
        ]);
        name.select();
    }

    function moveFolder(old) {
        const levels = old.split("/");
        const name = levels.pop();
        const input = combo("Folder", levels.join("/"), folderChoice(foldersKnown().filter((one) => !isInside(one.name, old))));
        const self = box(`Move the folder ${old}`, [group("The folder it goes into", input, "Empty: at the top. All that is in it goes along")], [
            ["Move", "primary", () => sendFolder(old, `${input.value()}/${name}`, self.wrong)],
        ]);
        input.input.focus();
    }

    // How deep a row is, for its rails
    function setLevel(node, level) {
        node.style.setProperty("--d", String(level));
        const rails = node.querySelector(".rails");

        if (level) {
            (rails || node.querySelector(".who").insertBefore(el("span", "rails"), node.querySelector(".who").firstChild)).replaceChildren(...Array.from({ length: level }, () => el("i")));
        }

        return node;
    }

    function folderRow(one, members, open) {
        const count = (severity) => members.filter((other) => other.severity === severity).length;
        const words = [insideWords(one), count(2) ? `${count(2)} with a problem` : "", count(1) ? `${count(1)} to look at` : ""].filter(Boolean);
        const node = row("folder:" + one.name, `group folder sev-${Math.max(0, ...members.map((other) => other.severity))}`, () => fold(one.name, !folded.has(one.name)));
        const name = add(el("div", "who"), el("span", "fold", open ? "▾" : "▸"), el("span", "name", one.name.split("/").pop()));
        name.title = one.name;
        node.setAttribute("aria-expanded", String(open));
        return add(node,
            !one.members.length ? el("div", "mark-cell") : pickBox(one.members.every((other) => state.picked.has(other)), `Pick all in ${one.name}`, (event) => setPicked(one.members, event.target.checked)),
            name,
            add(el("div", "inside"), el("span", "", words.join(", ")), button("Rename", () => renameFolder(one.name), "quiet", "Another name for the folder (N)"), button("Move", () => moveFolder(one.name), "quiet", "Put it into another folder (o), or drag it there"), button("More", () => folderMenu(one), "quiet", "New folder in it, merge, up and down, position, remove")));
    }

    // A VLAN group in a folder, between the switches
    function groupRow(one) {
        const node = row("group:" + one.name, "group", () => openPanel({ type: "group", name: one.name }));
        return add(node, el("div", "mark-cell"), add(el("div", "who"), el("span", "name", `[${one.name}]`)),
            add(el("div", "inside"), el("span", "", `${plural(one.vlans.length, "VLAN")} for ${one.users.join(", ") || "no device"}`)));
    }

    function who(name, cls) {
        const node = el("div", "who");

        if (cls) {
            add(node, add(el("span", "rails"), el("i")));
        }

        return add(node, el("span", "node"), el("span", "name", name));
    }

    function setPicked(names, on) {
        for (const name of names) {
            if (on) {
                state.picked.add(name);
            } else {
                state.picked.delete(name);
            }
        }

        render();
    }

    const SAVED = [[true, "yes", "t-good"], [false, "NO", "t-1"], [null, "?", "dim"]];

    function switchRow(one, member) {
        const node = row("switch:" + one.name, `host sev-${one.severity}` + (one.asked || one.severity === 2 ? "" : " asked-never") + (member ? " member" : ""), () => go(one.stack));
        const saved = SAVED.find((entry) => entry[0] === one.saved);
        const cells = el("div", "cells");
        const notes = el("div", "notes");
        node.classList.toggle("picked", state.picked.has(one.name));
        add(cells,
            cell("Address", one.address, "mono"),
            cell("Model", one.model),
            cell("Firmware", one.firmware),
            cell("Groups", one.groups.join(", ")),
            cell("VLANs", one.vlans === null ? "" : String(one.vlans), "num"),
            cell("Asked", one.asked ? age(one.asked) : "", "num"),
            cell("Saved", one.asked ? saved[1] : "", one.asked ? saved[2] : ""),
            cell("Location", one.location));
        add(notes, one.note && one.note !== "ok" ? el("span", `note s${one.severity}`, one.note) : null, one.way ? el("span", "note", `reached by ${one.way}`) : null);
        return add(node, pickBox(state.picked.has(one.name), `Pick ${one.name}`, (event) => setPicked([one.name], event.target.checked)), who(member ? `${one.member} ${one.name}` : one.name, member), cells, notes);
    }

    function renderFleet() {
        const { data } = state;

        // The row that is dragged has to stay until it is dropped
        if (state.drag) {
            return;
        }

        const minutes = data.switches.map((one) => one.asked && age(one.asked));
        draw("chips", [state.filter, data.switches.map((one) => [one.severity, one.saved])], () => {
            $("chips").replaceChildren(...FILTERS.map(([key, label, fits, cls]) => {
                const count = data.switches.filter(fits).length;
                const chip = el("button", "chip" + (count ? " " + cls : ""), label);
                chip.type = "button";
                chip.setAttribute("aria-pressed", String(state.filter === key));
                chip.append(el("b", "", String(count)));
                chip.addEventListener("click", () => {
                    state.filter = key;
                    render();
                });
                return chip;
            }));
        });

        draw("fleet", [data.switches, minutes, state.filter, state.query, [...state.picked], data.tree, data.groups, [...folded]], () => {
            const rows = [sizedHead($("fleet"), "fleet", [[""], ["Device"], ["Address"], ["Model"], ["Firmware"], ["Groups"], ["VLANs", "num"], ["Asked", "num"], ["Saved"], ["Location"], ["Notes"]])];

            const byName = new Map(data.stacks.map((one) => [one.name, one]));
            // All that is found is shown, also in a folder that is folded
            const searching = state.filter !== "all" || Boolean(state.query);
            const fits = (one) => state.filter === "all" && [one.name, one.folder, ...one.users].join(" ").toLowerCase().includes(state.query.toLowerCase());
            let hidden = null;

            for (const one of data.tree) {
                // What is in a folder comes right after it, on deeper levels
                if (hidden !== null && one.level > hidden) {
                    continue;
                }

                hidden = null;

                if (one.kind === "folder") {
                    const inside = one.members.map(find);

                    const named = state.filter === "all" && one.name.toLowerCase().includes(state.query.toLowerCase());

                    // Without a search also the empty ones are shown
                    if (inside.some(shown) || groupsIn(one.name).some(fits) || named) {
                        const open = searching || !folded.has(one.name);
                        hidden = open ? null : one.level;
                        rows.push(setLevel(folderRow(one, inside, open), one.level));
                    }

                    continue;
                }

                if (one.kind === "group") {
                    const entry = data.groups.find((other) => other.name === one.name);

                    // Those in no folder have a list of their own
                    if (entry.folder && fits(entry)) {
                        rows.push(setLevel(groupRow(entry), one.level));
                    }

                    continue;
                }

                const stack = byName.get(one.name);
                const members = stack.members.map(find);
                const visible = members.filter(shown);

                if (!visible.length) {
                    continue;
                }

                if (!stack.alone) {
                    const all = stack.members.every((name) => state.picked.has(name));
                    const node = row("stack:" + stack.name, `group sev-${Math.max(...members.map((one) => one.severity))}`, () => go(stack.name));
                    const ports = members.reduce((sum, one) => sum + (one.ports || 0), 0);
                    add(node,
                        pickBox(all, `Pick all of ${stack.name}`, (event) => setPicked(stack.members, event.target.checked)),
                        who(stack.name),
                        add(el("div", "inside"), el("span", "", `${members.length === 1 ? "a stack of one" : plural(members.length, "switch", "switches") + " shown as one"}, ${plural(ports, "port")}`)));
                    rows.push(setLevel(node, one.level));
                }

                rows.push(...visible.map((other) => setLevel(switchRow(other, !stack.alone), one.level + (stack.alone ? 0 : 1))));
            }

            $("fleet").replaceChildren(...rows);
            makeDraggable($("fleet"));
            $("fleet").hidden = rows.length === 1;
            $("empty").hidden = rows.length > 1;
            $("empty").textContent = data.switches.length ? "No device fits." : "No devices yet. Add a device starts with the first one.";
        });

        draw("groups", data.groups, () => {
            const rows = data.groups.filter((one) => !one.folder).map((one) => {
                const node = row("group:" + one.name, "host", () => openPanel({ type: "group", name: one.name }));
                const cells = el("div", "cells");
                add(cells, cell("", plural(one.vlans.length, "VLAN")), cell("for", one.users.join(", ") || "no device"));
                return add(node, el("div", "mark-cell"), add(el("div", "who"), el("span", "name", one.name)), cells);
            });
            $("groups").replaceChildren(...rows);
            makeDraggable($("groups"));
            $("groups").hidden = !rows.length;
        });
    }

    function renderTray() {
        const fleet = state.view.type === "fleet";
        const names = [...state.picked];
        const ports = [...state.ports];
        const marked = !fleet && state.view.tab === "table" ? drafts().size : 0;
        const count = fleet ? names.length : marked || ports.length;
        draw("tray", [fleet, names, ports, marked, state.view.stack, state.view.tab], () => {
            $("tray").hidden = !count || (!fleet && !marked && state.view.tab !== "ports");

            if (marked) {
                $("tray-count").textContent = `${plural(marked, "port")} not set yet`;
                $("tray-actions").replaceChildren(button("Set", setGrid, "primary", "Write it into the files. The device gets it with the next deploy"));
            } else if (fleet) {
                $("tray-count").textContent = `${count} picked`;
                $("tray-actions").replaceChildren(
                    button("Ask", () => act("r", names), "", "r"),
                    button("Changes and deploy", () => act("p", names), "primary", "p"),
                    button("Save", () => act("S", names), "", "S"),
                    button("Back up", () => start("/api/backup", { names }), "", "Make a backup now"),
                    button("Folder", () => editFolder(names), "", "The folder they are shown in (o)"),
                    button("Location", () => editLocation(names)),
                    button("Position", () => editPosition({ names }), "", "Where they are on the map"));
            } else {
                $("tray-count").textContent = plural(count, "port");
                $("tray-actions").replaceChildren(button("Choose VLANs", () => editPorts(ports), "primary"));
            }
        });
    }

    // --- one device or stack -----------------------------------------------------------

    // The place is in the address of the page, so that Back works
    function placeHash(stack, tab) {
        return `#/at/${encodeURIComponent(stack)}/${tab || "ports"}`;
    }

    function go(stack, tab) {
        location.hash = stack ? placeHash(stack, tab) : "";
    }

    function goBackups(name) {
        location.hash = `#/backups/${encodeURIComponent(name)}`;
    }

    function placeOf(parts) {
        if (parts[1] === "at" && parts.length === 4) {
            return { type: "device", stack: decodeURIComponent(parts[2]), tab: parts[3] };
        }

        if (parts[1] === "map") {
            return { type: "map", name: decodeURIComponent(parts[2] || "") };
        }

        return parts[1] === "backups" ? { type: "backups", name: decodeURIComponent(parts[2] || "") } : { type: "fleet" };
    }

    function readPlace() {
        const parts = location.hash.split("/");
        const before = JSON.stringify(state.view);
        state.view = placeOf(parts);

        if (JSON.stringify(state.view) !== before) {
            state.device = null;
            state.ports.clear();
            state.drawn = {};
            $("device").replaceChildren();
            window.scrollTo(0, 0);

            // A press on the map is not for what was left
            if (state.view.type !== "map" && state.pointing) {
                stopPointing();
            }
        }

        if (state.view.type === "map") {
            openMap();
        }

        render();
        loadDevice();
    }

    function members() {
        return state.data.switches.filter((one) => one.stack === state.view.stack);
    }

    function renderPlace() {
        const all = members();

        if (!all.length) {
            go("");
            return;
        }

        const names = all.map((one) => one.name);
        const ports = all.reduce((sum, one) => sum + (one.ports || 0), 0);
        const router = ROUTERS.includes(all[0].kind);
        const linux = all[0].kind === "linux";
        const notes = all.filter((one) => one.note && one.note !== "ok");
        draw("place", [all, router], () => {
            $("place-name").textContent = state.view.stack;
            $("place-sub").textContent = [all[0].folder, router ? (linux ? "Linux host" : "OpenWrt") : all.length > 1 ? `${all.length} switches shown as one` : all[0].model, ports ? plural(ports, "port") : "", ...notes.map((one) => all.length > 1 ? `${one.name}: ${one.note}` : one.note)].filter(Boolean).join(" · ");
            $("place-actions").replaceChildren(
                button("Ask", () => act("r", names), "", "Ask how it is configured (r)"),
                button("Changes and deploy", () => act("p", names), "primary", "What would change, and deploy it on a yes (p)"),
                ...(router ? [button("New files", () => act("f", names), "", "Its files as a deploy and a save would write them, and what is different in them (f)")] : []),
                button("Save", () => act("S", names), "", "Save on the device what it runs now (S)"),
                ...(linux ? [] : [button("Groups", () => act("g", names), "", "Its VLAN groups (g)")]),
                button("Rename", () => act("N", names), "", isStack(all[0].stack) ? "Another name for the stack (N). That of a device: under its name below" : "Another name for it (N)"),
                button("Folder", () => act("o", names), "", "The folder it is shown in (o)"),
                button("Backups", () => act("b", names), "", "Its backups (b)"),
                ...(all.length === 1 ? [button("Copy", () => act("D", names), "", "A new device that is a copy of it, with another name and address (D)"), button("Import", () => act("I", names), "", "Take what it has into the files (I)"), ...(router ? [] : [button("Copy from", () => act("C", names), "", "Give it the VLANs and ports of another switch, in the files (C)")]), button("About", () => act("i", names), "", "Its place, model, addresses, login and the way to it (i)")] : []));
        });
        renderTabs(router);
    }

    function renderTabs(router) {
        const kinds = router && state.device && state.device.kinds;
        const tabs = members()[0].kind === "linux" ? [] : [["ports", "Ports"], ["table", "VLAN grid"]];

        for (const one of kinds || []) {
            if (one.kind !== "ports") {
                tabs.push([one.kind, one.title, one.all, one.waiting, one.text]);
            }
        }

        draw("tabs", [tabs, state.view.tab], () => {
            $("tabs").replaceChildren(...tabs.map(([kind, title, count, waiting, text]) => {
                const chip = el("button", "chip" + (waiting ? " warn" : ""), title);
                chip.type = "button";
                chip.title = text || "";
                chip.setAttribute("aria-pressed", String(state.view.tab === kind));

                if (count !== undefined) {
                    chip.append(el("b", "", waiting ? `${count}, ${waiting} waiting` : String(count)));
                }

                chip.addEventListener("click", () => go(state.view.stack, kind));
                return chip;
            }));
        });
    }

    // --- the map ----------------------------------------------------------------------

    // The map itself, loaded when it is opened for the first time
    let world = null;
    let worldLoading = null;

    function loadMap() {
        worldLoading = worldLoading || new Promise((resolve, reject) => {
            const script = el("script");
            script.src = "/map.js";
            script.addEventListener("load", resolve);
            script.addEventListener("error", () => {
                // So that it can be tried again
                worldLoading = null;
                script.remove();
                reject(new Error("the map did not load"));
            });
            document.head.append(script);
        });
        return worldLoading;
    }

    function goMap(name) {
        location.hash = "#/map" + (name ? "/" + encodeURIComponent(name) : "");
    }

    const placeAt = (position) => state.data.positions.find((one) => one.position === position);
    const worst = (names) => Math.max(0, ...names.map((name) => find(name).severity));
    const lastLevel = (name) => name.split("/").pop();

    // What is drawn on the map, and what it was told the last time
    function mapPins() {
        return state.data.positions.map((one) => ({ key: one.position, position: one.position, name: lastLevel(one.name), count: one.members.length, severity: worst(one.members) }));
    }

    // Show the place of a device or a position, with what is there
    function openSpot(position) {
        state.spot = position;
        render();

        if (world && position) {
            world.show([position]);
        }
    }

    // The page has the name of a device in its address, when it is for one
    function spotOfView() {
        const one = state.view.name ? find(state.view.name) : null;

        if (one && one.position) {
            openSpot(one.position);
        }
    }

    async function openMap() {
        if (world) {
            spotOfView();
            return;
        }

        try {
            await loadMap();
        } catch (error) {
            toast(error.message, true);
            return;
        }

        // It was opened twice, or left again meanwhile
        if (world || state.view.type !== "map") {
            return;
        }

        world = window.netconfigMap.create($("map"), {
            onPick: openSpot,
            onCountry: (name) => {
                state.country = name;
                render();
            },
            onLoad: () => render(),
            onError: (text) => toast(text, true, "Try again", () => world.retry()),
        });
        world.setPins(mapPins());
        spotOfView();
        pointOnMap();
    }

    // The next press on the map is where these devices are
    function pointOnMap() {
        if (!world) {
            return;
        }

        const what = state.pointing;
        world.point(!what ? null : async (latitude, longitude) => {
            const position = `${latitude.toFixed(5)},${longitude.toFixed(5)}`;
            stopPointing();

            if (await send("/api/position", { ...what, position })) {
                toast(`${spotWords(what)}: on the map now`, false, "Change", () => editPosition(what));
                showPlaced(what);
            }
        });
    }

    function startPointing(what) {
        state.pointing = what;

        if (state.view.type !== "map") {
            goMap("");
        }

        render();
        pointOnMap();
    }

    function stopPointing() {
        state.pointing = null;
        pointOnMap();
        render();
    }

    // A position is that of {names}, devices, or of a {folder}
    const spotWords = (what) => what.folder ? `the folder ${what.folder}` : what.names.length === 1 ? what.names[0] : plural(what.names.length, "device");

    // Open the place where something was just put, once the page knows of it.
    // In a folder that is a device without a position of its own
    function showPlaced(what) {
        const names = what.names || foldersKnown().find((one) => one.name === what.folder).members.filter((name) => !find(name).placed);
        state.placed = names[0] || null;
        render();
    }

    function editPosition(what) {
        const now = new Set(what.folder ? [foldersKnown().find((one) => one.name === what.folder).position] : what.names.map((name) => find(name).placed ? find(name).position : ""));
        const input = textInput(now.size === 1 ? [...now][0] : "");
        const list = el("div", "combo-list");
        let offered = [];
        list.hidden = true;

        const offer = async () => {
            const text = input.value.trim();
            const newest = latest("cities");
            const used = state.data.positions.filter((one) => `${one.name} ${one.members.join(" ")}`.toLowerCase().includes(text.toLowerCase())).map((one) => ({ value: one.position, name: one.name, text: `in use, ${plural(one.members.length, "device")}` }));
            const isNumber = /^[-0-9]/.test(text);
            const answer = text && !isNumber ? await api("/api/cities" + query({ text })) : null;

            if (!newest()) {
                return;
            }

            const cities = answer && answer.ok ? answer.data.cities.map((one) => ({ value: one.position, name: one.name, text: one.position })) : [];
            offered = isNumber ? [] : [...used, ...cities];
            list.hidden = !offered.length;
            list.replaceChildren(...offered.map((one) => {
                const press = el("button", "", one.name);
                press.type = "button";
                press.append(el("span", "dim", one.text));
                press.addEventListener("click", () => {
                    input.value = one.value;
                    list.hidden = true;
                });
                return press;
            }));
        };

        let waiting = null;
        input.addEventListener("input", () => {
            clearTimeout(waiting);
            waiting = setTimeout(offer, 150);
        });
        const self = box(`Position of ${spotWords(what)} on the map`, [
            field("A city, or latitude and longitude", input, "Like 12.34,56.78, south and west with a - in front. " + (what.folder ? "For all devices in it without a position of their own. Empty: that of the folder around it, if it has one" : "Empty: that of its folder") + ". Kept here only"),
            list,
        ], [
            ["Set", "primary", async () => {
                const position = input.value.trim();

                if (position && !/^[-0-9]/.test(position)) {
                    clearTimeout(waiting);
                    await offer();
                    self.wrong(offered.length ? "Choose one from the list" : "No city begins like that. One near it will do, or point at it on the map");
                    return false;
                }

                if (!await send("/api/position", { ...what, position }, self.wrong)) {
                    return false;
                }

                if (position) {
                    showPlaced(what);
                }

                return undefined;
            }],
            ["Point at it on the map", "", () => startPointing(what)],
        ]);
        input.focus();

        // What is in use is offered before anything is typed
        if (!input.value) {
            offer();
        }
    }

    // A device in the list beside the map
    function spotDevice(one) {
        const node = el("button", `spot-device sev-${one.severity}`);
        node.type = "button";
        node.title = `Open ${one.name}`;
        add(node, el("span", "node"), el("span", "name", one.name), el("span", "dim", [one.location, one.note === "ok" ? "" : one.note].filter(Boolean).join(" · ")));
        node.addEventListener("click", () => go(one.stack));
        return node;
    }

    function spotHead(name, names, onClick, open) {
        const node = el("button", `spot sev-${worst(names)}`);
        const cut = name.lastIndexOf("/") + 1;
        node.type = "button";
        add(node, el("span", "node"), add(el("span", "name"), cut ? el("span", "dim", name.slice(0, cut)) : null, name.slice(cut)), el("b", "", String(names.length)));
        node.setAttribute("aria-expanded", String(open));
        node.addEventListener("click", onClick);
        return node;
    }

    // What has the position of a place: a folder, when all there is in it and
    // has none of its own, else the devices
    function whatIsAt(one) {
        const folder = foldersKnown().find((other) => other.name === one.name && other.position === one.position);
        return folder && one.members.every((name) => !find(name).placed) ? { folder: folder.name } : { names: one.members };
    }

    // The countries with devices, and those that fit what was typed
    function countryList() {
        const counts = new Map();

        for (const one of world ? state.data.positions : []) {
            const name = world.countryOf(one.position);

            if (name) {
                counts.set(name, (counts.get(name) || 0) + one.members.length);
            }
        }

        const found = state.mapQuery && world ? world.findCountries(state.mapQuery).slice(0, 8) : [...counts.keys()].sort().map((name) => ({ name, long: name }));

        if (!found.length) {
            return [];
        }

        return [add(el("div", "chips"), ...found.map(({ name, long }) => {
            const chip = el("button", "chip", name);
            chip.type = "button";
            chip.title = `Zoom to ${long}`;

            if (counts.has(name)) {
                chip.append(el("b", "", String(counts.get(name))));
            }

            chip.addEventListener("click", () => world && world.showCountry(name));
            return chip;
        }))];
    }

    function mapList() {
        const { data } = state;
        const words = state.mapQuery.toLowerCase();
        const fits = (name, members) => [name, ...members.flatMap((one) => [find(one).location, one, find(one).address, find(one).folder])].join(" ").toLowerCase().includes(words);
        const places = data.positions.filter((one) => fits(one.name, one.members)).sort((one, other) => one.name.localeCompare(other.name, undefined, { numeric: true }));
        const nodes = places.map((one) => {
            const open = state.spot === one.position;
            const node = add(el("div", "spot-box" + (open ? " open" : "")), spotHead(one.name, one.members, () => openSpot(open ? "" : one.position), open));

            if (open) {
                add(node, ...one.members.map((name) => spotDevice(find(name))), add(el("div", "spot-actions"),
                    button("Ask", () => act("r", one.members), "", "Ask how they are configured"),
                    button("Changes and deploy", () => act("p", one.members), "", "What would change, and deploy it on a yes"),
                    button("Another position", () => editPosition(whatIsAt(one)), "", `For ${spotWords(whatIsAt(one))}`)));
            }

            return node;
        });

        // Those without a position, with the folders they are in: one for a
        // folder is for all in it
        const missing = new Set(data.switches.filter((one) => !one.position).map((one) => one.name));
        const left = data.tree.map((one) => ({ ...one, members: one.members.filter((name) => missing.has(name)) })).filter((one) => one.members.length && (one.kind === "folder" || !one.level) && fits(one.name, one.members));

        if (left.length) {
            nodes.push(el("h3", "", "Not on the map"));
            nodes.push(...left.map((one) => {
                const isFolder = one.kind === "folder";
                const node = el("div", "spot-missing");
                const title = el("span", "name", lastLevel(one.name));
                title.title = isFolder ? one.name : one.members.join(", ");
                node.style.setProperty("--d", String(one.level));
                return add(node, title, isFolder || one.members.length > 1 ? el("span", "dim", plural(one.members.length, "device")) : null, button("Set position", () => editPosition(isFolder ? { folder: one.name } : { names: one.members })));
            }));
        }

        if (!nodes.length) {
            nodes.push(el("p", "empty", data.switches.length ? "No device fits." : "No devices yet."));
        }

        return nodes;
    }

    function renderMap() {
        const { data } = state;
        const placed = data.switches.filter((one) => one.position).length;

        if (state.placed && find(state.placed) && find(state.placed).position) {
            const { position } = find(state.placed);
            state.placed = null;
            state.spot = position;

            if (world) {
                world.setPins(mapPins());
                world.show([position]);
            }
        }

        // The place can be gone, or has other devices now
        if (state.spot && !placeAt(state.spot)) {
            state.spot = "";
        }

        draw("map", [data.positions, data.switches.map((one) => one.severity), state.spot], () => {
            if (world) {
                world.setPins(mapPins());
                world.select(state.spot);
            }
        });
        draw("map-sub", [placed, data.positions.length], () => {
            $("map-sub").textContent = placed ? `${plural(placed, "device")} at ${plural(data.positions.length, "place")}` : "No device has a position yet: set one in the list";
        });
        draw("map-hint", state.pointing, () => {
            $("map-hint").hidden = !state.pointing;
            $("map-hint-text").textContent = state.pointing ? `Press the map where to put ${spotWords(state.pointing)}. Zoom in first to be exact.` : "";
        });
        draw("map-country", state.country, () => {
            $("map-country").textContent = state.country;
            $("map-country").hidden = !state.country;
        });
        draw("map-countries", [data.positions, state.mapQuery, Boolean(world), world && world.loads()], () => $("map-countries").replaceChildren(...countryList()));
        draw("map-list", [data.positions, data.switches, data.tree, state.spot, state.mapQuery], () => $("map-list").replaceChildren(...mapList()));
    }

    // --- backups -------------------------------------------------------------------------

    function backUp(name) {
        const names = name ? [name] : state.data.switches.map((one) => one.name);

        if (names.length) {
            start("/api/backup", { names }, names.length > 1);
        }
    }

    function renderBackupPlace() {
        const { name } = state.view;
        const names = state.data.switches.map((one) => one.name);
        draw("place", ["backups", name, names], () => {
            $("place-name").textContent = "Backups";
            $("place-sub").textContent = "The last 20 of each device are kept. One is made before every deploy and every restore.";
            $("place-actions").replaceChildren(
                button(name ? `Back up ${name}` : "Back up all", () => backUp(name), "primary"),
                button("Encrypt those that are not", () => start("/api/encrypt", {}, true), "", "With the master password, of every device"));
        });
        draw("tabs", ["backups", name, names], () => {
            $("tabs").replaceChildren(...["", ...names].map((one) => {
                const chip = el("button", "chip", one || "All");
                chip.type = "button";
                chip.setAttribute("aria-pressed", String(one === name));
                chip.addEventListener("click", () => goBackups(one));
                return chip;
            }));
        });
    }

    async function loadBackups(view) {
        const newest = latest("device");
        const answer = await api("/api/backups" + query({ name: view.name }));

        if (state.view !== view || !state.data || !newest()) {
            return;
        }

        const found = answer.ok ? answer.data.backups : [];
        draw("device", [answer.ok || answer.data.error, found, found.map((one) => age(one.when))], () => {
            if (!found.length) {
                $("device").replaceChildren(el("p", "empty", answer.ok ? "No backups yet." : answer.data.error));
                return;
            }

            const list = el("div", "fleet backups");
            list.setAttribute("role", "table");
            list.append(sizedHead(list, "backups", [[""], ["Taken"], ["Ago", "num"], ["Device"], ["Why"], ["Firmware"], ["Size", "num"], ["Encrypted"], [""]]));

            for (const one of found) {
                const node = row("backup:" + one.id, `host sev-${one.severity}`, () => compareBackup(one, found));
                const cells = el("div", "cells");
                const tools = el("div", "row-tools");
                node.title = one.note;
                add(cells,
                    cell("Ago", age(one.when), "num"),
                    cell("", one.name, "mono"),
                    cell("", one.why),
                    cell("Firmware", one.firmware),
                    cell("Size", `${Math.ceil(one.size / 1024)} kB`, "num"),
                    cell("Encrypted", one.encrypted ? "yes" : "NO", one.encrypted ? "t-good" : "t-1"));
                add(tools,
                    one.error ? el("span", "note s2", one.error) : button("Compare", () => compareBackup(one, found)),
                    one.error || !one.known ? null : button("Restore", () => restoreBackup(one)),
                    one.error ? null : button("Download", () => downloadBackup(one), "", "For the web page of the device, NOT encrypted"),
                    button("Delete", () => deleteBackup(one), "quiet"));
                add(node, el("div", "mark-cell"), add(el("div", "who"), el("span", "node"), el("span", "name", stamp(one.when))), cells, tools);
                list.append(node);
            }

            $("device").replaceChildren(list);
        });
    }

    function compareBackup(one, found) {
        const choose = el("select");
        const now = el("option", "", one.known ? "The device as it is now" : "Choose another one");
        now.value = "";
        choose.append(now);

        for (const other of found) {
            if (other.name === one.name && other.id !== one.id && !other.error) {
                const option = el("option", "", `${stamp(other.when)}  ${other.why}`);
                option.value = other.id;
                choose.append(option);
            }
        }

        const self = box(`Compare ${one.name}, ${stamp(one.when)}`, [field("With", choose)], [
            ["Compare", "primary", async () => await start("/api/compare", { id: one.id, other: choose.value }, true, self.wrong) ? undefined : false],
        ]);
    }

    async function restoreBackup(one) {
        const found = await get("/api/restore" + query({ id: one.id }));

        if (found) {
            const self = box(`Restore ${one.name}, ${stamp(one.when)}?`, found.notes.map((note) => el("p", note.warn ? "confirm-note" : "", note.text.replace("[warn] ", ""))), [
                ["Restore and restart", "danger", async () => await start("/api/restore", { id: one.id }, true, self.wrong) ? undefined : false],
            ], { careful: true });
        }
    }

    function downloadBackup(one) {
        const self = box(`Download ${one.name}, ${stamp(one.when)}?`, [el("p", "", "The file is for the web page of the device. It is NOT encrypted: who has it can read the passwords and keys in it.")], [
            ["Open it for a download", "primary", async () => await start("/api/export", { id: one.id }, true, self.wrong) ? undefined : false],
        ]);
    }

    function deleteBackup(one) {
        const self = box(`Delete the backup of ${one.name}, ${stamp(one.when)}?`, [el("p", "", "It cannot be brought back.")], [
            ["Delete", "danger", async () => await send("/api/deletebackup", { id: one.id }, self.wrong) ? undefined : false],
        ], { careful: true });
    }

    async function loadDevice() {
        const { view } = state;

        if (view.type === "backups" && state.data) {
            loadBackups(view);
            return;
        }

        if (view.type !== "device" || !state.data || !members().length) {
            return;
        }

        const router = ROUTERS.includes(members()[0].kind);
        const wanted = {};

        // A Linux host has no ports with VLANs here
        if (members()[0].kind === "linux" && (view.tab === "ports" || view.tab === "table")) {
            view.tab = "interface";
        }

        // Port forwards and NAT rules are in one table
        if (view.tab === "redirect") {
            view.tab = "nat";
        }

        const newest = latest("device");

        if (view.tab === "ports" || view.tab === "table") {
            wanted.main = api(`/api/${view.tab}` + query({ stack: view.stack }));
        }

        if (router) {
            wanted.lines = api("/api/lines" + query({ name: members()[0].name, kind: view.tab === "table" ? "ports" : view.tab }));
        }

        const main = wanted.main && await wanted.main;
        const lines = wanted.lines && await wanted.lines;

        // Another place was opened meanwhile
        if (state.view !== view || !state.data || !newest()) {
            return;
        }

        for (const answer of [main, lines]) {
            if (answer && !answer.ok) {
                draw("device", answer.data.error, () => $("device").replaceChildren(el("p", "empty", answer.data.error)));
                return;
            }
        }

        state.device = { ...(lines ? lines.data : {}), main: main && main.data };
        renderTabs(router);

        if (view.tab === "ports") {
            renderPorts();
        } else if (view.tab === "table") {
            renderTable();
        } else if (state.device.table) {
            renderRules();
        } else {
            renderLines();
        }
    }

    const portKey = (one) => JSON.stringify([one.switch, one.port]);

    function pickPort(key) {
        if (!state.ports.delete(key)) {
            state.ports.add(key);
        }

        renderPorts();
        renderTray();
    }

    function renderPorts() {
        const ports = state.device && state.device.main && state.device.main.ports;

        if (!ports) {
            return;
        }

        const known = new Set(ports.map(portKey));

        for (const key of [...state.ports]) {
            if (!known.has(key)) {
                state.ports.delete(key);
            }
        }

        draw("device", [ports, [...state.ports], members()], () => {
            const fronts = el("div", "fronts");
            const list = el("div", "fleet ports");
            const rows = [sizedHead(list, "ports", [[""], ["Port"], ["Device"], ["Link"], ["Set to"], ["PVID", "num"], ["Description"], ["VLANs"]])];

            for (const one of members()) {
                const front = el("section", "front");
                const name = el("button", "name", one.name);
                const sockets = el("div", "sockets");
                name.type = "button";
                name.title = "About " + one.name;
                name.addEventListener("click", () => openPanel({ type: "about", name: one.name }));
                add(front, add(el("div", `front-head sev-${one.severity}` + (one.asked || one.severity === 2 ? "" : " asked-never")), el("span", "node"), name, el("span", "", [one.model, one.location].filter(Boolean).join(", "))), sockets);

                for (const port of ports.filter((entry) => entry.switch === one.name && entry.port !== null)) {
                    const socket = el("button", "socket" + (port.link ? " up" : "") + (port.colour === "bad" ? " wrong" : port.colour === "warn" ? " waits" : ""), String(port.port));
                    const key = portKey(port);
                    socket.type = "button";
                    socket.title = `${port.why}${port.link ? ", link " + port.link : ", no link"}`;
                    socket.setAttribute("aria-pressed", String(state.ports.has(key)));
                    socket.addEventListener("click", () => pickPort(key));
                    sockets.append(socket);
                }

                if (!one.asked) {
                    sockets.append(el("span", "dim", "Never asked. Ask shows its ports."));
                }

                fronts.append(front);
            }

            for (const one of ports.filter((entry) => entry.port !== null)) {
                const key = portKey(one);
                const node = row("port:" + key, "host", () => editPorts([key]));
                const cells = el("div", "cells");
                const vlans = el("div", "c wrap mono", one.now);
                vlans.dataset.label = "VLANs ";
                vlans.title = one.why;
                node.classList.toggle("picked", state.ports.has(key));

                if (one.after) {
                    vlans.append(el("span", "after", `→ ${one.after}`));
                }

                if (one.colour === "bad") {
                    vlans.append(el("span", "note s2", one.why));
                } else if (one.colour === "warn" && !one.after) {
                    vlans.append(el("span", "after", "→ another PVID"));
                }

                add(cells,
                    cell("Device", one.switch),
                    cell("Link", one.link, one.link ? "t-good" : ""),
                    cell("Set to", one.use === "-" ? "" : one.use),
                    cell("PVID", String(one.pvid), "num"),
                    cell("", one.text),
                    vlans);
                rows.push(add(node, pickBox(state.ports.has(key), `Pick port ${one.label}`, () => pickPort(key)), add(el("div", "who"), el("span", "name", one.label)), cells));
            }

            list.id = "ports";
            list.setAttribute("role", "table");
            list.append(...rows);
            list.hidden = rows.length === 1;
            $("device").replaceChildren(fronts, el("p", "legend", "Green has a link, a dashed yellow frame waits for a deploy. A press on a port picks it, on its row opens it. U is untagged, T tagged."), list);
        });
    }

    // --- the grid of ports and VLANs ---------------------------------------------------

    const NEXT = { "": "T", T: "U", U: "" };
    const WORDS = { "": "no member", T: "tagged", U: "untagged" };

    function drafts() {
        const { stack } = state.view;

        if (!state.drafts.has(stack)) {
            state.drafts.set(stack, new Map());
        }

        return state.drafts.get(stack);
    }

    const sameMarks = (one, other) => JSON.stringify(Object.entries(one).sort()) === JSON.stringify(Object.entries(other).sort());

    // The marks of a port: what is not set yet, or what the files say
    const marksOf = (port) => (drafts().get(portKey(port)) || port).marks;

    // The untagged VLANs, and which one of them has the PVID; 0 for none
    const untaggedIn = (marks) => Object.keys(marks).map(Number).filter((one) => marks[one] === "U").sort((one, other) => one - other);
    const firstOf = (port) => (drafts().get(portKey(port)) || port).first;

    // Forget what no longer fits, as somebody else changed the port
    function checkDrafts(ports) {
        const known = new Map(ports.map((port) => [portKey(port), port]));
        const lost = [];

        for (const [key, draft] of [...drafts()]) {
            const port = known.get(key);

            if (!port || port.base !== draft.base) {
                drafts().delete(key);

                if (!port || !sameMarks(port.marks, draft.marks)) {
                    lost.push(port ? port.label : JSON.parse(key)[1]);
                }
            }
        }

        if (lost.length) {
            toast(`Port ${lost.join(", ")} was changed by somebody else meanwhile: look, and mark it once more.`, true);
        }
    }

    // Why the marks of a port cannot be set, the server looks at it too
    function conflictOf(port) {
        if (!drafts().has(portKey(port))) {
            return port.wrong;
        }

        return Object.keys(marksOf(port)).length ? "" : `port ${port.label} would be in no VLAN: mark one for it`;
    }

    // Mark a cell. A port has one untagged VLAN at most, so the one before
    // makes room. It comes back when the new one is changed again, as a press
    // passes U on the way to nothing.
    let markToast = null;

    function putMark(port, vid, mark, too) {
        // One at a time, they would lie over the grid
        const tell = (text, bad) => {
            if (markToast) {
                markToast.remove();
            }

            markToast = toast(text, bad);
        };

        const key = portKey(port);
        const locked = port.locked || (port.vids.includes(vid) ? "" : `VLAN ${vid} is in no group of ${port.switch}, it stays as it is`);
        const foreign = Object.keys(port.fixed).filter((one) => port.fixed[one] === "U");

        if (locked) {
            tell(locked, true);
            return;
        }

        if (mark === "U" && foreign.length) {
            tell(`port ${port.label} is untagged in VLAN ${foreign.join(", ")}, which is in no group: put that VLAN in a group first`, true);
            return;
        }

        const draft = drafts().get(key);
        const marks = { ...marksOf(port) };
        let moved = draft ? draft.moved : null;

        const before = untaggedIn(marks);
        let first = firstOf(port);

        // On a port with several of them one more is added, and U once more
        // gives a VLAN the PVID
        const many = mark === "U" && (before.length > 1 || (too && before.length > 0));

        if ((marks[vid] || "") === mark && !(many && !too && vid !== first)) {
            return;
        }

        if (many) {
            moved = null;
            first = before.includes(vid) ? vid : first;
        } else if (moved && moved.vid === vid) {
            for (const one of moved.from.filter((other) => !marks[other])) {
                marks[one] = "U";
            }

            moved = null;
        } else if (moved && mark !== "U" && moved.from.includes(vid)) {
            moved = null;
        }

        delete marks[vid];
        const from = Object.keys(marks).map(Number).filter((one) => marks[one] === "U");

        if (mark) {
            marks[vid] = mark;
        }

        if (many) {
            tell(`Port ${port.label} is untagged in VLAN ${untaggedIn(marks).join(", ")}, VLAN ${first} has the PVID` + (first === vid ? "." : ": u once more gives it that."));
        } else if (mark === "U" && from.length) {
            for (const one of from) {
                delete marks[one];
            }

            moved = { vid, from };
            tell(`Port ${port.label}: VLAN ${from.join(", ")} is taken off, a instead of u leaves it untagged too.`);
        }

        const left = untaggedIn(marks);

        if (!left.includes(first)) {
            first = left.length ? left[0] : 0;

            if (left.length && before.length > 1) {
                tell(`Port ${port.label}: VLAN ${first} has the PVID now.`);
            }
        }

        if (sameMarks(marks, port.marks) && first === port.first) {
            drafts().delete(key);
        } else {
            drafts().set(key, { base: port.base, marks, moved, first });
        }

        renderTable();
        renderTray();
    }

    async function setGrid() {
        const { stack } = state.view;
        const ports = state.device && state.device.main && state.device.main.ports;

        if (!ports) {
            return;
        }

        const changes = ports.filter((port) => drafts().has(portKey(port))).map((port) => ({ port: [port.switch, port.port], base: port.base, marks: marksOf(port), first: firstOf(port) }));
        const wrong = ports.filter((port) => drafts().has(portKey(port))).map(conflictOf).filter(Boolean);

        if (wrong.length) {
            toast(wrong.join("; "), true);
            return;
        }

        const answer = await send("/api/grid", { stack, changes });

        if (!answer) {
            return;
        }

        state.drafts.delete(stack);
        await loadDevice();
        renderTray();
        const names = [...new Set(changes.map((change) => change.port[0]))];
        toast(`${plural(answer.count, "port")} set. The device gets it with the next deploy.`, false, "Changes and deploy", () => act("p", names));

        for (const note of answer.notes) {
            toast(note, true);
        }
    }

    function renderTable() {
        const table = state.device && state.device.main;

        if (!table || !table.vlans) {
            return;
        }

        checkDrafts(table.ports);
        draw("device", [table, [...drafts()]], () => {
            if (!table.ports.length) {
                $("device").replaceChildren(el("p", "empty", "Nothing is known yet. Ask shows the ports and their VLANs."));
                return;
            }

            const old = $("device").querySelector(".matrix-box");
            const scrolled = old ? [old.scrollLeft, old.scrollTop] : [0, 0];
            const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.cell : "";
            const grid = el("table", "matrix");
            const first = (index) => index === 0 || table.ports[index].switch !== table.ports[index - 1].switch ? " first" : "";
            const line = (label, cells) => add(el("tr"), label, ...cells);
            const wrong = [];
            const heads = table.ports.map((port, index) => {
                const conflict = conflictOf(port);
                const node = el("th", (conflict ? "t-2" : drafts().has(portKey(port)) ? "t-1" : "") + first(index), port.label);
                node.scope = "col";
                node.title = [port.switch, port.text, conflict || port.locked].filter(Boolean).join(", ");

                if (conflict) {
                    wrong.push(conflict);
                }

                return node;
            });
            grid.append(add(el("thead"), line(el("th", "left", "VLAN"), heads), line(el("th", "left", "PVID now"), table.ports.map((port, index) => el("th", first(index).trim(), String(port.pvid))))));
            const body = el("tbody");

            for (const vlan of table.vlans) {
                const label = el("th", "left", `${vlan.vid} ${vlan.name}`);
                label.scope = "row";
                label.title = vlan.group ? vlan.text : "In no group of the device: it stays as it is";
                body.append(line(label, table.ports.map((port, index) => gridCell(port, vlan, index, first(index)))));
            }

            grid.append(body);
            const holder = add(el("div", "matrix-box"), grid);
            $("device").replaceChildren(...[
                el("p", "legend", "Press a cell: T tagged, U untagged, then empty. Yellow is not on the device yet, with a dot it is not set yet. Grey cells cannot be changed, a press tells why."),
                table.unknown.length ? el("p", "legend", `Never asked, so not here: ${table.unknown.join(", ")}.`) : null,
                ...wrong.map((text) => el("p", "legend note s2", text)),
                holder].filter(Boolean));
            [holder.scrollLeft, holder.scrollTop] = scrolled;

            if (focused) {
                const again = holder.querySelector(`[data-cell="${CSS.escape(focused)}"]`);

                if (again) {
                    again.focus({ preventScroll: true });
                }
            }
        });
    }

    function gridCell(port, vlan, index, first) {
        const { vid } = vlan;
        const mark = marksOf(port)[vid] || port.fixed[vid] || "";
        const was = port.marks[vid] || port.fixed[vid] || "";
        const now = port.now[vid] || "";
        const locked = Boolean(port.locked) || !port.vids.includes(vid);
        const press = el("button", "mark-button" + (mark ? " m-" + mark.toLowerCase() : "") + (mark !== now ? " waits" : "") + (mark !== was ? " draft" : "") + (locked ? " locked" : ""), mark);
        const words = `VLAN ${vid} ${vlan.name}, port ${port.label}: ${WORDS[now]}${mark === now ? "" : ` now, then ${WORDS[mark]}`}` + (mark === "U" && untaggedIn(marksOf(port)).length > 1 ? `, VLAN ${firstOf(port)} has the PVID` : "");
        press.type = "button";
        press.title = words;
        press.dataset.cell = `${index}:${vid}`;
        press.setAttribute("aria-label", words);
        press.addEventListener("click", () => putMark(port, vid, NEXT[mark]));
        press.addEventListener("keydown", (event) => gridKey(event, port, vid));
        return add(el("td", first.trim()), press);
    }

    // The keys in a cell; what is none of them goes on to the page
    function gridKey(event, port, vid) {
        const marks = { t: "T", u: "U", Delete: "", Backspace: "", "-": "" };
        const steps = { ArrowLeft: [0, -1], ArrowRight: [0, 1], ArrowUp: [-1, 0], ArrowDown: [1, 0] };

        if (event.ctrlKey || event.altKey || event.metaKey) {
            return;
        }

        if (event.key === "a") {
            putMark(port, vid, "U", true);
        } else if (event.key in marks) {
            putMark(port, vid, marks[event.key]);
        } else if (event.key in steps) {
            const [down, right] = steps[event.key];
            const here = event.target.closest("td");
            const line = here.parentElement;
            const other = down ? line.parentElement.rows[line.sectionRowIndex + down] : line;
            const next = other && other.cells[here.cellIndex + right];
            const press = next && next.querySelector("button");

            if (press) {
                press.focus();
                press.scrollIntoView({ block: "nearest", inline: "nearest" });
            }
        } else {
            return;
        }

        event.preventDefault();
        event.stopPropagation();
    }

    function renderLines() {
        const { device, view } = state;

        if (!device || !device.rows) {
            return;
        }

        const { name } = members()[0];
        const severity = { good: 0, warn: 1, bad: 2, "": 0 };
        draw("device", [device.rows, device.fw, view.tab], () => {
            const list = el("div", "fleet lines");
            list.id = "lines";
            list.setAttribute("role", "table");
            list.append(sizedHead(list, `lines-${view.tab}`, [[""], ["Name"], ["State"], ["What"], ["Description"], [""]]));

            for (const one of device.rows) {
                const node = row("line:" + one.key, `host sev-${severity[one.colour]}` + (one.ours && !one.ignored ? "" : " asked-never"), () => one.ours ? editLine(name, view.tab, one) : takeLine(name, one));
                const what = el("div", "c wrap", one.words);
                const cells = el("div", "cells");
                const tools = el("div", "row-tools");
                node.title = one.why;

                if (one.colour === "bad") {
                    what.append(el("span", "note s2", one.why));
                }

                if (!one.ours) {
                    tools.append(button("Take into the files", () => takeLine(name, one), "", "Then it can be changed here"));
                } else if (one.password) {
                    tools.append(button("Password", () => editPassword(one.key)));
                } else if (one.phone) {
                    tools.append(button("Show the file", () => start("/api/client", { key: one.key }, true), "", "What the phone needs, with a QR code"));
                }

                if (one.ignorable) {
                    const press = () => send("/api/ignore", { rows: [{ name, kind: view.tab, key: one.key, ignored: !one.ignored }] });
                    tools.append(button(one.ignored ? "Do not ignore" : "Ignore", press, "", "What is ignored is left alone: no deploy, save or import has to do with it"));
                }

                add(cells, cell("", one.mark, ["", "t-1", "t-2"][severity[one.colour]] || (one.ours && !one.ignored ? "t-good" : "dim")), what, cell("", one.text));
                add(node, el("div", "mark-cell"), add(el("div", "who"), el("span", "node"), el("span", "name", one.label)), cells, tools);
                list.append(node);
            }

            const top = el("div", "section-head");
            const about = (device.kinds.find((one) => one.kind === view.tab) || {}).text || "";
            add(top, el("span", "dim", about), button(`Add ${/^[aeiou]/i.test(device.one) ? "an" : "a"} ${device.one}`, () => view.tab === "tunnel" ? addMember(name) : editLine(name, view.tab, null)));

            if (["zone", "forward"].includes(view.tab)) {
                top.lastChild.before(button(`Groups: ${device.fw.chosen.join(", ") || "none"}`, () => editFwGroups(name, device.fw), "", "Lines that more than one device gets"));
            }

            top.firstChild.classList.add("place-sub");
            $("device").replaceChildren(top, device.rows.length ? list : el("p", "empty", "None yet."));
        });
    }

    // --- the rules of a firewall as a table ---------------------------------------------------

    const RULE_KEYS = ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"];

    // What is dragged now: {value, sort, name} for an object, {rule} for a rule
    let dragged = null;

    // An address of a device goes where addresses go
    const fitsCell = (sort, wanted) => Boolean(wanted) && (sort === wanted || (sort === "device" && wanted === "address"));

    const valuesIn = (one, column) => (one.cells[column.key] || []).map((item) => item.value).filter(Boolean);

    function canDrag(node, what) {
        node.draggable = true;
        node.addEventListener("dragstart", (event) => {
            event.stopPropagation();
            dragged = what;
            event.dataTransfer.effectAllowed = "copyMove";
            event.dataTransfer.setData("text/plain", what.name);
        });
        node.addEventListener("dragend", () => {
            dragged = null;

            for (const one of document.querySelectorAll(".drop-here, .drop-above, .drop-below")) {
                one.classList.remove("drop-here", "drop-above", "drop-below");
            }
        });
    }

    async function putCell(one, column, values) {
        return send("/api/cell", { kind: one.kind, key: one.key, was: one.was, column: column.key, values });
    }

    function ruleCell(name, one, column, index) {
        const node = el("div", "c wrap rule-cell");
        const takes = one.sort === "rule" && column.takes[one.kind];
        const items = one.cells[column.key] || [];
        node.setAttribute("role", "cell");
        node.dataset.label = column.title + " ";
        node.dataset.cell = `${one.key || one.why}:${column.key}`;
        node.dataset.column = index;
        node.tabIndex = 0;

        for (const item of items) {
            const chip = el("span", `obj ${item.sort}` + (item.sort === "action" ? ` do-${item.value || "none"}` : "") + (item.value.startsWith("!") ? " not" : ""), item.text);
            chip.title = item.title || item.text;

            if (takes && item.value && item.sort !== "any") {
                canDrag(chip, { value: item.value.replace(/^!/, ""), sort: takes, name: item.text });
                const off = el("button", "take-out", "×");
                off.type = "button";
                off.tabIndex = -1;
                off.title = `Take ${item.text} out`;
                off.setAttribute("aria-label", off.title);
                off.addEventListener("click", (event) => {
                    event.stopPropagation();
                    putCell(one, column, valuesIn(one, column).filter((value) => value !== item.value));
                });
                chip.append(off);
            }

            node.append(chip);
        }

        if (!items.length) {
            node.classList.add("empty-cell");
        }

        node.addEventListener("click", () => openCell(name, one, column));
        node.addEventListener("keydown", (event) => ruleKey(event, name, one, column));

        if (takes) {
            node.addEventListener("dragover", (event) => {
                if (dragged && !dragged.rule && fitsCell(dragged.sort, takes)) {
                    event.preventDefault();
                    event.dataTransfer.dropEffect = "copy";
                    node.classList.add("drop-here");
                }
            });
            node.addEventListener("dragleave", () => node.classList.remove("drop-here"));
            node.addEventListener("drop", (event) => {
                if (dragged && !dragged.rule && fitsCell(dragged.sort, takes)) {
                    event.preventDefault();
                    const before = valuesIn(one, column);

                    // A cell that is about all but these stays like that
                    const not = before.length > 0 && before.every((value) => value.startsWith("!"));
                    putCell(one, column, [...before, (not ? "!" : "") + dragged.value]);
                }
            });
        }

        return node;
    }

    function openCell(name, one, column) {
        if (one.sort === "there") {
            takeLine(name, one);
        } else if (one.sort === "fixed") {
            if (one.ours) {
                editLine(name, one.kind, one);
            } else {
                go(state.view.stack, one.kind || "zone");
            }
        } else if (column.key === "name" || column.key === "text") {
            editLine(name, one.kind, one, null, { only: [], title: column.key });
        } else if (column.takes[one.kind]) {
            editObjects(name, one, column);
        } else if ((column.fields[one.kind] || []).length) {
            editLine(name, one.kind, one, null, { only: column.fields[one.kind] });
        } else {
            toast(`${one.cells[column.key][0].title}: ${column.title}`, true);
        }
    }

    async function editObjects(name, one, column) {
        const form = await get("/api/form" + query({ name, kind: one.kind, key: one.key }));

        if (!form) {
            return;
        }

        const found = form.fields.find((entry) => entry.key === column.key);
        const before = valuesIn(one, column);
        const turned = before.length > 0 && before.every((value) => value.startsWith("!"));
        const input = combo(column.title, (turned ? before.map((value) => value.slice(1)) : before).join(","), found.known.filter((entry) => entry.value !== "any"), { many: true });
        const not = check("Not: all but these", turned);
        const sort = { address: "address", service: "service", time: "time" }[column.takes[one.kind]];
        const self = box(`${column.title} of ${one.label}`, [
            group(column.help, input, "Several with commas. Empty is Any"),
            column.not ? not : null,
        ].filter(Boolean), [
            ["Set", "primary", async () => {
                const values = input.values().map((value) => column.not && not.input.checked && !value.startsWith("!") ? `!${value}` : value);
                return await send("/api/cell", { kind: one.kind, key: one.key, was: one.was, column: column.key, values }, self.wrong) ? undefined : false;
            }],
        ], { wide: true });

        if (sort) {
            self.foot.prepend(button("New object", () => {
                self.close();
                editLine(name, sort, null);
            }, "quiet", "A name for it, to use in every rule"));
        }

        input.input.focus();
    }

    // What can be done with a whole rule
    function ruleActions(name, table, one) {
        const beside = { kind: one.kind, beside: one.key, name };
        const near = table.rows.filter((other) => other.sort === "rule" && other.kind === one.kind && other.front === one.front);
        const place = near.indexOf(one);
        const fresh = (below) => one.kind === "rule" ? newRule({ ...beside, below }) : editLine(name, one.kind, null, null, { beside: one.key, below });
        return [
            ["a", "New one below", () => fresh(true)],
            ["A", "New one above", () => fresh(false)],
            ["c", "Copy", () => newRule({ ...beside, copy: true })],
            ["x", one.off ? "Switch on" : "Switch off", () => send("/api/off", { kind: one.kind, key: one.key, was: one.was, off: !one.off })],
            ["-", "Move up", place > 0 && (() => send("/api/move", { kind: one.kind, key: one.key }))],
            ["+", "Move down", place < near.length - 1 && (() => send("/api/move", { kind: one.kind, key: one.key, down: true }))],
            ["f", "All fields", () => editLine(name, one.kind, one)],
            ["D", "Remove", () => removeLine(one.kind, one, () => {})],
        ];
    }

    async function newRule(body) {
        const answer = await send("/api/newrule", body);

        if (answer) {
            toast(body.copy ? "It is the same as the one above, so it does nothing until one of them is changed" : "It is switched off: fill in its cells, then switch it on");
        }
    }

    function ruleMenu(name, table, one) {
        const list = el("div", "choices");
        const self = box(one.label, [list], []);

        for (const [key, text, what] of ruleActions(name, table, one)) {
            const node = el("button", "choice", text);
            node.type = "button";
            node.disabled = !what;
            node.append(el("span", "dim", key));
            node.addEventListener("click", () => {
                self.close();
                what();
            });
            list.append(node);
        }
    }

    function ruleKey(event, name, one, column) {
        if (event.ctrlKey || event.altKey || event.metaKey) {
            return;
        }

        const { key } = event;
        const { table } = state.device;
        const action = one.sort === "rule" && ruleActions(name, table, one).find((entry) => entry[0] === key);

        if (key === "Enter" || key === " ") {
            openCell(name, one, column);
        } else if (action) {
            if (action[2]) {
                action[2]();
            }
        } else if (key === "Delete" && one.sort === "rule" && column.takes[one.kind]) {
            putCell(one, column, []);
        } else if (key === "!" && one.sort === "rule" && column.not && column.takes[one.kind]) {
            const values = valuesIn(one, column);
            const turned = values.every((value) => value.startsWith("!"));
            putCell(one, column, values.map((value) => value.replace(/^!/, "")).map((value) => turned ? value : `!${value}`));
        } else if (RULE_KEYS.includes(key)) {
            const cells = [...event.target.closest(".row").querySelectorAll(".rule-cell")];
            const lines = [...document.querySelectorAll("#lines .row.rule")];
            const at = cells.indexOf(event.target);
            const line = lines.indexOf(event.target.closest(".row"));
            const next = key === "ArrowLeft" ? cells[at - 1] : key === "ArrowRight" ? cells[at + 1] : (lines[line + (key === "ArrowUp" ? -1 : 1)] || el("div")).querySelectorAll(".rule-cell")[at];

            if (next) {
                next.focus();
            }
        } else {
            return;
        }

        event.preventDefault();
        event.stopPropagation();
    }

    function ruleRow(name, table, one) {
        const severity = { good: "good", warn: "waits", bad: "wrong", "": "plain" }[one.colour];
        const node = el("div", `row rule is-${one.sort} ${severity}` + (one.off || one.removed ? " is-off" : ""));
        const number = el("div", "rule-number", one.sort === "rule" ? String(one.number) : "");
        node.setAttribute("role", "row");
        node.dataset.key = `rule:${one.key || one.why}`;
        node.title = one.sort === "rule" ? [one.off ? "switched off" : "", one.why].filter(Boolean).join(", ") : one.why;
        node.append(number, ...table.columns.map((column, index) => ruleCell(name, one, column, index)));

        if (one.sort !== "rule") {
            return add(node, el("div", "rule-tools"));
        }

        number.title = "Drag it to another place";
        canDrag(number, { rule: one, name: one.label });
        node.append(add(el("div", "rule-tools"), button("⋯", () => ruleMenu(name, table, one), "quiet", "New, copy, switch off, move, remove")));
        node.addEventListener("contextmenu", (event) => {
            event.preventDefault();
            ruleMenu(name, table, one);
        });

        // Those of a group have an order of their own
        const fits = () => dragged && dragged.rule && dragged.rule.key !== one.key && dragged.rule.kind === one.kind && dragged.rule.front === one.front;
        const lower = (event) => {
            const place = node.getBoundingClientRect();
            return event.clientY > place.top + place.height / 2;
        };
        node.addEventListener("dragover", (event) => {
            if (fits()) {
                event.preventDefault();
                node.classList.toggle("drop-below", lower(event));
                node.classList.toggle("drop-above", !lower(event));
            }
        });
        node.addEventListener("dragleave", () => node.classList.remove("drop-below", "drop-above"));
        node.addEventListener("drop", (event) => {
            if (fits()) {
                event.preventDefault();
                send("/api/move", { kind: one.kind, key: dragged.rule.key, beside: one.key, below: lower(event) });
            }
        });
        return node;
    }

    // The objects at the side, to drag into the cells
    function objectTree(name, table) {
        const node = el("details", "objects");
        const find = textInput(state.objectQuery || "");
        const groups = el("div");
        node.open = state.objectsOpen === undefined ? window.innerWidth > 992 : state.objectsOpen;
        node.addEventListener("toggle", () => {
            state.objectsOpen = node.open;
        });
        find.placeholder = "Find an object";
        find.className = "search";
        find.setAttribute("aria-label", "Find an object");
        add(node, el("summary", "", "Objects"), el("p", "dim", "Drag one into a cell, or press the cell to choose."), find, groups);

        const fill = () => {
            const words = find.value.trim().toLowerCase();
            state.objectQuery = find.value;
            groups.replaceChildren();

            for (const part of table.objects) {
                const shown = part.entries.filter((one) => `${one.name} ${one.text}`.toLowerCase().includes(words));
                const made = ["address", "service", "time"].includes(part.kind);

                if (!shown.length && (words || !made)) {
                    continue;
                }

                groups.append(add(el("div", "object-head"), el("b", "", part.title), made ? button("New", () => editLine(name, part.kind, null), "quiet", `A new object: ${part.title.toLowerCase()}`) : null));

                for (const one of shown) {
                    const line = el(one.key ? "button" : "div", "object");
                    add(line, el("span", `obj ${part.kind === "zone" ? "zone" : "name"}`, one.name), el("span", "dim", one.text));
                    line.title = [one.text, one.key ? (one.users.length ? `used by ${one.users.join(", ")}` : "not used") : ""].filter(Boolean).join("\n");
                    canDrag(line, { value: one.value, sort: part.kind, name: one.name });

                    if (one.key) {
                        line.type = "button";
                        line.addEventListener("click", () => editLine(name, part.kind, { key: one.key, devices: {} }));
                    }

                    groups.append(line);
                }
            }
        };

        find.addEventListener("input", fill);
        fill();
        return node;
    }

    function renderRules() {
        const { device, view } = state;
        const { name } = members()[0];
        const { table } = device;
        draw("device", [table, device.fw, view.tab], () => {
            const old = $("device").querySelector(".rules-box");
            const scrolled = old ? [old.scrollLeft, old.scrollTop] : [0, 0];
            const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.cell : "";
            const list = el("div", `fleet rules of-${view.tab}`);
            list.id = "lines";
            list.setAttribute("role", "table");
            list.append(sizedHead(list, `rules-${view.tab}`, [["#"], ...table.columns.map((column) => [column.title]), [""]]));

            for (const one of table.rows) {
                list.append(one.sort === "head" ? el("div", "rules-head", one.label) : ruleRow(name, table, one));
            }

            const top = el("div", "section-head");
            const about = (device.kinds.find((one) => one.kind === view.tab) || {}).text || "";
            add(top, el("span", "dim place-sub", `The first rule that fits decides, from the top to the bottom: ${about}`),
                button(`Groups: ${device.fw.chosen.join(", ") || "none"}`, () => editFwGroups(name, device.fw), "", "Lines that more than one device gets"),
                ...table.kinds.map((one) => button(`New ${one.one}`, () => {
                    const last = table.rows.filter((other) => other.sort === "rule" && other.kind === one.kind && other.front.startsWith(`${name}/`)).pop();

                    if (one.kind === "rule") {
                        newRule(last ? { name, kind: "rule", beside: last.key, below: true } : { name });
                    } else {
                        editLine(name, one.kind, null);
                    }
                }, "primary")));
            const holder = add(el("div", "rules-box"), list);
            $("device").replaceChildren(top, add(el("div", "policy"), objectTree(name, table), holder));
            [holder.scrollLeft, holder.scrollTop] = scrolled;
            const again = focused && holder.querySelector(`[data-cell="${CSS.escape(focused)}"]`);

            if (again && !document.querySelector("dialog[open]")) {
                again.focus({ preventScroll: true });
            }
        });
    }

    // --- the panel at the side ------------------------------------------------------------

    function openPanel(panel) {
        state.panel = panel;
        delete state.drawn.panel;
        renderPanel();
    }

    function closePanel() {
        state.panel = null;
        $("panel").hidden = true;
    }

    async function renderPanel() {
        const { panel, data } = state;

        if (!panel || !data) {
            return;
        }

        if (panel.type === "jobs") {
            showPanel("Since you logged in", data.jobs, () => jobList(data.jobs));
        } else if (panel.type === "group") {
            const one = data.groups.find((entry) => entry.name === panel.name);

            if (one) {
                showPanel(`VLAN group ${one.name}`, one, () => groupList(one));
            } else {
                closePanel();
            }
        } else if (!find(panel.name)) {
            closePanel();
        } else {
            const newest = latest("panel");
            const answer = await api("/api/info" + query({ name: panel.name }));

            if (answer.ok && state.panel === panel && newest()) {
                showPanel(panel.name, [answer.data, find(panel.name)], () => about(find(panel.name), answer.data.facts));
            }
        }
    }

    function showPanel(title, values, body) {
        $("panel").hidden = false;
        draw("panel", [title, values], () => {
            $("panel-title").textContent = title;
            $("panel-body").replaceChildren(...body());
        });
    }

    function about(one, facts) {
        const list = el("dl", "facts");
        const notes = el("div", "panel-notes");
        const actions = el("div", "panel-actions");

        for (const fact of facts) {
            if (fact.label && !fact.colour) {
                add(list, el("dt", "", fact.label), el("dd", /address|MAC|Serial|Reached|Firmware/i.test(fact.label) ? "mono" : "", fact.text));
            } else {
                notes.append(el("span", `note s${fact.colour === "bad" ? 2 : 1}`, fact.text));
            }
        }

        add(actions,
            button("Ask", () => act("r", [one.name])),
            button("Location", () => editLocation([one.name])),
            button("Position", () => editPosition({ names: [one.name] }), "", "Where it is on the map"),
            ...(one.position ? [button("Show on the map", () => goMap(one.name))] : []),
            button("Rename", () => renameSwitch(one.name), "", "Another name for this device"),
            button("Copy", () => cloneDevice(one), "", "A new device that is a copy of it, with another name and address (D)"),
            button("The way to it", () => editWays(one.name)),
            ...(one.moves ? [button("Move", () => moveSwitch(one.name), "", "Another address and another management VLAN, in one go (m)")] : []),
            button("Backups", () => goBackups(one.name)),
            button("Import", () => importOne(one.name)),
            button("Change the login", () => editLogin(one)),
            button("Clear the password", async () => {
                if (await send("/api/logins", { what: "forget", name: one.name })) {
                    toast(`${one.name}: its password is forgotten here`);
                }
            }));
        return [notes, list, actions];
    }

    function groupList(one) {
        const list = el("div");

        for (const vlan of one.vlans) {
            const node = el("button", "vlan-row");
            node.type = "button";
            add(node, el("b", "mono", String(vlan.vid)), el("span", "mono", vlan.name || "-"), el("span", "dim", vlan.text));
            node.addEventListener("click", () => editVlan(one.name, vlan));
            list.append(node);
        }

        return [
            el("p", "dim", `Every device of the group gets these VLANs: ${one.users.join(", ") || "none yet"}.`),
            one.vlans.length ? list : el("p", "dim", "No VLANs yet."),
            add(el("div", "panel-actions"), button("Add a VLAN", () => editVlan(one.name, null), "primary"), button("Folder", () => editGroupFolder(one), "", "The folder it is shown in (o)"), button("Remove one: in the file", () => editFile("vlans.conf"), "quiet")),
        ];
    }

    function jobList(jobs) {
        if (!jobs.length) {
            return [el("p", "dim", "Nothing yet.")];
        }

        return [...jobs].reverse().map((job) => {
            const node = el("button", "job " + (job.state === "running" ? "runs" : `sev-${job.state === "failed" ? 2 : 0}`));
            node.type = "button";
            add(node, el("span", "node"), add(el("span"), document.createTextNode(jobTitle(job)), el("span", "last", job.last)), el("span", "dim", clock(job.started)));
            node.addEventListener("click", () => openJob(job.id));
            return node;
        });
    }

    // --- what can be done with switches -----------------------------------------------------

    function act(key, names) {
        const one = find(names[0]);

        if (!one) {
            return;
        }

        if (key === "r") {
            start("/api/refresh", { names });
        } else if (key === "p" || key === "u") {
            start("/api/changes", { names }, true);
        } else if (key === "f") {
            start("/api/files", { names }, true);
        } else if (key === "S") {
            saveSwitches(names);
        } else if (key === "s") {
            // The same keys as on the full screen, which has a terminal
            toast("S saves. A shell, s, is only in the full screen of netconfig in a terminal");
        } else if (key === "g") {
            editGroups(one.stack);
        } else if (key === "o") {
            editFolder(names);
        } else if (key === "N") {
            const { stack } = one;
            const all = state.data.stacks.find((entry) => entry.name === stack);

            if (names.length === 1 && !(all.members.length === 1 && isStack(stack))) {
                renameSwitch(one.name);
            } else if (names.length === all.members.length && names.every((name) => find(name).stack === stack)) {
                renameStack(stack);
            } else {
                toast("One device or one stack at a time gets another name", true);
            }
        } else if (key === "i") {
            openPanel({ type: "about", name: one.name });
        } else if (key === "I") {
            importOne(one.name);
        } else if (key === "C") {
            copyFrom(one.name);
        } else if (key === "D") {
            cloneDevice(one);
        } else if (key === "m") {
            moveSwitch(one.name);
        } else if (key === "w") {
            editWays(one.name);
        } else if (key === "t") {
            go(one.stack, "table");
        } else if (key === "b") {
            goBackups(names.length === 1 ? one.name : "");
        }
    }

    function saveSwitches(names) {
        const list = el("pre", "log");

        for (const one of names.map(find)) {
            const text = one.saved ? "saved already" : one.saved === false ? `not saved, changed: ${one.differ.join(", ")}` : "not known if it is saved";
            list.append(el("span", one.saved === false ? "warn" : "", `${one.name}: ${text}\n`));
        }

        box("Save on the device?", [list, el("p", "dim", "What each device runs now is what it starts with from then on.")], [
            ["Save", "primary", async () => await start("/api/save", { names }, true) ? undefined : false],
        ]);
    }

    function importOne(name) {
        const one = find(name);
        const router = ROUTERS.includes(one.kind);
        const linux = one.kind === "linux";
        const known = state.data.groups.map((entry) => ({ value: entry.name, text: plural(entry.vlans.length, "VLAN") }));
        const input = combo("Group", one.groups[0], known);
        const self = box(`Import ${name}`, [
            el("p", "dim", linux ? "Its interfaces, and the firewall that netconfig made there, go into the files, when they are not in them. Nothing is changed on it." : "It is asked for its VLANs and ports" + (router ? ", networks, WiFi, tunnels and firewall" : "") + ", and they go into the files. Nothing is changed on it."),
            linux ? null : group("The VLAN group its VLANs go into", input, router ? "Empty: no VLANs are taken" : "A new name makes a new group"),
        ].filter(Boolean), [
            ["Import", "primary", async () => await start("/api/import", { name, group: input.value() }, true, self.wrong) ? undefined : false],
        ]);
    }

    async function copyFrom(name) {
        const choice = await get("/api/copy" + query({ name }));

        if (!choice) {
            return;
        }

        if (!choice.known.length) {
            toast(`There is no other switch to copy to ${name}`, true);
            return;
        }

        const source = el("select");

        for (const one of choice.known) {
            source.append(el("option", "", one));
        }

        box(`Copy to ${name}`, [field("The switch whose VLANs and ports it gets", source, "What would be written is shown first")], [
            ["Show", "primary", async () => {
                const plan = await get("/api/copy" + query({ name, source: source.value }));

                if (!plan) {
                    return false;
                }

                const show = (notes, several) => {
                    const list = el("pre", "log");

                    for (const line of notes) {
                        list.append(el("span", line.warn ? "warn" : "", line.text + "\n"));
                    }

                    const self = box(`Copy ${source.value} to ${name}?`, [list, el("p", "dim", "This goes into the files only. Change there what has to be different, then deploy it.")], [
                        ["Copy", "primary", async () => await send("/api/copy", { source: source.value, name, several }, self.wrong) ? undefined : false],
                    ], { wide: true });
                };

                if (!plan.several.length) {
                    show(plan.notes, false);
                    return undefined;
                }

                box("Untagged in several VLANs", [
                    el("pre", "log", plan.several.join("\n")),
                    el("p", "", `Shall ${name} have these ports untagged only in the VLAN of the PVID, or in all of them with the same PVID?`),
                ], [
                    ["Follow the PVID", "primary", () => {
                        show(plan.notes, false);
                        return undefined;
                    }],
                    ["Keep all the VLANs", "", async () => {
                        const all = await get("/api/copy" + query({ name, source: source.value, several: "yes" }));

                        if (!all) {
                            return false;
                        }

                        show(all.notes, true);
                        return undefined;
                    }],
                ], { wide: true });
                return undefined;
            }],
        ]);
    }

    function editLocation(names) {
        const now = new Set(names.map((name) => find(name).location));
        const input = combo("Location", now.size === 1 ? [...now][0] : "", state.data.locations.map((value) => ({ value, text: "" })));
        const self = box(`Location of ${names.length === 1 ? names[0] : plural(names.length, "device", "devices")}`, [group("Where it is", input, "Kept here only")], [
            ["Set", "primary", async () => await send("/api/location", { names, location: input.value() }, self.wrong) ? undefined : false],
        ]);
        input.input.focus();
    }

    function editLogin(one) {
        const user = textInput(one.user);
        const self = box(`Login of ${one.name}`, [
            field("The user to log in as", user, "Its password is asked for next, and tried at once."),
            el("p", "dim", "This is what netconfig logs in with. The device itself keeps its password."),
        ], [
            ["Go on", "primary", async () => await start("/api/logins", { what: "set", name: one.name, user: user.value.trim() }, false, self.wrong) ? undefined : false],
        ]);
    }

    async function editGroups(stack) {
        const choice = await get("/api/groups" + query({ stack }));

        if (!choice) {
            return;
        }

        const input = combo("Groups", choice.chosen.join(","), choice.known.map((value) => ({ value, text: "" })), { many: true });
        const self = box(`VLAN groups of ${stack}`, [group("It gets the VLANs of these groups", input, "Several with commas. A new name makes a new group")], [
            ["Set", "primary", async () => await send("/api/groups", { stack, groups: input.values() }, self.wrong) ? undefined : false],
        ]);
    }

    // Not a switch on its own, which is listed under its own name
    const isStack = (name) => state.data.stacks.some((one) => one.name === name && !one.alone);

    function renameStack(stack) {
        if (!isStack(stack)) {
            toast(`${stack} is a device on its own, not a stack`, true);
            return;
        }

        const name = textInput(stack);
        const self = box(`Rename the stack ${stack}`, [field("Its new name", name, "Kept here only, nothing changes on the devices")], [
            ["Rename", "primary", async () => await send("/api/stackname", { stack, name: name.value.trim() }, self.wrong) ? undefined : false],
        ]);
        name.select();
    }

    function renameSwitch(old) {
        const name = textInput(old);
        const self = box(`Rename the device ${old}`, [field("Its new name", name, "Kept here only: its ports, backups and login go along, the device itself keeps its own name")], [
            ["Rename", "primary", async () => {
                const now = name.value.trim();
                return now === old || await start("/api/name", { name: old, new: now }, false, self.wrong) ? undefined : false;
            }],
        ]);
        name.select();
    }

    // A new device that is a copy of one. What would be written is shown first
    function cloneDevice(one) {
        const name = textInput(one.name);
        const address = textInput(one.address);
        const user = textInput(one.user);
        const self = box(`Copy ${one.name} to a new device`, [
            add(el("div", "pair"), field("Its name", name), field("Its address", address)),
            field("User", user, "To log in as. Its password is asked for when the device is"),
        ], [
            ["Show", "primary", async () => {
                const body = { name: one.name, new: name.value.trim(), address: address.value.trim(), user: user.value.trim() };
                const plan = await api("/api/clone" + query(body));

                if (!plan.ok) {
                    self.wrong(plan.data.error || "that did not work");
                    return false;
                }

                const list = el("pre", "log");

                for (const line of plan.data.notes) {
                    list.append(el("span", line.warn ? "warn" : "", line.text + "\n"));
                }

                const sure = box(`Copy ${one.name} to ${body.new}?`, [list, el("p", "dim", "This goes into the files only. Change there what has to be different, then deploy it.")], [
                    ["Copy", "primary", async () => {
                        if (!await send("/api/clone", body, sure.wrong)) {
                            return false;
                        }

                        toast(`${body.new} is a copy of ${one.name} in the files`);
                        return undefined;
                    }],
                ], { wide: true });
                return undefined;
            }],
        ]);
        name.select();
    }

    function editFwGroups(name, fw) {
        const input = combo("Groups", fw.chosen.join(","), fw.known, { many: true });
        const self = box(`Firewall groups of ${name}`, [group("It gets the lines of these groups, after its own", input, "Several with commas. A new name makes a new group")], [
            ["Set", "primary", async () => await send("/api/fwgroups", { name, groups: input.values() }, self.wrong) ? undefined : false],
        ]);
    }

    // Let the server look what a new device is; null when that failed
    async function lookAt(body, dialog) {
        const answer = await send("/api/look", body, dialog.wrong);

        while (answer && !dialog.closed) {
            const { ok, data } = await api("/api/job" + query({ id: answer.job }));

            if (!ok || data.state === "failed") {
                dialog.wrong(ok ? data.last : data.error || "that did not work");
                return null;
            }

            if (data.state === "done") {
                return data.found;
            }

            await new Promise((done) => setTimeout(done, 300));
        }

        return null;
    }

    async function addSwitch(folder) {
        const found = await get("/api/ways");

        if (!found) {
            return;
        }

        const kind = el("select");
        kind.append(el("option", "", "Find out by itself"));
        kind.firstChild.value = "";

        for (const one of state.data.kinds) {
            const option = el("option", "", one.text);
            option.value = one.kind;
            kind.append(option);
        }

        // The first free number of each stack there is
        const free = [];

        for (const stack of state.data.stacks) {
            const all = stack.members.map(find);

            if (!stack.alone && !ROUTERS.includes(all[0].kind)) {
                const used = new Set(all.map((one) => one.member));
                const number = [1, 2, 3, 4, 5, 6, 7, 8, 9].find((one) => !used.has(one));

                if (number) {
                    free.push({ value: `${stack.name}/${number}`, text: `the next of ${stack.name}` });
                }
            }
        }

        const name = textInput();
        const address = textInput();
        const user = textInput();
        const stack = combo("Stack", "", free);
        const via = combo("Jump host", "", found.jumps, {});
        const seen = el("div");

        // What was found at the address, when the user has to decide
        let looked = {};
        const tell = (lines) => seen.replaceChildren(...lines.map((text) => el("p", "dim", text)));
        const place = combo("Location", "", state.data.locations.map((value) => ({ value, text: "" })));
        const shelf = combo("Folder", folder || "", folderChoice(foldersKnown()));
        const self = box("Add a device", [
            add(el("div", "pair"), field("Name", name), field("Address", address)),
            field("Kind", kind, "It is looked at without a login: no password is sent for that"),
            seen,
            add(el("div", "pair"), group("Stack and number", stack, "Like st1/2, empty when it is alone"), field("User", user, "Empty: admin, on OpenWrt and Linux root")),
            add(el("div", "pair"), group("Through a jump host", via, "Empty: directly"), group("Location", place)),
            group("Folder", shelf, "Where it is shown, like A/B/C. Empty: at the top, or where its stack is"),
        ], [
            ["Add and ask it", "primary", async () => {
                const where = { address: address.value.trim(), via: via.value() };

                if (!name.value.trim() || !where.address) {
                    self.wrong("it needs a name and an address");
                    return false;
                }

                // What was found somewhere else says nothing about this one
                if (looked.where && (looked.where.address !== where.address || looked.where.via !== where.via)) {
                    kind.value = kind.value === looked.kind ? "" : kind.value;
                    looked = {};
                }

                const more = looked.where && kind.value === looked.kind ? { https: looked.https, insecure: looked.https && Boolean(looked.warning) } : {};

                if (!kind.value) {
                    tell(["Looking what it is..."]);
                    const answer = await lookAt({ ...where, user: user.value.trim() }, self);
                    tell([]);

                    if (!answer) {
                        return false;
                    }

                    if (!answer.sure || answer.warning) {
                        // The user decides, and presses again
                        looked = { ...answer, where };
                        kind.value = answer.kind;
                        tell(answer.warning ? [answer.warning, "Add it again to take it anyway."] : [...answer.notes, "Choose the kind, then add it."]);
                        return false;
                    }

                    kind.value = answer.kind;
                    more.https = answer.https;
                }

                const body = { ...more, kind: kind.value, name: name.value.trim(), address: where.address, stack: stack.value(), user: user.value.trim(), via: where.via, location: place.value(), folder: shelf.value() };

                if (!await send("/api/add", body, self.wrong)) {
                    return false;
                }

                start("/api/refresh", { names: [body.name] });
                return true;
            }],
        ], { wide: true });
        name.focus();
    }

    async function moveSwitch(name) {
        const found = await get("/api/place" + query({ name }));

        if (!found) {
            return;
        }

        const address = textInput(found.address);
        const gateway = combo("New gateway", found.gateway, found.gateways);
        const vlan = combo("New management VLAN", found.vlan, found.vlans, { only: true });
        const self = box(`Move ${name}`, [
            field("The new address, with the length of its network", address, `As ADDRESS/LENGTH. Now it is ${found.address}`),
            group("The new gateway", gateway, `Empty: no gateway, only the new network reaches it. Now it is ${found.gateway || "none"}`),
            group("The new management VLAN", vlan, `Now it is ${found.vlan}. The computer that netconfig runs on has to get into it. What to do is shown before anything is changed`),
        ], [
            ["Go on", "primary", async () => await start("/api/place", { name, address: address.value.trim(), gateway: gateway.value(), vlan: vlan.value() }, true, self.wrong) ? undefined : false],
        ]);
        address.select();
    }

    async function editWays(name) {
        const found = await get("/api/ways" + query({ name }));

        if (!found) {
            return;
        }

        const list = el("div", "choices");
        const boxes = [];

        const addWay = (way) => {
            const node = el("div", "way-box");
            const address = textInput(way.address);
            const via = combo("Jump host", way.via, found.jumps);
            const wait = textInput(String(way.wait), "number");
            const first = !boxes.length;
            const entry = { address, via, wait };
            wait.min = 1;
            boxes.push(entry);
            add(node, add(el("div", "pair"), field(first ? "The usual address" : "Another address, tried when the others do not answer", address), field("Seconds to connect", wait, "Then the next way is tried")), group("Through a jump host", via, "Empty: directly. Several with commas, in their order"));

            if (!first) {
                node.append(button("Remove this way", () => {
                    boxes.splice(boxes.indexOf(entry), 1);
                    node.remove();
                }, "quiet"));
            }

            list.append(node);
        };

        found.ways.forEach(addWay);
        const self = box(`The way to ${name}`, [list, button("Add another way", () => addWay({ address: found.ways[0].address, via: "", wait: 5 }))], [
            ["Set", "primary", async () => {
                const ways = boxes.map((one) => ({ address: one.address.value.trim(), via: one.via.value(), wait: Number(one.wait.value) }));
                return await send("/api/ways", { name, ways }, self.wrong) ? undefined : false;
            }],
        ], { wide: true });
        list.classList.add("panel-body");
    }

    function newGroup(folder) {
        const name = textInput();
        const shelf = combo("Folder", folder || "", folderChoice(foldersKnown()));
        const self = box("New VLAN group", [field("Its name", name), group("Folder", shelf, "Where it is shown, like A/B/C. Empty: in the list below the devices")], [
            ["Make it", "primary", async () => {
                if (!await send("/api/group", { group: name.value.trim(), folder: shelf.value() }, self.wrong)) {
                    return false;
                }

                openPanel({ type: "group", name: name.value.trim() });
                return true;
            }],
        ]);
        name.focus();
    }

    function editVlan(groupName, vlan) {
        const vid = textInput(vlan ? String(vlan.vid) : "");
        const name = textInput(vlan ? vlan.name : "");
        const text = textInput(vlan ? vlan.text : "");
        const self = box(vlan ? `VLAN ${vlan.vid} of ${groupName}` : `Add a VLAN to ${groupName}`, [
            vlan ? null : field("Its id", vid, "1 to 4094"),
            field("Its name on the device", name, "10 letters, digits and _ at most"),
            field("Description", text, "Kept here only"),
        ].filter(Boolean), [
            ["Set", "primary", async () => await send("/api/vlan", { group: groupName, vid: vid.value.trim(), name: name.value.trim(), text: text.value, new: !vlan }, self.wrong) ? undefined : false],
        ]);
        (vlan ? text : vid).focus();
    }

    // --- the VLANs of ports --------------------------------------------------------------------

    const MODES = [
        ["all", "All VLANs tagged", "to a switch, a router or a server"],
        ["all_one", "All VLANs tagged, one untagged", "the same, with a VLAN for the rest"],
        ["some", "Chosen VLANs tagged", "you mark which, and those untagged"],
        ["one", "One VLAN only, untagged", "to a computer, a printer, a camera"],
        ["leave", "Leave the port as it is", "netconfig does not change it"],
    ];

    async function editPorts(keys) {
        const ports = keys.map((key) => JSON.parse(key));
        const [name, port] = ports[0];
        const choice = await get("/api/port" + query({ name, port }));

        if (!choice) {
            return;
        }

        let { mode } = choice;
        let untagged = choice.untagged || 0;
        const tagged = new Set(choice.tagged);
        const also = new Set(choice.also);
        const modes = el("div", "choices");
        const vlans = el("div", "vlan-list");
        const text = textInput(choice.text);
        const radio = (group, on, onPick) => {
            const input = el("input");
            input.type = "radio";
            input.name = group;
            input.checked = on;
            input.addEventListener("change", onPick);
            return input;
        };

        for (const [key, title, what] of MODES) {
            const line = el("label", "choice");
            add(line, radio("mode", mode === key, () => {
                mode = key;
                fill();
            }), el("span", "", title), el("span", "dim", what));
            modes.append(line);
        }

        const fill = () => {
            vlans.hidden = mode === "all" || mode === "leave";
            vlans.replaceChildren();

            for (const vlan of choice.vlans) {
                const line = el("div", "vlan-line");
                const one = add(el("label"), radio("untagged", untagged === vlan.vid, () => {
                    untagged = vlan.vid;
                    tagged.delete(vlan.vid);
                    also.delete(vlan.vid);
                    fill();
                }), document.createTextNode("untagged"));
                add(line, el("b", "mono", String(vlan.vid)), el("span", "mono", vlan.name || "-"), el("span", "text", vlan.text));

                if (mode === "some") {
                    const mark = check("tagged", tagged.has(vlan.vid));
                    mark.input.addEventListener("change", () => {
                        if (mark.input.checked) {
                            tagged.add(vlan.vid);
                            also.delete(vlan.vid);
                            untagged = untagged === vlan.vid ? 0 : untagged;
                        } else {
                            tagged.delete(vlan.vid);
                        }

                        fill();
                    });
                    line.append(mark);
                } else {
                    line.append(el("span"));
                }

                add(line, one);

                // The one of the radio button has the PVID, others can be untagged too
                if (mode !== "one") {
                    const too = check("untagged too", also.has(vlan.vid));
                    too.input.disabled = !untagged || untagged === vlan.vid;
                    too.input.addEventListener("change", () => {
                        if (too.input.checked) {
                            also.add(vlan.vid);
                            tagged.delete(vlan.vid);
                        } else {
                            also.delete(vlan.vid);
                        }

                        fill();
                    });
                    line.append(too);
                }

                vlans.append(line);
            }

            if (mode === "some") {
                const none = add(el("label"), radio("untagged", !untagged, () => {
                    untagged = 0;
                    also.clear();
                    fill();
                }), document.createTextNode("none untagged"));
                vlans.append(add(el("div", "vlan-line"), el("span"), el("span"), el("span", "text"), el("span"), none));
            }
        };

        fill();
        const title = ports.length === 1 ? `Port ${port} of ${name}` : `${ports.length} ports`;
        const self = box(title, [
            modes,
            vlans,
            choice.groups ? null : el("p", "confirm-note", "The device has no VLANs from a group yet: Import takes its own, or Groups chooses one."),
            ports.length === 1 ? field("Description", text, "Kept here only") : null,
            el("p", "dim", "The device gets it with the next deploy."),
        ].filter(Boolean), [
            ["Set", "primary", async () => {
                const body = { ports, mode, untagged, tagged: [...tagged], also: [...also] };

                if (ports.length === 1) {
                    body.text = text.value;

                    // Only the description of a port without VLANs of a group
                    if (!choice.groups && mode === choice.mode) {
                        delete body.mode;
                    }
                }

                if (!await send("/api/port", body, self.wrong)) {
                    return false;
                }

                state.ports.clear();
                renderPorts();
                renderTray();
                return true;
            }],
        ], { wide: true });
    }

    // --- the lines about routers -----------------------------------------------------------------

    function takeLine(name, one) {
        start("/api/take", { name, key: one.key });
    }

    // HOW has the fields to show when that is not all of them, with the name or
    // the text as title; or what a new rule goes next to
    async function editLine(name, kind, one, tunnel, how = {}) {
        const form = await get("/api/form" + query({ name, kind, key: one ? one.key : "" }));

        if (!form) {
            return;
        }

        const listed = kind === "radio" || form.names.length > 0;
        const short = listed ? combo("Name", form.name, form.names) : textInput(form.name);
        const shortValue = () => (listed ? short.value().trim() : short.value.trim());
        const text = textInput(form.text);
        const fields = [];
        const inputs = {};

        if (tunnel && tunnel.member) {
            short.value = tunnel.member;
            Object.assign(form.options, tunnel.options);
        }

        for (const entry of form.fields.filter((other) => !how.only || how.only.includes(other.key))) {
            const value = form.options[entry.key] || "";
            const label = entry.label + (entry.needed ? " (needed)" : "");

            if (entry.yes) {
                const node = check(entry.label + (entry.help ? `: ${entry.help}` : ""), value);
                inputs[entry.key] = () => (node.input.checked ? "yes" : "");
                fields.push(node);
            } else {
                const known = entry.only && !entry.needed && !entry.many ? [{ value: "", text: "(empty)" }, ...entry.known] : entry.known;
                const node = combo(label, value, known, { many: entry.many, only: entry.only });
                inputs[entry.key] = node.value;
                fields.push(group(label, node, entry.help));
            }
        }

        // Who gets the new line: this device, or all of a group
        const place = form.groups.length && !how.beside ? el("select") : null;

        for (const value of place ? ["", ...form.groups] : []) {
            const option = el("option", "", value ? `All of the group ${value}` : `Only ${name}`);
            option.value = value;
            place.append(option);
        }

        const buttons = [
            [one ? "Set" : "Add", "primary", async () => {
                const options = { ...(how.only ? form.options : {}), ...Object.fromEntries(Object.entries(inputs).map(([key, value]) => [key, value()])) };
                const body = { kind, name, short: shortValue(), options, text: text.value, key: form.key, was: form.was, group: place ? place.value : "", beside: how.beside, below: how.below };

                if (tunnel) {
                    body.tunnel = tunnel.name;
                }

                const answer = await send("/api/line", body, self.wrong);

                if (answer && answer.password) {
                    editPassword(answer.key);
                }

                return answer ? undefined : false;
            }],
        ];

        if (one && !how.only) {
            buttons.push(["Remove", "danger", () => removeLine(kind, one, () => self.close())]);
        }

        const list = el("div", "panel-body");
        add(list,
            how.only && how.title !== "name" ? null : kind === "radio" ? group("Which radio (needed)", short) : field("Name (needed)", short),
            ...(place ? [field("Who gets it", place)] : []),
            ...fields,
            how.only && how.title !== "text" ? null : field("Description", text, "Kept here only"));
        const self = box(one ? one.key : `New ${form.one}${tunnel ? ` in ${tunnel.name}` : ""}`, [list], buttons, { wide: true });

        if (!one) {
            (short.input || short).focus();
        }
    }

    function removeLine(kind, one, done) {
        const devices = Object.keys(one.devices).join(", ");
        const there = Object.values(one.devices).includes("there");

        const remove = (too) => async () => {
            const answer = await send("/api/remove", { kind, key: one.key, there: too });

            if (answer) {
                done();
            }

            return answer ? undefined : false;
        };

        if (there) {
            box(`Remove ${one.key}?`, [el("p", "", `It was on ${devices} before netconfig.`)], [
                [`Remove it from ${devices} too`, "danger", remove(true)],
                ["Only forget it here", "", remove(false)],
            ], { careful: true });
        } else if (Object.values(one.devices).includes("card")) {
            box(`Remove ${one.key}?`, [el("p", "", "It is a card, which stays as it is set now. Only the line here goes, and netconfig leaves it alone then. To take its address away give it the address none.")], [["Remove", "danger", remove(false)]], { careful: true });
        } else {
            box(`Remove ${one.key}?`, [el("p", "", devices ? `The next deploy removes it from ${devices}.` : "It is on no device, as far as is known.")], [["Remove", "danger", remove(false)]], { careful: true });
        }

        return false;
    }

    function editPassword(key) {
        const input = textInput("");
        const self = box(`Password of ${key}`, [field("8 to 63 characters, shown here", input, "It is kept with the saved logins, encrypted. The devices get it with the next deploy")], [
            ["Set", "primary", async () => await start("/api/password", { key, text: input.value }, false, self.wrong) ? undefined : false],
        ]);
        input.focus();
    }

    async function addMember(name) {
        const form = await get("/api/form" + query({ name, kind: "tunnel" }));

        if (!form) {
            return;
        }

        const others = form.tunnels.filter((one) => !form.mine.includes(one)).map((value) => ({ value, text: "" }));
        const choices = [[`${name} gets a tunnel, or joins that of another device`, joinTunnel]];

        if (form.mine.length) {
            choices.push(["A phone or a computer, a key for it is made here", addPhone], ["Another one that is not set up here, you have its public key", addOther]);
        }

        const list = el("div", "choices");
        const mine = form.mine.map((value) => ({ value, text: "" }));
        const self = box("WireGuard", [list], []);

        for (const [text, what] of choices) {
            const node = el("button", "choice", text);
            node.type = "button";
            node.addEventListener("click", () => {
                self.close();
                what();
            });
            list.append(node);
        }

        function joinTunnel() {
            const input = combo("Tunnel", "", others);
            const box1 = box("WireGuard", [group("The name of the tunnel", input, "Like vpn. One of another device joins that")], [
                ["Go on", "primary", () => {
                    if (!input.value()) {
                        box1.wrong("it needs a name");
                        return false;
                    }

                    editLine(name, "tunnel", null, { name: input.value(), member: name, options: {} });
                    return true;
                }],
            ]);
            input.input.focus();
        }

        function addPhone() {
            const tunnel = combo("Tunnel", form.mine[0], mine, { only: true });
            const member = textInput();
            const address = textInput();
            const full = check("Everything goes through it, the internet as well");
            const box1 = box("A phone or a computer", [
                group("The tunnel", tunnel),
                field("A name for it", member, "Like phone"),
                field("Its address inside the tunnel", address, "As ADDRESS/LENGTH"),
                full,
            ], [
                ["Add", "primary", async () => await start("/api/phone", { name, tunnel: tunnel.value(), member: member.value.trim(), address: address.value.trim(), full: full.input.checked }, false, box1.wrong) ? undefined : false],
            ]);
            member.focus();
        }

        function addOther() {
            editLine(name, "tunnel", null, { name: form.mine[0], member: "", options: { via: name, port: "" } });
        }
    }

    // --- logins and files -----------------------------------------------------------------------------

    function openLogins() {
        const { logins } = state.data;
        const run = (what, show) => async () => await start("/api/logins", { what }, show, self.wrong) ? undefined : false;
        const buttons = [];
        let text = "Nothing is saved. The first time a device is asked you can choose a master password: logins that worked are then saved, encrypted with it.";

        if (!logins.usable) {
            text = "Saved logins need a package on the computer netconfig runs on: apk add py3-cryptography. Without it passwords are kept in memory only, until you log out.";
        } else if (logins.exists) {
            text = logins.open ? "The saved logins are open, for you, until you log out." : "The saved logins are closed. The master password opens them, it is asked for when a device needs it.";
            buttons.push(...(logins.open ? [] : [["Open them", "primary", run("open")]]), ["Change the master password", "", run("change")], ["Clear it, and all logins", "danger", run("clear")]);
        }

        const self = box("Saved logins", [el("p", "", text), logins.exists ? el("p", "dim", "It encrypts the backups too. It is not saved anywhere: when it is forgotten, clear it. All saved logins go with it and are typed again, encrypted backups stay and still need it.") : null].filter(Boolean), buttons, { wide: true, leave: "Close", careful: true });
    }

    // --- the own login ----------------------------------------------------------------------------------

    async function openAccount() {
        const body = el("div", "account");
        const self = box(`Your login, ${state.user}`, [body], [], { wide: true, leave: "Close" });

        const again = async () => {
            const data = await get("/api/strong");

            if (data && !self.closed) {
                self.wrong("");
                body.replaceChildren(...accountParts(data, self, again));
            }
        };

        await again();
    }

    // One thing of the list, with what can be done about it
    function accountRow(text, note, ...buttons) {
        const words = el("div");
        add(words, el("div", "", text), note ? el("div", "dim", note) : null);
        return add(el("div", "account-row"), words, ...buttons);
    }

    function accountParts(data, self, again) {
        // Do something, then show how it is now
        const doing = (path, body) => async () => {
            const answer = await send(path, body, self.wrong);

            if (answer) {
                await again();
            }

            return answer;
        };
        const codes = el("section");
        const second = data.totp || data.passkeys.length;
        add(codes, el("h3", "", "Codes from an app"));

        if (data.totp) {
            codes.append(accountRow("On", "A code is asked for after the password.", button("Turn off", doing("/api/drop_totp", {}))));
        } else {
            codes.append(accountRow("Off", second ? "" : "The password alone is enough to log in.", button("Set up", () => setUpCodes(self, again), second ? "" : "primary")));
        }

        if (second) {
            codes.append(accountRow(`${plural(data.codes, "recovery code")} left`, "Each lets you in once, when the phone is lost.", button("Make new ones", async () => {
                const answer = await doing("/api/recovery", {})();

                if (answer) {
                    showCodes(answer.codes);
                }
            })));
        }

        if (!data.keys) {
            add(codes, el("p", "dim", "Passkeys and remembered browsers need a package on the computer netconfig runs on: apk add py3-cryptography. Without it a login is a cookie alone."));
            return [codes];
        }

        const passkeys = el("section");
        add(passkeys, el("h3", "", "Passkeys"));

        for (const one of data.passkeys) {
            const used = one.used ? `used ${age(one.used)} ago` : "not used yet";
            passkeys.append(accountRow(one.name, `For ${one.host}, ${used}`, button("Remove", doing("/api/drop_passkey", { id: one.id }))));
        }

        if (!data.host) {
            passkeys.append(el("p", "dim", "A passkey belongs to a name: open the page by its name, not by a number."));
        } else if (window.PublicKeyCredential) {
            passkeys.append(accountRow(data.passkeys.length ? "Another one" : "None yet", `Log in at ${data.host} with a fingerprint, face or PIN, without the password.`, button("Add a passkey", () => addPasskey(self, again))));
        }

        const browsers = el("section");
        add(browsers, el("h3", "", "Remembered browsers"));

        for (const one of data.browsers) {
            const name = one.here ? `${one.name} (this one)` : one.name;
            browsers.append(accountRow(name, `Used ${age(one.used)} ago from ${one.address}, since ${stamp(one.made)}`, button("Remove", async () => {
                state.remembered = state.remembered && !one.here;
                await doing("/api/drop_browser", { id: one.id })();
            })));
        }

        if (!data.browsers.length) {
            browsers.append(el("p", "dim", "None. There is a box for it in the login."));
        }

        browsers.append(accountRow("Everywhere else", "Forget the other browsers, and log out all that is logged in there.", button("Log out", doing("/api/drop_browser", { id: "others" }))));
        return [codes, passkeys, browsers];
    }

    // The recovery codes, which are told once only
    function showCodes(codes) {
        const text = codes.join("\n");
        box("Your recovery codes", [
            el("p", "", "Write them down or print them, and keep them away from the phone. Each is good for one login in place of a code or a passkey. They are not shown again."),
            el("pre", "codes", text),
        ], [
            ["Copy", "", async () => {
                try {
                    await navigator.clipboard.writeText(text);
                    toast("Copied");
                } catch (error) {
                    toast("The browser did not let me copy: select them instead", true);
                }

                return false;
            }],
        ], { leave: "I have them", careful: true });
    }

    function drawQr(rows) {
        const dot = 5;
        const node = el("canvas", "qr");
        node.width = rows[0].length * dot;
        node.height = rows.length * dot;
        node.setAttribute("role", "img");
        node.setAttribute("aria-label", "QR code to scan, with the key");
        const paper = node.getContext("2d");
        paper.fillStyle = "#fff";
        paper.fillRect(0, 0, node.width, node.height);
        paper.fillStyle = "#000";
        rows.forEach((row, y) => [...row].forEach((one, x) => {
            if (one === "1") {
                paper.fillRect(x * dot, y * dot, dot, dot);
            }
        }));
        return node;
    }

    async function setUpCodes(account, again) {
        const made = await send("/api/new_totp", {}, account.wrong);

        if (!made) {
            return;
        }

        const code = textInput("");
        const link = el("a", "", "Open it in an app on this device");
        code.inputMode = "numeric";
        code.autocomplete = "one-time-code";
        link.href = made.link;
        const self = box("Codes from an app", [
            el("p", "", "Scan this with an app for codes (Aegis, FreeOTP, a password manager), or type the key."),
            drawQr(made.rows),
            el("pre", "codes", made.key.match(/.{1,4}/g).join(" ")),
            link,
            field("The code the app shows now", code),
        ].filter(Boolean), [
            ["Turn on", "primary", async () => {
                const answer = await send("/api/set_totp", { code: code.value }, self.wrong);

                if (!answer) {
                    return false;
                }

                await again();
                toast("From now on a code is asked for");

                if (answer.codes.length) {
                    showCodes(answer.codes);
                }

                return undefined;
            }],
        ]);
        code.focus();
    }

    async function addPasskey(account, again) {
        const ask = await send("/api/new_passkey", {}, account.wrong);

        if (!ask) {
            return;
        }

        let made;

        try {
            made = await makePasskey(ask);
        } catch (error) {
            account.wrong(passkeyError(error));
            return;
        }

        const answer = await send("/api/add_passkey", made, account.wrong);

        if (answer) {
            await again();
            toast("The passkey is good for logins now");

            if (answer.codes.length) {
                showCodes(answer.codes);
            }
        }
    }

    async function editFile(name) {
        const choose = el("select");
        const text = el("textarea");
        let file = null;
        text.spellcheck = false;

        for (const one of state.data.files) {
            const option = el("option", "", one);
            option.value = one;
            choose.append(option);
        }

        const load = async (wanted) => {
            const found = await get("/api/file" + query({ name: wanted }));

            if (found) {
                file = found;
                choose.value = found.name;
                text.value = found.text;
            }
        };

        choose.addEventListener("change", () => {
            if (text.value !== file.text && !text.dataset.sure) {
                // The next choice drops what was typed
                text.dataset.sure = "yes";
                choose.value = file.name;
                self.wrong("The changes here are not written. Choose again to drop them.");
                return;
            }

            delete text.dataset.sure;
            self.wrong("");
            load(choose.value);
        });
        await load(name || "switches.conf");

        if (!file) {
            return;
        }

        const self = box("The files", [field("File", choose), field("Its text", text)], [
            ["Write", "primary", async () => {
                if (!await send("/api/file", { name: file.name, text: text.value, was: file.was }, self.wrong)) {
                    return false;
                }

                toast(`${file.name} is written`);
                return true;
            }],
        ], { wide: true });
    }

    // --- keys -----------------------------------------------------------------------------------------------

    function showKeys() {
        const list = el("div", "keys-list");

        for (const [title, keys] of KEYS) {
            const names = el("dl");

            for (const [signs, what] of keys) {
                add(names, add(el("dt"), ...signs.map((sign) => el("kbd", "", sign))), el("dd", "", what));
            }

            list.append(add(el("div"), el("h3", "", title), names));
        }

        box("Keyboard shortcuts", [list], [], { wide: true, leave: "Close" });
    }

    function rows() {
        const boxes = state.view.type === "fleet" ? [$("fleet"), $("groups")] : [$("device")];
        return boxes.flatMap((node) => [...node.querySelectorAll(".row[data-key]")]);
    }

    // The switches a key is for: those picked, or those of the row
    function targets(current) {
        if (state.view.type === "device") {
            return members().map((one) => one.name);
        }

        if (state.view.type === "map") {
            return [];
        }

        if (state.view.type === "backups") {
            return state.view.name ? [state.view.name] : [];
        }

        if (state.picked.size) {
            return state.data.switches.map((one) => one.name).filter((name) => state.picked.has(name));
        }

        const [kind, name] = current ? current.dataset.key.split(/:(.*)/) : [];

        if (kind === "stack") {
            return state.data.stacks.find((one) => one.name === name).members;
        }

        if (kind === "folder") {
            return foldersKnown().find((one) => one.name === name).members;
        }

        return kind === "switch" ? [name] : [];
    }

    function step(current, by) {
        const all = rows();
        const next = all[current ? Math.max(0, Math.min(all.length - 1, all.indexOf(current) + by)) : 0];

        if (next) {
            next.focus();
            next.scrollIntoView({ block: "nearest" });
        }
    }

    function onKey(event) {
        const typing = event.target.closest("input:not([type=checkbox]), textarea, select");

        if (!state.data || event.ctrlKey || event.altKey || event.metaKey || document.querySelector("dialog[open]")) {
            return;
        }

        if (typing) {
            if (event.key === "Escape") {
                event.target.blur();
            }

            return;
        }

        const current = event.target.closest(".row[data-key]");
        const onButton = event.target.closest("button, a");
        const fleet = state.view.type === "fleet";
        const folder = current && current.dataset.key.startsWith("folder:") ? current.dataset.key.slice("folder:".length) : "";
        let { key } = event;

        // Enter and Space press the button that has the focus
        if (onButton && (key === "Enter" || key === " ")) {
            return;
        }

        key = { ArrowDown: "down", ArrowUp: "up" }[key] || key;

        if (key === "down" || key === "up") {
            step(current, key === "down" ? 1 : -1);
        } else if (folder && (key === "ArrowLeft" || key === "ArrowRight")) {
            fold(folder, key === "ArrowLeft");
        } else if (folder && !state.picked.size && key === "N") {
            renameFolder(folder);
        } else if (folder && !state.picked.size && key === "o") {
            moveFolder(folder);
        } else if (folder && !state.picked.size && key === "m") {
            mergeFolder(folder);
        } else if (folder && (key === "+" || key === "-")) {
            shiftFolder(folder, key === "+" ? 1 : -1);
        } else if (fleet && key === "z") {
            undoFolders();
        } else if (!state.picked.size && key === "o" && current && current.dataset.key.startsWith("group:")) {
            editGroupFolder(state.data.groups.find((one) => one.name === current.dataset.key.slice("group:".length)));
        } else if (key === "Enter" && current) {
            current.open();
        } else if (key === " " && current) {
            const pick = current.querySelector(".pick input");

            if (pick) {
                pick.click();
                step(rows().find((one) => one.dataset.key === current.dataset.key), 1);
            }
        } else if (key === "Escape") {
            if (state.panel) {
                closePanel();
            } else if (state.pointing) {
                stopPointing();
            } else if (!fleet) {
                go("");
            }
        } else if (key === "c") {
            clearPicks();
        } else if (key === "R") {
            $("btn-refresh-all").click();
        } else if (key === "B") {
            backUp("");
        } else if (key === "v") {
            openPanel({ type: "jobs" });
        } else if (key === "l") {
            openLogins();
        } else if (key === "A") {
            openAccount();
        } else if (key === "M") {
            goMap("");
        } else if (key === "e") {
            editFile();
        } else if (key === "?") {
            showKeys();
        } else if (fleet && key === "a") {
            addSwitch(folder);
        } else if (fleet && key === "n") {
            newGroup(folder);
        } else if ((fleet || state.view.type === "map") && key === "/") {
            $(fleet ? "search" : "map-search").focus();
        } else if ("rpfusSgoNiICDwtb".includes(key)) {
            const names = targets(current);

            if (names.length) {
                act(key, names);
            }
        } else {
            return;
        }

        event.preventDefault();
    }

    function clearPicks() {
        if (state.view.type === "device" && state.view.tab === "table") {
            drafts().clear();
            renderTable();
            renderTray();
            return;
        }

        state.picked.clear();
        state.ports.clear();
        render();

        if (state.view.type === "device" && state.view.tab === "ports") {
            renderPorts();
        }
    }

    // --- the start ------------------------------------------------------------------------------------------

    $("login-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        await logIn({ user: $("login-user").value.trim(), password: $("login-password").value, code: $("login-second").hidden ? "" : $("login-code").value.trim() });
    });

    // Another name or password starts from the beginning
    for (const name of ["login-user", "login-password"]) {
        $(name).addEventListener("input", () => {
            $("login-second").hidden = true;
        });
    }

    $("login-passkey").addEventListener("click", logInWithPasskey);
    $("login-resume").addEventListener("click", async () => {
        const answer = await resume();

        if (answer && answer.ok) {
            enter(answer.data);
        } else {
            showLogin(answer && answer.status !== 401 ? answer.data.error : "This browser is not remembered any more: log in again.");
        }
    });

    $("btn-logout").addEventListener("click", async () => {
        state.remembered = false;
        await api("/api/logout", {});
        showLogin();
        offer((await api("/api/session")).data);
    });

    $("btn-refresh-all").addEventListener("click", () => {
        if (state.data.switches.length) {
            start("/api/refresh", { names: state.data.switches.map((one) => one.name) });
        }
    });

    $("search").addEventListener("input", () => {
        state.query = $("search").value.trim();
        render();
    });

    $("home").addEventListener("click", (event) => {
        event.preventDefault();
        go("");
    });

    $("btn-map").addEventListener("click", () => goMap(""));
    $("map-back").addEventListener("click", () => go(""));
    $("map-in").addEventListener("click", () => world && world.zoom(2));
    $("map-out").addEventListener("click", () => world && world.zoom(0.5));
    $("map-all").addEventListener("click", () => world && world.show());
    $("map-stop").addEventListener("click", stopPointing);
    $("map-search").addEventListener("input", () => {
        state.mapQuery = $("map-search").value.trim();
        render();
    });
    $("btn-backups").addEventListener("click", () => goBackups(""));
    $("btn-files").addEventListener("click", () => editFile());
    $("btn-logins").addEventListener("click", openLogins);
    $("btn-account").addEventListener("click", openAccount);
    $("btn-jobs").addEventListener("click", () => openPanel({ type: "jobs" }));
    $("btn-keys").addEventListener("click", showKeys);
    $("btn-add").addEventListener("click", () => addSwitch(""));
    $("btn-folder").addEventListener("click", () => newFolder(""));
    listenDrag($("view-fleet"));
    $("btn-group").addEventListener("click", () => newGroup(""));
    $("place-back").addEventListener("click", () => go(""));
    $("panel-close").addEventListener("click", closePanel);
    $("tray-clear").addEventListener("click", clearPicks);
    window.addEventListener("hashchange", readPlace);
    document.addEventListener("keydown", onKey);

    // How long ago the switches were asked goes on by itself
    setInterval(render, 30000);
    begin();
}());
