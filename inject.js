/**
 * Depoxy client runtime — runs inside every proxied page (and every Web Worker
 * a proxied page starts), before the page's own scripts.
 *
 * The server rewrites everything it can see statically: URLs in HTML/CSS and
 * `location` / `eval` in JavaScript source (jsrewrite.js). This file provides
 * the other half of that bargain — the objects the rewritten code now refers to
 * ($dp_location, $dp_js) — and hooks the runtime APIs that build URLs on the fly.
 *
 * The page's real URL is whatever is encoded in location.pathname
 * (in a worker: self.__DEPOXY_WORKER__.base, because workers run from blob: URLs).
 */
(function () {
    "use strict";
    if (self.__depoxyActive) return;
    self.__depoxyActive = true;

    const IS_WINDOW = typeof document !== "undefined";
    const PREFIX = "/service/";
    const ORIGIN = location.origin; // for a blob: worker this is the creating page's origin
    const OUT = IS_WINDOW ? "" : ORIGIN; // workers can't resolve root-relative URLs against a blob: base
    const cfg = self.__DEPOXY__ || {};

    // Replaced by the on-page error panel at the bottom of this file.
    let report = function () {};

    // Replaced in the cookie section below: applies the cookie string a proxied response reports.
    let applyCookies = function () {};
    // Replaced by the on-page panel at the bottom of this file (frames forward their entries to the top window's panel).
    let trace = function () {};
    let togglePanel = function () {};

    /* ================================================================ */
    /* 1. URL helpers                                                    */
    /* ================================================================ */

    // proxy URL (path or absolute) -> real URL, or null if it isn't one.
    // Same format as rewrite.js: /service/<scheme>/<host>/<path>?<query>  (legacy: /service/<encoded URL>)
    function decodeProxy(href) {
        try {
            const u = new URL(href, ORIGIN + "/");
            if (u.origin !== ORIGIN || !u.pathname.startsWith(PREFIX)) return null;
            const rest = u.pathname.slice(PREFIX.length);
            const m = /^(https?|wss?)\/([^/]+)(\/.*)?$/.exec(rest);
            let real;
            if (m) real = new URL(m[1] + "://" + m[2] + (m[3] || "/") + u.search);
            else {
                real = new URL(decodeURIComponent(rest)); // legacy
                if (u.search) real.search = u.search;
            }
            if (!/^(https?|wss?):$/.test(real.protocol)) return null;
            if (u.hash) real.hash = u.hash;
            return real.href;
        } catch {
            return null;
        }
    }
    // real URL object -> /service/<scheme>/<host>/<path>?<query>   (no fragment)
    const encodeProxy = (u) => PREFIX + u.protocol.slice(0, -1) + "/" + u.host + u.pathname + u.search;
    function realBase() {
        const w = self.__DEPOXY_WORKER__;
        return w ? w.base : decodeProxy(location.href) || location.href;
    }
    const realUrl = () => new URL(realBase());

    // The base that relative URLs resolve against: the document's base (honours <base href>), not just its address.
    const nativeBaseURI = IS_WINDOW ? Object.getOwnPropertyDescriptor(Node.prototype, "baseURI") : null;
    function resolveBase() {
        if (nativeBaseURI) {
            try {
                const b = decodeProxy(nativeBaseURI.get.call(document));
                if (b) return b;
            } catch {}
        }
        return realBase();
    }

    function isOurs(s) {
        if (s.startsWith("/__depoxy/") || s.startsWith(ORIGIN + "/__depoxy/")) return true;
        return (s.startsWith(PREFIX) || s.startsWith(ORIGIN + PREFIX)) && decodeProxy(s) !== null;
    }

    // any URL the page hands us -> /service/<encoded>
    function toProxy(raw) {
        if (raw === null || raw === undefined) return raw;
        const s = String(raw).trim();
        if (!s || s.startsWith("#") || /^(javascript|data|blob|mailto|tel|about):/i.test(s)) return raw;
        if (isOurs(s)) return raw;
        // A URL on OUR origin under /service/ that isn't a valid proxy URL is a relative URL that was resolved
        // against a proxy URL. Don't wrap it (that would make the gateway fetch US): leave it for the service
        // worker, which knows who asked.
        try {
            const here = new URL(s, ORIGIN + "/");
            if (here.origin === ORIGIN && here.pathname.startsWith(PREFIX)) return raw;
        } catch {}
        let abs;
        try {
            abs = new URL(s, resolveBase());
        } catch {
            return raw;
        }
        if (abs.protocol !== "http:" && abs.protocol !== "https:") return raw;
        return OUT + encodeProxy(abs) + abs.hash;
    }
    // what the page should *see* when it reads a URL property
    const fromProxy = (v) => (v && decodeProxy(v)) || v;

    /* ---- shared helpers ---- */

    // Long values (tokens, ids) are shortened before they go into the panel, so a pasted trace doesn't carry them.
    const mask = (str) => (str.length > 40 || /[A-Za-z0-9_.\-]{24,}/.test(str) ? str.slice(0, 8) + "\u2026(" + str.length + " chars)" : str);
    function summarize(d, limit = 200) {
        try {
            if (typeof d === "string") return JSON.stringify(mask(d)).slice(0, limit);
            if (d === null || typeof d !== "object") return String(d);
            return (JSON.stringify(d, (k, v) => (typeof v === "string" ? mask(v) : v)) || "").slice(0, limit);
        } catch {
            return Object.prototype.toString.call(d);
        }
    }

    // Make our replacements look native to anyone who prints them. Fingerprinting scripts (captcha widgets among them)
    // call fetch.toString() and friends: a patched function that shows our source is a giveaway.
    const nativeLook = new WeakMap(); // our function -> the native function it stands in for
    function disguise(ours, native) {
        if (typeof ours === "function" && typeof native === "function") {
            nativeLook.set(ours, native);
            try {
                Object.defineProperty(ours, "name", { value: native.name, configurable: true });
                Object.defineProperty(ours, "length", { value: native.length, configurable: true });
            } catch {}
        }
        return ours;
    }
    try {
        const nativeToString = Function.prototype.toString;
        const fakeToString = new Proxy(nativeToString, { apply: (target, thisArg, args) => Reflect.apply(target, nativeLook.get(thisArg) || thisArg, args) });
        nativeLook.set(fakeToString, nativeToString);
        Object.defineProperty(Function.prototype, "toString", { value: fakeToString, writable: true, configurable: true });
    } catch {}

    // A one-line record of the network calls that matter when debugging captchas and logins (hCaptcha, auth endpoints, and
    // any failure): method, where, status, and a short masked preview of a small JSON/text reply. This is what tells
    // "the captcha service said no" apart from "the site rejected the token".
    const interesting = (url, status) =>
        status >= 400 || /hcaptcha|recaptcha|captcha|turnstile|challenges\.cloudflare/i.test(url) || /\/(auth|login|register|forgot|verify|mfa)(\/|\?|$)/i.test(url);
    function shortUrl(url) {
        try {
            const u = new URL(url);
            return u.host + u.pathname.replace(/[A-Za-z0-9_\-]{24,}/g, (m) => m.slice(0, 6) + "\u2026") + (u.search ? "?\u2026" : "");
        } catch {
            return String(url).slice(0, 80);
        }
    }
    function netNote(method, url, status, type, readText) {
        try {
            if (!interesting(url, status)) return;
            const line = (extra) => trace("net " + method + " " + shortUrl(url) + " -> " + status + (extra ? "  " + extra : ""));
            if (!readText || !/json|text\/plain/i.test(type || "")) return line("");
            Promise.resolve(readText()).then(
                (t) => {
                    let sum;
                    try {
                        sum = summarize(JSON.parse(t), 300);
                    } catch {
                        sum = JSON.stringify(mask(String(t).slice(0, 120)));
                    }
                    line(sum);
                },
                () => line(""),
            );
        } catch {}
    }

    // Requests that were sent and not (yet) answered. When an app sits on its loading screen, this is usually the culprit.
    const inflight = new Map();
    let inflightId = 0;
    const track = (method, url) => {
        const id = ++inflightId;
        inflight.set(id, { method, url, t: Date.now() });
        return () => inflight.delete(id);
    };

    function hookGetter(proto, prop, fn) {
        const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
        if (!d || !d.get) return;
        Object.defineProperty(proto, prop, {
            configurable: true,
            enumerable: d.enumerable,
            get: disguise(function () {
                return fn(d.get.call(this), this);
            }, d.get),
            set: d.set,
        });
    }

    /* ================================================================ */
    /* 2. location — the fake one that rewritten code talks to           */
    /* ================================================================ */
    // jsrewrite.js turns `location` into `$dp_location`. It reports the REAL url
    // and navigates through the proxy.

    const realLoc = self.location;
    function navigate(target, replace) {
        if (!IS_WINDOW) return; // workers can't navigate
        const dest = toProxy(String(target));
        if (replace) realLoc.replace(dest);
        else realLoc.assign(dest);
    }

    const fakeLocation = {};
    const define = (name, get, set) =>
        Object.defineProperty(fakeLocation, name, { enumerable: true, configurable: true, get, set });
    define("href", realBase, (v) => navigate(v));
    define("origin", () => realUrl().origin);
    for (const part of ["protocol", "host", "hostname", "port", "pathname", "search"]) {
        define(
            part,
            () => realUrl()[part],
            (v) => {
                const u = realUrl();
                u[part] = v;
                navigate(u.href);
            },
        );
    }
    define(
        "hash",
        () => realUrl().hash,
        (v) => {
            if (IS_WINDOW) realLoc.hash = v; // same-document: just change the fragment
        },
    );
    if (IS_WINDOW) {
        // The real origins of the frames above us, nearest first. (Our frames all share one origin, so the browser's own
        // list would be useless; captcha widgets check this to see who embedded them.)
        define("ancestorOrigins", () => {
            const list = [];
            try {
                for (let w = window; w.parent && w.parent !== w; ) {
                    w = w.parent;
                    const rb = w.__depoxy && w.__depoxy.realBase();
                    list.push(rb && /^https?:/.test(rb) ? new URL(rb).origin : "null");
                }
            } catch {}
            list.item = (i) => (i in list ? list[i] : null);
            list.contains = (o) => list.includes(o);
            return list;
        });
    }
    const method = (name, fn) => Object.defineProperty(fakeLocation, name, { value: fn, configurable: true, writable: true });
    method("assign", (u) => navigate(u));
    method("replace", (u) => navigate(u, true));
    method("reload", () => IS_WINDOW && realLoc.reload());
    method("toString", () => realBase());
    method("toJSON", () => realBase());
    try {
        Object.setPrototypeOf(fakeLocation, (self.Location || self.WorkerLocation).prototype); // instanceof / toStringTag
    } catch {}

    // For `x.location`, x can be anything. Windows and documents get the fake;
    // ordinary objects (history.location, props.location...) keep their own property.
    // Inline handlers (onclick="location.href=...") run inside with(element){with(document){...}}, so a bare
    // `$dp_location` is found on the clicked ELEMENT first. DOM nodes never have a real `location`
    // property, so those lookups mean "the global one" too.
    const standsForGlobal = (o) =>
        o === self || (IS_WINDOW && (o === document || o === window || (o instanceof Node && !("location" in o))));
    Object.defineProperty(Object.prototype, "$dp_location", {
        configurable: true,
        enumerable: false,
        get() {
            return standsForGlobal(this) ? fakeLocation : this.location;
        },
        set(v) {
            if (standsForGlobal(this)) fakeLocation.href = v;
            else this.location = v;
        },
    });
    function installLocation(win) {
        Object.defineProperty(win, "$dp_location", {
            configurable: true,
            get: () => fakeLocation,
            set: (v) => {
                fakeLocation.href = v;
            },
        });
    }
    installLocation(self); // bare `location` in rewritten code resolves here

    /* ================================================================ */
    /* 3. eval / new Function                                            */
    /* ================================================================ */
    // Code arriving as a string at runtime can't be rewritten ahead of time. We load the very
    // same rewriter the server/service worker use (static files, nothing sensitive) and run it
    // right here, so the page's code never leaves the browser. Loaded lazily, on first need.
    // (Synchronous XHR is used because eval() itself is synchronous. The service worker can't
    // intercept sync XHR, which is fine for static files.)

    const _open = XMLHttpRequest.prototype.open;
    let rewriter = null;
    function loadRewriter() {
        if (rewriter) return rewriter;
        const get = (path) => {
            const x = new XMLHttpRequest();
            _open.call(x, "GET", ORIGIN + path, false);
            x.send();
            if (x.status !== 200) throw new Error(path + " -> HTTP " + x.status);
            return x.responseText;
        };
        (0, eval)(get("/__depoxy/acorn.js")); // indirect eval: runs in the global scope and defines self.acorn
        (0, eval)(get("/__depoxy/jsrewrite.js")); // captures acorn, defines self.DepoxyJs
        rewriter = self.DepoxyJs;
        delete self.acorn; // keep our machinery out of the page's sight
        delete self.DepoxyJs;
        return rewriter;
    }
    function rewriteCode(code, mode) {
        if (!/\blocation\b|\beval\b|\bpostMessage\b/.test(code)) return code; // nothing to do
        try {
            return loadRewriter().rewriteJs(code, { fnBody: mode === "fn" });
        } catch {
            return code;
        }
    }
    self.$dp_js = (code) => (typeof code === "string" ? rewriteCode(code, "script") : code);
    // postMessage's second argument, as rewritten by jsrewrite.js: a real origin ("https://site.com") can never match our
    // single proxy origin, so it becomes "*". Transfer lists, options without targetOrigin, topic strings: untouched.
    const looksLikeOrigin = (o) => /^[a-z][a-z0-9+.\-]*:\/\//i.test(o);
    self.$dp_po = (o) =>
        typeof o === "string" ? (looksLikeOrigin(o) ? "*" : o)
        : o && typeof o === "object" && !Array.isArray(o) && typeof o.targetOrigin === "string" ? { ...o, targetOrigin: looksLikeOrigin(o.targetOrigin) ? "*" : o.targetOrigin }
        : o;

    try {
        const F = self.Function;
        const rewriteArgs = (args) => {
            const last = args.length - 1;
            if (last < 0 || typeof args[last] !== "string") return args;
            const copy = args.slice();
            copy[last] = rewriteCode(copy[last], "fn");
            return copy;
        };
        const FP = new Proxy(F, {
            construct: (target, args, newTarget) => Reflect.construct(target, rewriteArgs(args), newTarget),
            apply: (target, thisArg, args) => Reflect.apply(target, thisArg, rewriteArgs(args)),
        });
        F.prototype.constructor = FP;
        self.Function = FP;
    } catch {}

    /* ================================================================ */
    /* 4. Network                                                        */
    /* ================================================================ */

    // Request objects and cross-origin leaks are caught by the service worker instead.
    const _fetch = self.fetch;
    self.fetch = disguise(function (input, init) {
        if (typeof input === "string" || input instanceof URL) input = toProxy(input);
        const label = fromProxy(String(input instanceof Request ? input.url : input));
        const method = String((init && init.method) || (input instanceof Request && input.method) || "GET").toUpperCase();
        const p = _fetch.call(this, input, init);
        const done = track(method, label);
        p.then(done, done);
        p.then((r) => {
            const c = r.headers.get("x-depoxy-cookies"); // what document.cookie should now say
            if (c !== null) applyCookies(c);
        }, () => {});
        p.then(
            (r) => {
                if (r.status === 502) report("fetch", label + " -> 502 (gateway could not reach the site)");
                netNote(method, label, r.status, r.headers.get("content-type"), () => ((+r.headers.get("content-length") || 0) <= 20000 ? r.clone().text() : ""));
            },
            (e) => !(e && e.name === "AbortError") && report("fetch", label + " failed: " + e), // aborts are the page's own doing
        );
        return p;
    }, _fetch);

    XMLHttpRequest.prototype.open = disguise(function (method, url, ...rest) {
        const xhrMethod = String(method).toUpperCase();
        const shown = fromProxy(String(toProxy(url))); // the real URL, for the trace
        let done = null;
        this.addEventListener("loadstart", () => (done = track(xhrMethod, shown)));
        this.addEventListener("loadend", () => done && done());
        this.addEventListener("readystatechange", () => {
            if (this.readyState === 4) {
                const c = this.getResponseHeader("x-depoxy-cookies"); // runs before the page's own handlers
                if (c !== null) applyCookies(c);
                netNote(xhrMethod, shown, this.status, this.getResponseHeader("content-type"), () => (this.responseType === "" || this.responseType === "text" ? this.responseText : ""));
            }
        });
        return _open.call(this, method, toProxy(url), ...rest);
    }, _open);

    if (self.navigator && navigator.sendBeacon) {
        const _beacon = navigator.sendBeacon;
        navigator.sendBeacon = disguise(function (url, data) {
            return _beacon.call(this, toProxy(url), data);
        }, _beacon);
    }

    if (self.EventSource) {
        const E = self.EventSource;
        const P = function EventSource(url, init) {
            return new E(toProxy(url), init);
        };
        P.prototype = E.prototype;
        P.CONNECTING = 0;
        P.OPEN = 1;
        P.CLOSED = 2;
        self.EventSource = disguise(P, E);
    }

    /* ---- WebSockets ----
     * In a page: a stand-in WebSocket (DepoxyWebSocket below). When the Wisp transport is active, the real socket is
     * opened by ws-worker.js with libcurl.js: TLS happens in the browser and the traffic reaches the internet through
     * the Wisp relay, so our server can't read the messages. Otherwise, or if libcurl isn't usable, it falls back to
     * the old route: a WebSocket to our server, which tunnels to the real one (server.js, handleUpgrade).
     * In a worker: just the server tunnel. */
    if (self.WebSocket) {
        const NativeWebSocket = self.WebSocket;
        const NativeWorker = self.Worker; // captured before section 5 wraps it
        const tunnelUrl = (real) => ORIGIN.replace(/^http/, "ws") + encodeProxy(real);

        if (!IS_WINDOW) {
            self.WebSocket = new Proxy(NativeWebSocket, {
                construct(target, args, newTarget) {
                    try {
                        const real = new URL(String(args[0]), resolveBase());
                        real.protocol = real.protocol === "https:" || real.protocol === "wss:" ? "wss:" : "ws:";
                        args[0] = tunnelUrl(real);
                    } catch {}
                    return Reflect.construct(target, args, newTarget);
                },
            });
            hookGetter(NativeWebSocket.prototype, "url", (v) => decodeProxy(v.replace(/^ws/, "http")) || v);
        } else {
            // --- ask the service worker (it owns the transport mode and the cookie jar) ---
            const askServiceWorker = (msg, ms) =>
                new Promise((resolve, reject) => {
                    const sw = navigator.serviceWorker && navigator.serviceWorker.controller;
                    if (!sw) return reject(new Error("this page is not controlled by the service worker"));
                    const ch = new MessageChannel();
                    const timer = setTimeout(() => reject(new Error("the service worker did not answer")), ms);
                    ch.port1.onmessage = (e) => {
                        clearTimeout(timer);
                        resolve(e.data);
                    };
                    sw.postMessage(msg, [ch.port2]);
                });

            // --- one lazily-started worker that holds all of this page's real sockets ---
            const bridge = (() => {
                let worker = null;
                let nextId = 1;
                let idleTimer = null;
                const sockets = new Map(); // id -> handlers
                const settle = () => {
                    clearTimeout(idleTimer);
                    // free libcurl's memory once the page has no sockets left
                    if (!sockets.size && worker) idleTimer = setTimeout(() => !sockets.size && worker && (worker.terminate(), (worker = null)), 15000);
                };
                function ensureWorker() {
                    if (worker) return worker;
                    const w = (worker = new NativeWorker(ORIGIN + "/__depoxy/ws-worker.js"));
                    w.onmessage = (e) => {
                        const m = e.data;
                        const h = sockets.get(m.id);
                        if (!h) return;
                        if (m.t === "message") return h.message(m.data);
                        if (m.t === "open") return h.open();
                        sockets.delete(m.id);
                        if (m.t === "unavailable") h.unavailable(m.reason);
                        else if (m.t === "error") h.error(m.code);
                        else if (m.t === "close") h.close(m.code, m.reason, m.clean);
                        settle();
                    };
                    w.onerror = () => {
                        const all = [...sockets.values()];
                        sockets.clear();
                        if (worker === w) worker = null;
                        all.forEach((h) => h.error("the WebSocket worker failed"));
                    };
                    return w;
                }
                return {
                    open(spec, handlers) {
                        clearTimeout(idleTimer);
                        const id = nextId++;
                        sockets.set(id, handlers);
                        ensureWorker().postMessage({ t: "open", id, ...spec });
                        return {
                            send: (data) => worker && worker.postMessage({ t: "send", id, data }, data instanceof Uint8Array ? [data.buffer] : []),
                            close: (code, reason) => {
                                sockets.delete(id);
                                if (worker) worker.postMessage({ t: "close", id, code, reason });
                                settle();
                            },
                        };
                    },
                };
            })();

            const CONNECTING = 0, OPEN = 1, CLOSING = 2, CLOSED = 3;
            const fail = (message, name) => new DOMException(message, name);
            const reportErr = (e) => (self.reportError ? self.reportError(e) : console.error(e));

            class DepoxyWebSocket extends EventTarget {
                #real;
                #protocols;
                #state = CONNECTING;
                #binaryType = "blob";
                #protocol = "";
                #handlers = {};
                #backend = null;
                #chain = Promise.resolve(); // keeps send() order, even when a Blob has to be read first
                #msgCount = 0;

                #log(msg) {
                    const u = this.#real;
                    trace("ws " + msg + "  " + u.host + u.pathname + (u.search ? "?" + mask(u.search.slice(1)).slice(0, 80) : ""));
                }

                constructor(url, protocols) {
                    super();
                    let real;
                    try {
                        real = new URL(String(url), resolveBase());
                    } catch {
                        throw fail("Failed to construct 'WebSocket': The URL '" + url + "' is invalid.", "SyntaxError");
                    }
                    if (real.protocol === "http:") real.protocol = "ws:";
                    else if (real.protocol === "https:") real.protocol = "wss:";
                    if (real.protocol !== "ws:" && real.protocol !== "wss:")
                        throw fail("Failed to construct 'WebSocket': The URL's scheme must be either 'ws' or 'wss'. '" + real.protocol.slice(0, -1) + "' is not allowed.", "SyntaxError");
                    if (real.hash) throw fail("Failed to construct 'WebSocket': The URL contains a fragment identifier ('" + real.hash + "'). Fragment identifiers are not allowed in WebSocket URLs.", "SyntaxError");
                    const list = protocols === undefined ? [] : typeof protocols === "string" ? [protocols] : Array.from(protocols, String);
                    if (new Set(list).size !== list.length) throw fail("Failed to construct 'WebSocket': The subprotocol list contains a duplicate.", "SyntaxError");
                    this.#real = real;
                    this.#protocols = list;
                    this.#start();
                }

                /* ---- choosing the route ---- */
                async #start() {
                    let plan = { use: "tunnel" };
                    try {
                        plan = (await askServiceWorker({ type: "wsPrepare", url: this.#real.href }, 3000)) || plan;
                    } catch {}
                    if (this.#state !== CONNECTING) return; // closed before we even started

                    if (plan.use === "wisp") {
                        this.#log("connecting via Wisp");
                        const headers = { origin: realUrl().origin, "user-agent": plan.userAgent || navigator.userAgent };
                        if (plan.cookie) headers.cookie = plan.cookie;
                        const unavailable = await new Promise((resolve) => {
                            this.#backend = bridge.open(
                                { url: this.#real.href, protocols: this.#protocols, headers },
                                {
                                    unavailable: (why) => resolve(why),
                                    open: () => (resolve(null), this.#opened()),
                                    message: (d) => this.#received(d),
                                    error: (code) => (resolve(null), this.#failed(true, "libcurl error " + code)),
                                    close: (c, r, clean) => (resolve(null), this.#closed(c, r, clean)),
                                },
                            );
                        });
                        if (unavailable === null) return; // the Wisp route took it from here
                        this.#backend = null;
                        report("websocket", "libcurl is not usable in the WebSocket worker, using the server tunnel instead: " + unavailable);
                        if (this.#state !== CONNECTING) return;
                    }
                    this.#connectTunnel();
                }

                #connectTunnel() {
                    this.#log("connecting via the server tunnel");
                    let ws;
                    try {
                        ws = new NativeWebSocket(tunnelUrl(this.#real), this.#protocols);
                    } catch {
                        return this.#failed(true);
                    }
                    ws.binaryType = "arraybuffer";
                    ws.onopen = () => ((this.#protocol = ws.protocol), this.#opened());
                    ws.onmessage = (e) => this.#received(e.data);
                    ws.onerror = () => this.#failed(false); // the native close event follows
                    ws.onclose = (e) => this.#closed(e.code, e.reason, e.wasClean);
                    this.#backend = { send: (d) => ws.send(d), close: (c, r) => ws.close(c, r) };
                }

                /* ---- events from whichever backend is in use ---- */
                #opened() {
                    if (this.#state !== CONNECTING) return;
                    this.#state = OPEN;
                    if (!this.#protocol && this.#protocols.length) this.#protocol = this.#protocols[0]; // best effort
                    this.#log("open");
                    this.#emit(new Event("open"));
                }
                #received(data) {
                    if (this.#state !== OPEN) return;
                    if (++this.#msgCount <= 3) this.#log("message #" + this.#msgCount + " (" + (typeof data === "string" ? "text, " + data.length + " chars" : "binary, " + (data.byteLength !== undefined ? data.byteLength : data.size) + " bytes") + ")");
                    let out = data;
                    if (typeof data !== "string") {
                        const buf = data instanceof ArrayBuffer ? data : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
                        out = this.#binaryType === "arraybuffer" ? buf : new Blob([buf]);
                    }
                    this.#emit(new MessageEvent("message", { data: out, origin: this.#real.origin }));
                }
                #failed(thenClose, why) {
                    if (this.#state === CLOSED) return;
                    this.#log("error" + (why ? " (" + why + ")" : ""));
                    this.#emit(new Event("error"));
                    if (thenClose) this.#closed(1006, "", false);
                }
                #closed(code, reason, clean) {
                    if (this.#state === CLOSED) return;
                    this.#state = CLOSED;
                    this.#backend = null;
                    this.#log("closed, code " + code + (reason ? ' "' + mask(String(reason)) + '"' : "") + ", clean=" + clean + ", " + this.#msgCount + " messages received");
                    this.#emit(new CloseEvent("close", { code, reason, wasClean: clean }));
                }
                #emit(ev) {
                    const h = this.#handlers[ev.type];
                    if (typeof h === "function") {
                        try {
                            h.call(this, ev);
                        } catch (e) {
                            reportErr(e);
                        }
                    }
                    this.dispatchEvent(ev);
                }

                /* ---- the WebSocket API ---- */
                send(data) {
                    if (this.#state === CONNECTING) throw fail("Failed to execute 'send' on 'WebSocket': Still in CONNECTING state.", "InvalidStateError");
                    if (this.#state !== OPEN) return;
                    const toPayload = async (d) =>
                        typeof d === "string" ? d
                        : d instanceof Blob ? new Uint8Array(await d.arrayBuffer())
                        : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength))
                        : d instanceof ArrayBuffer ? new Uint8Array(d.slice(0))
                        : String(d);
                    this.#chain = this.#chain
                        .then(() => toPayload(data))
                        .then((p) => (this.#state === OPEN && this.#backend ? this.#backend.send(p) : undefined))
                        .catch(() => {});
                }
                close(code, reason) {
                    if (code !== undefined && code !== 1000 && !(code >= 3000 && code <= 4999))
                        throw fail("Failed to execute 'close' on 'WebSocket': The code must be either 1000, or between 3000 and 4999. " + code + " is neither.", "InvalidAccessError");
                    if (reason !== undefined && new TextEncoder().encode(String(reason)).length > 123)
                        throw fail("Failed to execute 'close' on 'WebSocket': The message must not be greater than 123 bytes.", "SyntaxError");
                    if (this.#state === CLOSING || this.#state === CLOSED) return;
                    const wasConnecting = this.#state === CONNECTING;
                    this.#state = CLOSING;
                    if (this.#backend) this.#backend.close(code, reason);
                    // like the real thing, the close event arrives asynchronously (and 1006 if we never connected)
                    setTimeout(() => this.#closed(wasConnecting ? 1006 : code === undefined ? 1005 : code, reason === undefined ? "" : String(reason), !wasConnecting), 0);
                }

                get url() { return this.#real.href; }
                get readyState() { return this.#state; }
                get bufferedAmount() { return 0; }
                get extensions() { return ""; }
                get protocol() { return this.#protocol; }
                get binaryType() { return this.#binaryType; }
                set binaryType(v) { if (v === "blob" || v === "arraybuffer") this.#binaryType = v; }
                get onopen() { return this.#handlers.open || null; }
                set onopen(f) { this.#handlers.open = typeof f === "function" ? f : null; }
                get onmessage() { return this.#handlers.message || null; }
                set onmessage(f) { this.#handlers.message = typeof f === "function" ? f : null; }
                get onerror() { return this.#handlers.error || null; }
                set onerror(f) { this.#handlers.error = typeof f === "function" ? f : null; }
                get onclose() { return this.#handlers.close || null; }
                set onclose(f) { this.#handlers.close = typeof f === "function" ? f : null; }
                get [Symbol.toStringTag]() { return "WebSocket"; }
            }
            for (const [name, value] of Object.entries({ CONNECTING, OPEN, CLOSING, CLOSED })) {
                for (const target of [DepoxyWebSocket, DepoxyWebSocket.prototype])
                    Object.defineProperty(target, name, { value, enumerable: true });
            }
            Object.defineProperty(DepoxyWebSocket, "name", { value: "WebSocket" });
            self.WebSocket = disguise(DepoxyWebSocket, NativeWebSocket);
        }
    }

    /* ================================================================ */
    /* 5. Workers                                                        */
    /* ================================================================ */
    // A worker is a fresh JS realm: it has no runtime and no $dp_location. So we never
    // hand the browser the real script URL; we hand it a tiny blob that loads this
    // runtime first, then the (server-rewritten) worker script.

    function workerLoader(code) {
        return URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
    }
    function workerUrl(url, opts) {
        const s = String(url instanceof URL ? url.href : url);
        const isModule = !!(opts && opts.type === "module");
        const runtime = JSON.stringify(ORIGIN + "/__depoxy/inject.js");
        const cfgJs = (base) => "self.__DEPOXY_WORKER__=" + JSON.stringify({ base }) + ";";

        if (/^blob:/i.test(s)) {
            if (isModule) return s; // can't prepend to a module (its imports are hoisted)
            let code;
            try {
                const x = new XMLHttpRequest();
                _open.call(x, "GET", s, false);
                x.send();
                code = x.responseText;
            } catch {
                return s;
            }
            return workerLoader(cfgJs(realBase()) + "importScripts(" + runtime + ");\n" + rewriteCode(code, "script"));
        }
        const abs = new URL(s, resolveBase());
        if (abs.protocol !== "http:" && abs.protocol !== "https:") return s;
        const script = JSON.stringify(ORIGIN + encodeProxy(abs));
        return workerLoader(
            isModule
                ? cfgJs(abs.href) + "await import(" + runtime + ");await import(" + script + ");"
                : cfgJs(abs.href) + "importScripts(" + runtime + "," + script + ");",
        );
    }
    if (self.Worker) {
        self.Worker = new Proxy(self.Worker, {
            construct(target, args, newTarget) {
                const shown = String(args[0]).slice(0, 100);
                try {
                    args = [workerUrl(args[0], args[1]), ...args.slice(1)];
                } catch {}
                const w = Reflect.construct(target, args, newTarget);
                try {
                    w.addEventListener("error", (e) =>
                        report("worker", "a worker started from " + fromProxy(shown) + " failed: " + (e.message || "could not start or load a script") + (e.filename ? " (" + fromProxy(e.filename) + ":" + e.lineno + ")" : "")),
                    );
                } catch {}
                return w;
            },
        });
    }
    if (!IS_WINDOW && typeof self.importScripts === "function") {
        const _importScripts = self.importScripts;
        self.importScripts = function (...urls) {
            return _importScripts.apply(this, urls.map((u) => toProxy(u)));
        };
    }

    // identity: what the page can learn about where it is
    try {
        for (let o = self; o; o = Object.getPrototypeOf(o)) {
            const d = Object.getOwnPropertyDescriptor(o, "origin");
            if (d && d.get) {
                Object.defineProperty(self, "origin", { configurable: true, enumerable: d.enumerable, get: () => realUrl().origin, set: d.set });
                break;
            }
        }
    } catch {}

    if (!IS_WINDOW) {
        self.__depoxy = { toProxy, fromProxy, realBase };
        return; // everything below is page-only
    }

    /* ================================================================ */
    /* 6. Page-only: DOM, history, cookies, identity                     */
    /* ================================================================ */

    const _windowOpen = window.open;
    window.open = disguise(function (url, ...rest) {
        return _windowOpen.call(this, url ? toProxy(url) : url, ...rest);
    }, _windowOpen);

    for (const m of ["pushState", "replaceState"]) {
        const orig = History.prototype[m];
        History.prototype[m] = disguise(function (state, title, url) {
            if (url !== undefined && url !== null && !String(url).startsWith("#")) url = toProxy(url);
            return orig.call(this, state, title, url);
        }, orig);
    }

    // Sites register their own service workers; ours already owns this origin, and theirs would
    // hijack /service/. Refuse, and hide ours from them.
    if (navigator.serviceWorker) {
        const sw = navigator.serviceWorker;
        const stub = (name, value) => Object.defineProperty(sw, name, { configurable: true, value: disguise(value, sw[name]) });
        try {
            stub("register", () => Promise.reject(new DOMException("Service workers are disabled inside Depoxy", "SecurityError")));
            stub("getRegistrations", () => Promise.resolve([]));
            stub("getRegistration", () => Promise.resolve(undefined));
        } catch {}
    }

    // event.origin. All our frames share ONE origin, so the browser reports that as the sender. A real browser reports
    // the sender's real origin, and captcha widgets (hCaptcha...) check it strictly: a message from newassets.hcaptcha.com
    // that claims to come from the page itself gets thrown away. The sender's own runtime knows where it really is.
    hookGetter(self.MessageEvent && MessageEvent.prototype, "origin", (v, ev) => {
        if (v !== ORIGIN) return v; // ports, workers, genuinely foreign senders: leave alone
        try {
            const rb = ev.source && ev.source.__depoxy && ev.source.__depoxy.realBase();
            if (rb && /^https?:/.test(rb)) return new URL(rb).origin;
        } catch {}
        return realUrl().origin;
    });

    // document identity
    hookGetter(Document.prototype, "URL", fromProxy);
    hookGetter(Document.prototype, "documentURI", fromProxy);
    hookGetter(Document.prototype, "referrer", (v) => decodeProxy(v) || (v && v.startsWith(ORIGIN) ? "" : v));
    hookGetter(Document.prototype, "domain", (v, doc) => (doc === document ? realUrl().hostname : v));
    hookGetter(Node.prototype, "baseURI", fromProxy);

    // iframes that never loaded our runtime (about:blank, srcdoc) still need $dp_location
    hookGetter(self.HTMLIFrameElement && HTMLIFrameElement.prototype, "contentWindow", (w) => {
        try {
            if (w && !Object.getOwnPropertyDescriptor(w, "$dp_location")) installLocation(w);
        } catch {}
        return w;
    });

    /* ---- element URLs ---- */

    const URL_ATTRS = new Set(["src", "href", "action", "formaction", "poster", "data"]);
    const _setAttribute = Element.prototype.setAttribute;
    Element.prototype.setAttribute = disguise(function (name, value) {
        const n = String(name).toLowerCase();
        if (URL_ATTRS.has(n) && typeof value === "string" && (n !== "data" || this.localName === "object")) {
            value = toProxy(value);
        }
        return _setAttribute.call(this, name, value);
    }, _setAttribute);

    function hookUrlProp(proto, prop) {
        const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
        if (!d || !d.get || !d.set) return;
        Object.defineProperty(proto, prop, {
            configurable: true,
            enumerable: d.enumerable,
            get: disguise(function () {
                return fromProxy(d.get.call(this));
            }, d.get),
            set: disguise(function (v) {
                d.set.call(this, toProxy(v));
            }, d.set),
        });
    }
    [
        [self.HTMLAnchorElement, "href"],
        [self.HTMLAreaElement, "href"],
        [self.HTMLLinkElement, "href"],
        [self.HTMLImageElement, "src"],
        [self.HTMLScriptElement, "src"],
        [self.HTMLIFrameElement, "src"],
        [self.HTMLEmbedElement, "src"],
        [self.HTMLSourceElement, "src"],
        [self.HTMLTrackElement, "src"],
        [self.HTMLMediaElement, "src"],
        [self.HTMLInputElement, "src"],
        [self.HTMLFormElement, "action"],
        [self.HTMLObjectElement, "data"],
        [self.HTMLVideoElement, "poster"],
    ].forEach(([ctor, prop]) => ctor && hookUrlProp(ctor.prototype, prop));

    // Inline code created at runtime (script.text = "...") never passed through the server.
    for (const [proto, prop] of [
        [self.HTMLScriptElement && HTMLScriptElement.prototype, "text"],
        [Node.prototype, "textContent"],
    ]) {
        const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
        if (!d || !d.set) continue;
        Object.defineProperty(proto, prop, {
            ...d,
            set(v) {
                const isJs = this.localName === "script" && (!this.type || /javascript|ecmascript|module/i.test(this.type));
                d.set.call(this, isJs && typeof v === "string" ? rewriteCode(v, "script") : v);
            },
        });
    }

    /* ---- document.cookie ---- */
    // The real cookie jar lives outside the page (the service worker, or the server in fallback mode).
    // Here we keep a local copy of the non-HttpOnly cookies so reads stay synchronous:
    //   reads:  every proxied response carries an x-depoxy-cookies header with what this page may
    //           see; fetch/XHR above apply it before the page's own code runs.
    //   writes: update the copy right away, then tell the jar. The data rides in the query string so the
    //           service worker can apply it synchronously, ahead of any request the page makes next.

    const jar = new Map();
    const loadJar = (str) => {
        jar.clear();
        (str || "").split(/;\s*/).forEach((p) => {
            const i = p.indexOf("=");
            if (i > 0) jar.set(p.slice(0, i), p.slice(i + 1));
        });
    };
    loadJar(cfg.cookies);
    applyCookies = loadJar;
    const nativeCookie = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
    Object.defineProperty(Document.prototype, "cookie", {
        configurable: true,
        enumerable: true,
        get: disguise(function () {
            return Array.from(jar, ([k, v]) => k + "=" + v).join("; ");
        }, nativeCookie && nativeCookie.get),
        set: disguise(function (str) {
            str = String(str);
            const first = str.split(";")[0];
            const i = first.indexOf("=");
            if (i < 1) return;
            const name = first.slice(0, i).trim();
            const value = first.slice(i + 1).trim();
            const exp = /expires\s*=\s*([^;]+)/i.exec(str);
            const gone = /max-age\s*=\s*(0|-\d+)/i.test(str) || (exp && Date.parse(exp[1]) < Date.now());
            if (gone) jar.delete(name);
            else jar.set(name, value);
            _fetch
                .call(self, ORIGIN + "/__depoxy/cookie?u=" + encodeURIComponent(realBase()) + "&c=" + encodeURIComponent(str), {
                    method: "POST",
                    headers: { "x-depoxy": "1" }, // a custom header: other websites can't make the browser send this
                    keepalive: true,
                })
                .catch(() => {});
        }, nativeCookie && nativeCookie.set),
    });

    /* ================================================================ */
    /* 7. On-page error panel                                            */
    /* ================================================================ */
    // For when DevTools isn't available (school Chromebooks, phones...). A small
    // "⚠ N" pill appears bottom-right when something goes wrong; click it to see
    // the errors and copy them.
    try {
        const errors = [];
        const traceLog = [];
        let panel, pill, text;
        const framed = window.top !== window;
        const frameHost = () => {
            try {
                return new URL(realBase()).host;
            } catch {
                return "?";
            }
        };
        // The top window owns the panel; frames (the captcha iframe...) hand their entries up to it.
        const topApi = () => {
            try {
                const a = window.top.__depoxy;
                return a && a !== self.__depoxy ? a : null;
            } catch {
                return null;
            }
        };

        function build() {
            if (panel || !document.documentElement) return;
            const host = document.createElement("div");
            host.style.cssText = "all:initial;position:fixed;right:8px;bottom:8px;z-index:2147483647;";
            const root = host.attachShadow({ mode: "open" });
            root.innerHTML =
                "<style>*{font:12px/1.4 system-ui,sans-serif;box-sizing:border-box}" +
                "button{background:#333;color:#fff;border:1px solid #555;border-radius:4px;padding:4px 8px;cursor:pointer}" +
                "#pill{background:#b3261e;border-color:#b3261e}" +
                "#panel{width:min(480px,90vw);max-height:50vh;background:#111;color:#eee;border:1px solid #555;border-radius:6px;padding:8px;margin-bottom:6px;display:none}" +
                "#bar{display:flex;gap:6px;margin-bottom:6px}" +
                "pre{margin:0;white-space:pre-wrap;word-break:break-word;overflow:auto;max-height:36vh}</style>" +
                '<div id="panel"><div id="bar"><button id="copy">Copy</button><button id="clear">Clear</button>' +
                '<button id="close">Close</button></div><pre id="text"></pre></div><button id="pill" hidden></button>';
            panel = root.getElementById("panel");
            pill = root.getElementById("pill");
            text = root.getElementById("text");
            pill.onclick = () => (panel.style.display = panel.style.display === "block" ? "none" : "block");
            root.getElementById("close").onclick = () => (panel.style.display = "none");
            root.getElementById("clear").onclick = () => {
                errors.length = 0;
                traceLog.length = 0;
                draw();
            };
            root.getElementById("copy").onclick = () => {
                if (navigator.clipboard) navigator.clipboard.writeText(text.textContent).catch(() => {});
            };
            document.documentElement.appendChild(host);
            draw();
        }
        function draw() {
            if (!panel) return;
            pill.hidden = errors.length === 0;
            pill.textContent = "\u26A0 " + errors.length;
            const now = Date.now();
            const waiting = [...inflight.values()].filter((r) => now - r.t > 8000).sort((a, b) => a.t - b.t);
            text.textContent =
                "[depoxy] page: " + realBase() + "\n\n" + errors.join("\n\n") +
                (waiting.length ? "\n\n-- requests still waiting for a reply (" + waiting.length + ") --\n" + waiting.slice(0, 15).map((r) => Math.round((now - r.t) / 1000) + "s  " + r.method + " " + shortUrl(r.url)).join("\n") : "") +
                (traceLog.length ? "\n\n-- recent cross-frame messages (newest last; long values are shortened) --\n" + traceLog.join("\n") : "");
        }

        report = function (kind, msg) {
            if (framed) {
                const t = topApi();
                if (t && t.report) return t.report("[frame " + frameHost() + "] " + kind, msg);
            }
            if (errors.length >= 50) errors.shift();
            errors.push(kind + ": " + msg);
            if (panel) draw();
            else if (document.documentElement) build();
            else document.addEventListener("DOMContentLoaded", build, { once: true });
        };

        // A request with no reply after 15 seconds is reported on its own, so a page stuck on a loading screen raises the
        // pill by itself. (Only this window's requests; frames report their own errors upward.)
        const warned = new Set();
        setInterval(() => {
            const now = Date.now();
            for (const [id, r] of inflight) {
                if (now - r.t > 15000 && !warned.has(id)) {
                    warned.add(id);
                    report("waiting", Math.round((now - r.t) / 1000) + "s and still no reply: " + r.method + " " + shortUrl(r.url));
                }
            }
            if (panel && panel.style.display === "block") draw(); // keep the "still waiting" ages fresh while the panel is open
        }, 3000);

        // Recent console.error output: apps often log why they are stuck instead of throwing.
        let errBudget = 30, errReset = Date.now();
        const nativeConsoleError = console.error;
        console.error = disguise(function (...args) {
            try {
                if (Date.now() - errReset > 10000) [errReset, errBudget] = [Date.now(), 30];
                if (errBudget-- > 0) trace("console.error " + args.map((a) => (a instanceof Error ? mask(String(a.stack || a).split("\n")[0]) : summarize(a, 120))).join(" ").slice(0, 240));
            } catch {}
            return nativeConsoleError.apply(this, args);
        }, nativeConsoleError);

        // Alt+Shift+D opens the panel even when nothing has gone wrong (handy for the message trace).
        togglePanel = () => {
            build();
            if (!panel) return;
            panel.style.display = panel.style.display === "block" ? "none" : "block";
            draw();
        };
        addEventListener(
            "keydown",
            (e) => {
                if (e.altKey && e.shiftKey && e.code === "KeyD") {
                    const t = framed ? topApi() : self.__depoxy;
                    if (t && t.togglePanel) t.togglePanel();
                }
            },
            true,
        );

        // ---- a short log of postMessage traffic between frames: when a captcha loops, this shows whether the
        //      "I passed" message ever arrived, and from which origin. ----
        let burst = 0, burstStart = 0;
        trace = function (line) {
            if (framed) {
                const t = topApi();
                if (t && t.trace) return t.trace(line);
            }
            if (traceLog.length >= 60) traceLog.shift();
            traceLog.push(line);
            if (panel) draw();
        };
        addEventListener(
            "message",
            (e) => {
                const now = Date.now();
                if (now - burstStart > 1000) [burstStart, burst] = [now, 0];
                if (++burst > 40) return; // chatty pages: don't spend time summarizing everything
                let from = e.origin;
                try {
                    from = new URL(e.origin).host || e.origin;
                } catch {}
                trace("recv " + from + " -> " + frameHost() + "  " + summarize(e.data));
            },
            true,
        );

        // The browser only says "it failed". Ask the proxy for the same file again to learn WHY.
        // For video/audio we mimic what the media pipeline does (a Range request) and read some bytes, to catch
        // a stream that ends before its Content-Length says it should.
        function codecSupport() {
            const v = document.createElement("video");
            const t = (label, type) => label + ": " + (v.canPlayType(type) || "no");
            return [
                t("H.264", 'video/mp4; codecs="avc1.42E01E"'),
                t("HEVC/H.265", 'video/mp4; codecs="hvc1.1.6.L93.B0"'),
                t("AV1", 'video/mp4; codecs="av01.0.05M.08"'),
                t("VP9", 'video/webm; codecs="vp9"'),
            ].join(", ");
        }
        function probe(url, isMedia, mediaError) {
            _fetch
                .call(self, toProxy(url), { headers: { range: isMedia ? "bytes=0-65535" : "bytes=0-0" }, cache: "no-store" })
                .then(async (r) => {
                    const cl = r.headers.get("content-length");
                    const cr = r.headers.get("content-range");
                    let received = 0;
                    try {
                        if (isMedia && r.body) {
                            const reader = r.body.getReader();
                            for (;;) {
                                const { done, value } = await reader.read();
                                if (done) break;
                                received += value.length;
                                if (received >= 65536) {
                                    reader.cancel();
                                    break;
                                }
                            }
                        } else if (r.body) r.body.cancel().catch(() => {});
                    } catch (e) {
                        report("  probe", url + " -> body stream failed after " + received + " bytes: " + e);
                        return;
                    }
                    const short = isMedia && cl && received < Math.min(+cl, 65536);
                    // The proxy delivered the file intact but the browser still couldn't use it: that's the browser's
                    // codec support, not the proxy. Say so, with what this browser claims to support.
                    if (isMedia && mediaError && mediaError.code === 4 && r.status >= 200 && r.status < 300 && !short && /NO_SUPPORTED_STREAMS|Format error|DEMUXER|DECODER/i.test(mediaError.message || ""))
                        report("  hint", "the proxy delivered this file intact, but this browser can't play its codec (it fails the same way without the proxy). This browser says: " + codecSupport());
                    report(
                        "  probe",
                        url + " -> HTTP " + r.status + ", " + (r.headers.get("content-type") || "no content-type") +
                            (r.headers.get("x-content-type-options") ? ", nosniff" : "") +
                            (cr ? ", content-range " + cr : "") + (cl ? ", content-length " + cl : "") +
                            (isMedia ? ", received " + received + " bytes" + (cl && received < Math.min(+cl, 65536) ? "  <-- SHORT: the stream ended before content-length" : "") : ""),
                    );
                }, (e) => report("  probe", url + " -> network error: " + e));
        }

        const MEDIA_ERRORS = { 1: "aborted", 2: "network error", 3: "decode error (bad or corrupt data)", 4: "source not supported (wrong type/codec, or unusable response)" };

        // JS errors, plus resources (img/script/css/video) that failed to load (capture phase: they don't bubble)
        addEventListener(
            "error",
            (e) => {
                const t = e.target;
                if (t && t !== self && (t.src || t.href)) {
                    const url = fromProxy(t.currentSrc || t.src || t.href);
                    const isMedia = t.localName === "video" || t.localName === "audio";
                    const me = isMedia && t.error;
                    report(
                        "load failed",
                        t.localName + " " + url +
                            (me ? " [MediaError " + me.code + " " + (MEDIA_ERRORS[me.code] || "") + (me.message ? ": " + me.message : "") + "; networkState " + t.networkState + ", readyState " + t.readyState + "]" : ""),
                    );
                    if (/^https?:/i.test(url)) probe(url, isMedia, me ? { code: me.code, message: me.message } : null);
                } else report("error", e.message + " (" + fromProxy(e.filename || "") + ":" + e.lineno + ")");
            },
            true,
        );
        addEventListener("unhandledrejection", (e) => report("promise", String((e.reason && e.reason.stack) || e.reason)));
    } catch {}

    self.__depoxy = { toProxy, fromProxy, realBase, report: (k, m) => report(k, m), trace: (l) => trace(l), togglePanel: () => togglePanel() };
    console.log("[depoxy] runtime active for", realBase());
})();
