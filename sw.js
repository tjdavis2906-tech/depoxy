/**
 * Depoxy service worker.
 *
 * Two jobs:
 *
 * 1. THE GATEWAY (new). Requests for /service/<url> are fetched HERE, in the browser, using
 *    libcurl.js: it speaks TLS + HTTP itself and reaches the internet through our Wisp relay
 *    (server.js, /wisp/), which only ever sees encrypted bytes. Responses are then rewritten
 *    (HTML/CSS/JS) by the same code the server uses, cookies live in IndexedDB.
 *    If libcurl can't load, we fall back to the old server-side gateway automatically.
 *
 * 2. THE SAFETY NET. URLs that escape rewriting (cross-origin, root-relative, relative leaks) are
 *    resolved against whoever asked for them (the referrer / requesting page) and routed through
 *    the gateway. No global "current site" state.
 */
"use strict";

// Shared with the server. Must be loaded at the top level (importScripts isn't allowed later).
importScripts("/__depoxy/acorn.js", "/__depoxy/rewrite.js", "/__depoxy/jsrewrite.js", "/__depoxy/cookiejar.js", "/__depoxy/libcurl-loader.js");
const { rewriteHtml, rewriteCss, proxyUrl, encodeProxyUrl, decodeProxyUrl: decodeProxyHref } = self.DepoxyRewrite;
const { rewriteJs } = self.DepoxyJs;
const Cookies = self.DepoxyCookies;

const PREFIX = "/service/";
const ORIGIN = self.location.origin;

/* ================================================================== */
/* libcurl.js: loaded on demand, from the first source that works      */
/* ================================================================== */
// The loading logic lives in libcurl-loader.js (shared with ws-worker.js).

const LC = self.DepoxyLibcurl;
const errText = (e) => String((e && e.message) || e);
const ensureLibcurl = () => LC.load(ORIGIN);

/* ================================================================== */
/* Persistent state (IndexedDB): transport mode + cookie jar           */
/* ================================================================== */

const dbPromise = new Promise((resolve, reject) => {
    const open = indexedDB.open("depoxy", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("kv");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
});
const idb = {
    async get(key) {
        const db = await dbPromise;
        return new Promise((resolve, reject) => {
            const q = db.transaction("kv").objectStore("kv").get(key);
            q.onsuccess = () => resolve(q.result);
            q.onerror = () => reject(q.error);
        });
    },
    async set(key, value) {
        const db = await dbPromise;
        return new Promise((resolve, reject) => {
            const tx = db.transaction("kv", "readwrite");
            tx.objectStore("kv").put(value, key);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        });
    },
};

let mode = "auto"; // "auto" (wisp if libcurl loaded) | "wisp" | "server"
let mediaViaServer = false; // send <video>/<audio> requests through the server gateway even in Wisp mode
let cookieJar = [];
const stateReady = Promise.all([
    idb.get("mode").then((m) => m && (mode = m)),
    idb.get("mediaViaServer").then((v) => (mediaViaServer = !!v)),
    idb.get("cookies").then((j) => Array.isArray(j) && (cookieJar = j)),
]).catch(() => {});
let autoFallbackReason = null; // set when "auto" gave up on libcurl at runtime

const activeTransport = () => (mode === "server" || (mode === "auto" && autoFallbackReason) ? "server" : "wisp");
const saveJar = () => idb.set("cookies", cookieJar).catch(() => {});

/* ================================================================== */
/* The Wisp gateway                                                    */
/* ================================================================== */

const DROP_REQUEST_HEADERS = new Set([
    "host", "cookie", "referer", "origin", "accept-encoding", "content-length",
    "connection", "keep-alive", "transfer-encoding", "upgrade", "te", "proxy-connection",
]);
const DROP_RESPONSE_HEADERS = new Set([
    "content-security-policy", "content-security-policy-report-only", "x-frame-options", "strict-transport-security",
    "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
    "report-to", "nel", "clear-site-data", "set-cookie", "set-cookie2",
    "connection", "keep-alive", "transfer-encoding", "upgrade", // hop-by-hop
]);
const NO_BODY = new Set([101, 204, 205, 304]);

const plainResponse = (status, text) =>
    new Response(text, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });

// the real URL behind a /service/ URL, only if it is ours
function decodeHere(href) {
    try {
        const u = new URL(href, ORIGIN);
        return u.origin === ORIGIN ? decodeProxyHref(u.pathname + u.search) : null;
    } catch {
        return null;
    }
}

function upstreamHeaders(req, target) {
    const h = {};
    for (const [k, v] of req.headers) if (!DROP_REQUEST_HEADERS.has(k)) h[k] = v;
    h["user-agent"] = self.navigator.userAgent;
    h["accept-language"] = h["accept-language"] || (self.navigator.languages || [self.navigator.language || "en-US"]).join(",");
    h.accept = h.accept || "*/*";

    // The page's Referer points at us; translate it back to the real site.
    const ref = req.referrer && decodeHere(req.referrer);
    if (ref) h.referer = ref;
    const refOrigin = ref ? new URL(ref).origin : target.origin;
    const unsafe = req.method !== "GET" && req.method !== "HEAD";
    if (unsafe || (req.mode === "cors" && refOrigin !== target.origin)) h.origin = refOrigin;

    const cookie = Cookies.header(cookieJar, target);
    if (cookie) h.cookie = cookie;
    return h;
}

function decodeText(bytes, contentType) {
    const m = /charset\s*=\s*["']?([^\s;"']+)/i.exec(contentType);
    let label = m && m[1];
    if (!label) {
        const sniff = /<meta[^>]+charset\s*=\s*["']?([\w-]+)/i.exec(new TextDecoder("latin1").decode(bytes.subarray(0, 2048)));
        label = sniff ? sniff[1] : "utf-8";
    }
    try {
        return new TextDecoder(label).decode(bytes);
    } catch {
        return new TextDecoder().decode(bytes);
    }
}

// libcurl.js decodes gzip/brotli for us. If a body is *still* gzip (magic bytes), undo it so rewriting sees text.
async function plainBytes(r) {
    let bytes = new Uint8Array(await r.arrayBuffer());
    const enc = (r.headers.get("content-encoding") || "").toLowerCase();
    if ((enc === "gzip" || enc === "x-gzip") && bytes[0] === 0x1f && bytes[1] === 0x8b) {
        bytes = new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
    }
    return bytes;
}

async function gateway(req, targetHref) {
    await stateReady;
    const target = new URL(targetHref);
    if (target.protocol !== "http:" && target.protocol !== "https:") return plainResponse(400, "Depoxy: unsupported protocol " + target.protocol);
    if (target.origin === ORIGIN) return plainResponse(400, "Depoxy: refusing to proxy my own address (" + target.pathname + ")"); // never fetch ourselves

    const headers = upstreamHeaders(req, target);
    let body;
    if (req.method !== "GET" && req.method !== "HEAD") {
        const buf = await req.arrayBuffer();
        if (buf.byteLength) body = buf;
    }

    let r;
    try {
        r = await self.libcurl.fetch(target.href, { method: req.method, headers, body, redirect: "manual" });
    } catch (e) {
        return plainResponse(502, "Depoxy: could not reach " + target.host + " (" + ((e && e.message) || e) + ")");
    }
    const base = new URL(r.redirected && r.url ? r.url : target.href);

    // Sort response headers: cookies go to the jar, the rest are filtered.
    const out = new Headers();
    const setCookies = [];
    for (const [k0, v] of r.raw_headers || [...r.headers]) {
        const k = k0.toLowerCase();
        if (k === "set-cookie") setCookies.push(v);
        else if (!DROP_RESPONSE_HEADERS.has(k)) {
            try {
                out.append(k, v);
            } catch {}
        }
    }
    if (setCookies.length) {
        cookieJar = Cookies.store(cookieJar, target, setCookies);
        saveJar();
    }
    if (out.has("location")) out.set("location", proxyUrl(out.get("location"), base.href));
    out.set("referrer-policy", "same-origin"); // every request is same-origin to us, so the full proxy URL is safe to send
    // Tell the page which cookies document.cookie should now show (it applies this before its own code runs).
    const pageUrl = req.referrer && decodeHere(req.referrer);
    if (pageUrl) out.set("x-depoxy-cookies", Cookies.visible(cookieJar, new URL(pageUrl)));

    const type = (out.get("content-type") || "").toLowerCase();
    const isHtml = /^(text\/html|application\/xhtml\+xml)/.test(type);
    const isCss = /^text\/css/.test(type);
    const isJs = /^(text|application)\/(x-)?(java|ecma)script/.test(type);
    const init = { status: r.status, statusText: r.statusText || "", headers: out };

    if (!(isHtml || isCss || isJs) || req.method === "HEAD" || NO_BODY.has(r.status)) {
        // Not rewritten: stream it straight through (video, images, JSON...).
        if (out.has("content-encoding")) {
            out.delete("content-encoding"); // libcurl already decoded the body
            out.delete("content-length");
        }
        return new Response(req.method === "HEAD" || NO_BODY.has(r.status) ? null : r.body, init);
    }

    let text = decodeText(await plainBytes(r), type);
    if (isHtml) {
        const cfg = JSON.stringify({ cookies: Cookies.visible(cookieJar, target) }).replace(/</g, "\\u003c");
        const injection = `<script>self.__DEPOXY__=${cfg}</script><script src="/__depoxy/inject.js"></script>`;
        text = rewriteHtml(text, base.href, injection, rewriteJs);
        out.set("content-type", "text/html; charset=utf-8");
    } else if (isCss) {
        text = rewriteCss(text, base.href);
        out.set("content-type", "text/css; charset=utf-8");
    } else {
        text = rewriteJs(text, { module: /\.mjs$/.test(base.pathname) });
        out.set("content-type", "application/javascript; charset=utf-8");
    }
    for (const h of ["content-encoding", "content-length", "etag", "last-modified"]) out.delete(h);
    out.set("cache-control", "no-cache"); // a newer rewriter must never be shadowed by an older cached copy
    return new Response(text, init);
}

/* ================================================================== */
/* Routing                                                             */
/* ================================================================== */

// Old behaviour: let the server's own gateway do the fetching.
function viaServer(req, targetHref) {
    const init = { method: req.method, headers: req.headers, credentials: "same-origin", redirect: "follow" };
    const send = (body) => fetch(encodeProxyUrl(targetHref), body ? { ...init, body } : init);
    return req.method === "GET" || req.method === "HEAD" ? send() : req.arrayBuffer().then(send);
}

// Fetch `targetHref` on behalf of `req`, using whichever transport is active.
// `native` = req itself already targets /service/<url>, so the server can answer it as-is (this matters for
// navigations: a redirected response may not be handed back for a navigation, the browser must follow it itself).
async function proxyRequest(req, targetHref, native = false) {
    await stateReady;
    const viaServerGateway = () => (native ? fetch(req) : viaServer(req, targetHref));
    // Long-lived video/audio streams are the hardest thing to push through a WebAssembly TLS stack, so they can
    // optionally take the server route while everything else stays on Wisp. (req.destination is "video"/"audio"
    // for requests made by media elements.)
    const isMedia = req.destination === "video" || req.destination === "audio";
    if (mediaViaServer && isMedia && activeTransport() === "wisp") return viaServerGateway();
    // A signed-out browser can't use the Wisp relay (the server refuses its WebSocket), which would surface as a
    // confusing "could not reach" page. For page loads, check first and show the sign-in page instead.
    if (req.mode === "navigate" && activeTransport() === "wisp") {
        try {
            const a = await fetch("/__depoxy/auth-status", { cache: "no-store" });
            if (a.status === 401) return fetch("/__depoxy/home", { headers: { accept: "text/html" }, cache: "no-store" });
        } catch {}
    }
    if (activeTransport() === "wisp") {
        try {
            await ensureLibcurl();
        } catch (e) {
            if (mode === "wisp") return plainResponse(502, "Depoxy: the Wisp transport is not available: " + e.message);
            autoFallbackReason = errText(e); // auto mode: fall back to the server gateway
        }
    }
    if (activeTransport() === "server") return viaServerGateway();
    return gateway(req, targetHref);
}

// What the page meant by a URL that escaped rewriting: ask whoever requested it.
async function baseFor(event) {
    // Referrer first: for a url() inside a stylesheet it's the stylesheet, which is the right base.
    const fromReferrer = event.request.referrer && decodeHere(event.request.referrer);
    if (fromReferrer) return fromReferrer;
    if (event.clientId) {
        const client = await self.clients.get(event.clientId);
        if (client) return decodeHere(client.url);
    }
    return null;
}

async function handleLeak(event, url) {
    const req = event.request;
    let relative;
    if (url.pathname.startsWith(PREFIX)) {
        const rest = url.pathname.slice(PREFIX.length);
        try {
            relative = decodeURIComponent(rest);
        } catch {
            relative = rest;
        }
    } else relative = url.pathname;
    relative += url.search;

    const base = await baseFor(event);
    if (!base) return fetch(req); // not from a proxied page (e.g. the launcher): behave normally

    let target;
    try {
        target = new URL(relative, base).href;
    } catch {
        return fetch(req);
    }
    if (req.mode === "navigate") {
        // Redirect so the address bar shows a proper, reloadable /service/ URL.
        return Response.redirect(new URL(encodeProxyUrl(target), ORIGIN).href, 302);
    }
    return proxyRequest(req, target);
}

// document.cookie writes from the client runtime. Applied synchronously inside the fetch event, so the new cookie
// is in the jar before the page's next request is handled. (POST + custom header: other websites can't forge it.)
function handleCookieWrite(event, url) {
    const req = event.request;
    if (req.method !== "POST" || req.headers.get("x-depoxy") !== "1" || activeTransport() !== "wisp") return false; // not ours: the server handles it
    try {
        cookieJar = Cookies.store(cookieJar, new URL(url.searchParams.get("u")), [String(url.searchParams.get("c"))], true);
        saveJar();
        event.respondWith(new Response(null, { status: 204 }));
    } catch {
        event.respondWith(plainResponse(400, "bad cookie request"));
    }
    return true;
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
    const req = event.request;
    const url = new URL(req.url);

    // 1. Cross-origin request from a proxied page: send it through the gateway.
    if (url.origin !== ORIGIN) {
        if (url.protocol === "http:" || url.protocol === "https:") event.respondWith(proxyRequest(req, req.url));
        return;
    }

    // 2. Our own assets and runtime calls.
    if (url.pathname === "/__depoxy/cookie") {
        handleCookieWrite(event, url);
        return;
    }
    if (url.pathname === "/sw.js" || url.pathname.startsWith("/__depoxy/") || url.pathname.startsWith("/wisp")) return;

    // 3. Well-formed /service/<url>: ours to fetch.
    const real = decodeHere(req.url);
    if (real) {
        if (/^wss?:/i.test(real)) return; // WebSocket tunnels are handled by the server
        event.respondWith(proxyRequest(req, real, true));
        return;
    }

    // 4. Same-origin leaks.
    event.respondWith(handleLeak(event, url));
});

/* ================================================================== */
/* Launcher status / diagnostics (the launcher page has no DevTools)   */
/* ================================================================== */

function status() {
    return {
        mode,
        active: activeTransport(),
        libcurl: LC.source ? LC.source.label : null,
        attempts: LC.attempts.slice(),
        fallbackReason: autoFallbackReason,
        mediaViaServer,
    };
}

async function selfTest() {
    const t0 = Date.now();
    try {
        await ensureLibcurl();
        const t1 = Date.now();
        const r = await self.libcurl.fetch("https://example.com/", { method: "GET" });
        const bytes = new Uint8Array(await r.arrayBuffer());
        return {
            ok: true,
            status: r.status,
            loadMs: t1 - t0,
            fetchMs: Date.now() - t1,
            contentEncoding: r.headers.get("content-encoding") || "none",
            stillGzip: bytes[0] === 0x1f && bytes[1] === 0x8b,
            bytes: bytes.length,
            preview: new TextDecoder().decode(bytes.subarray(0, 24)),
        };
    } catch (e) {
        return { ok: false, error: errText(e) };
    }
}

// A page is about to open a WebSocket. Tell it which route to take, and give it what the handshake needs from the
// cookie jar (which lives here). "wisp" = open the real socket from the page's WebSocket worker (TLS in the browser);
// "tunnel" = the old route through the server.
async function wsPrepare(wsUrl) {
    let use = "tunnel";
    if (activeTransport() === "wisp") {
        try {
            await ensureLibcurl();
            use = "wisp";
        } catch (e) {
            if (mode === "auto") autoFallbackReason = errText(e);
        }
    }
    let cookie = "";
    try {
        cookie = Cookies.header(cookieJar, new URL(wsUrl.replace(/^ws/i, "http")));
    } catch {}
    return { use, cookie, userAgent: self.navigator.userAgent };
}

self.addEventListener("message", (event) => {
    const d = event.data || {};
    const port = event.ports && event.ports[0];
    event.waitUntil(
        (async () => {
            await stateReady;
            if (d.type === "setMode") {
                mode = ["auto", "wisp", "server"].includes(d.mode) ? d.mode : "auto";
                autoFallbackReason = null;
                await idb.set("mode", mode).catch(() => {});
            }
            if (d.type === "setMedia") {
                mediaViaServer = !!d.value;
                await idb.set("mediaViaServer", mediaViaServer).catch(() => {});
            }
            if (d.type === "preload") {
                // Used by the launcher: try to load libcurl now so the status shown is the real one.
                await ensureLibcurl().catch((e) => {
                    if (mode === "auto") autoFallbackReason = errText(e);
                });
            }
            let reply;
            if (d.type === "test") reply = await selfTest();
            else if (d.type === "wsPrepare") reply = await wsPrepare(d.url);
            else reply = status();
            if (port) port.postMessage(reply);
        })(),
    );
});
