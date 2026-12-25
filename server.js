"use strict";
/**
 * Depoxy server
 *
 *   /                      the launcher UI
 *   /sw.js                 service worker (catches URLs that escape rewriting)
 *   /__depoxy/inject.js    client runtime injected into every proxied page
 *   /__depoxy/cookie       document.cookie writes from the client runtime
 *   WebSocket upgrades     /service/<encoded ws(s):// url> is tunnelled to the real server
 *   /wisp/                 Wisp relay: the browser (libcurl.js) opens TCP streams through here and does
 *                          TLS itself, so this server only ever sees encrypted bytes
 *   /__depoxy/*.js         shared modules the service worker loads (rewriters, cookie jar, acorn, libcurl)
 *   /service/<encoded url> the gateway: fetch target, rewrite, respond
 */

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const dns = require("dns");
const net = require("net");
const crypto = require("crypto");
const { rewriteHtml, rewriteCss, proxyUrl, decodeProxyUrl, SERVICE_PREFIX } = require("./rewrite");
const { rewriteJs } = require("./jsrewrite");
const Cookies = require("./cookiejar");

// Settings can also live in a .env file next to server.js, one NAME=value per line.
// Real environment variables (such as Replit Secrets) take priority over the file.
function loadDotEnv(file) {
    let text;
    try {
        text = fs.readFileSync(file, "utf8");
    } catch {
        return; // no .env file: nothing to do
    }
    for (const line of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
        const m = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$/.exec(line);
        if (!m || process.env[m[1]]) continue; // comment, blank line, or already set
        const quoted = /^(["'])(.*)\1\s*(?:#.*)?$/.exec(m[2]);
        process.env[m[1]] = quoted ? quoted[2] : m[2].replace(/\s+#.*$/, "");
    }
}
loadDotEnv(path.join(__dirname, ".env"));

const PORT = process.env.PORT || 8080;
// Set DEPOXY_ALLOW_PRIVATE=1 only for local testing. Without the block, anyone
// who finds your proxy could use it to reach localhost / internal services.
const ALLOW_PRIVATE = process.env.DEPOXY_ALLOW_PRIVATE === "1";
const DEBUG = process.env.DEPOXY_DEBUG === "1";
// The Wisp relay is a raw TCP tunnel, so only let it reach ordinary web ports.
const WISP_PORTS = new Set((process.env.DEPOXY_WISP_PORTS || "80,443,8080,8443").split(",").map(Number));

/* ================================================================== */
/* 0. Access gate                                                      */
/*    Without this, anyone who finds your URL can browse through your   */
/*    server and use your Wisp relay. Set DEPOXY_PASSWORD (in Replit    */
/*    Secrets or a .env file). If you don't, a random password is generated at every   */
/*    start and printed to the console. DEPOXY_OPEN=1 turns the gate    */
/*    off (only do that on your own machine).                           */
/* ================================================================== */

const GATE = process.env.DEPOXY_OPEN !== "1";
let PASSWORD = process.env.DEPOXY_PASSWORD || "";
const PASSWORD_GENERATED = GATE && !PASSWORD;
if (PASSWORD_GENERATED) PASSWORD = crypto.randomBytes(9).toString("base64url");

// Login cookies are signed with a key derived from the password, so changing the password logs everyone out.
const AUTH_KEY = crypto.createHash("sha256").update("depoxy-auth:" + PASSWORD + ":" + (process.env.DEPOXY_SECRET || "")).digest();
const AUTH_COOKIE = "depoxy_auth";
const AUTH_TTL_MS = 14 * 24 * 3600 * 1000;

const sign = (text) => crypto.createHmac("sha256", AUTH_KEY).update(text).digest("base64url");
const makeToken = () => {
    const exp = String(Date.now() + AUTH_TTL_MS);
    return exp + "." + sign(exp);
};
function safeEqual(a, b) {
    const ha = crypto.createHash("sha256").update(String(a)).digest();
    const hb = crypto.createHash("sha256").update(String(b)).digest();
    return crypto.timingSafeEqual(ha, hb); // constant time, and equal-length by construction
}
function isAuthed(req) {
    if (!GATE) return true;
    const m = new RegExp("(?:^|;\\s*)" + AUTH_COOKIE + "=([^;]+)").exec(req.headers.cookie || "");
    if (!m) return false;
    const [exp, mac] = m[1].split(".");
    if (!exp || !mac || !(Number(exp) > Date.now())) return false;
    const want = sign(exp);
    return mac.length === want.length && crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(want));
}

const isHttps = (req) => !!req.socket.encrypted || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
const authCookie = (req, value, maxAgeSec) =>
    `${AUTH_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${isHttps(req) ? "; Secure" : ""}`;

// Slow down password guessing: 8 wrong tries per 10 minutes per address.
const attempts = new Map(); // ip -> { n, since }
const clientIp = (req) => String(req.headers["x-forwarded-for"] || "").split(",").pop().trim() || req.socket.remoteAddress || "?";
setInterval(() => {
    for (const [ip, a] of attempts) if (Date.now() - a.since > 10 * 60 * 1000) attempts.delete(ip);
}, 60 * 1000).unref();

function loginPage(note = "") {
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Depoxy: sign in</title><style>
body{background:#111;color:#fff;font-family:sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;margin:0;gap:12px}
form{display:flex;gap:5px}input{padding:10px;width:260px;max-width:60vw;border:1px solid #333;background:#222;color:#fff;border-radius:4px}
button{padding:10px 20px;border:none;background:#444;color:#fff;border-radius:4px;cursor:pointer}button:hover{background:#555}
#msg{font-size:13px;color:#e88;min-height:1em}small{color:#888;max-width:90vw;text-align:center;font-size:12px}
</style></head><body>
<form id="f"><input id="pw" type="password" placeholder="Password" autocomplete="current-password" autofocus><button>Sign in</button></form>
<div id="msg">${note}</div>
<small>${PASSWORD_GENERATED ? "No DEPOXY_PASSWORD is set, so a temporary one was generated: look in the server console. Set DEPOXY_PASSWORD in Replit Secrets or a .env file to choose your own." : "This proxy is private."}</small>
<script>
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault(); const msg = document.getElementById("msg"); msg.textContent = "";
  try {
    const r = await fetch("/__depoxy/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ password: document.getElementById("pw").value }) });
    if (r.ok) location.reload();
    else msg.textContent = r.status === 429 ? "Too many attempts. Wait a few minutes." : "Wrong password.";
  } catch { msg.textContent = "Could not reach the server."; }
});
</script></body></html>`;
}

// Anything an unauthenticated browser asks for: a page gets the sign-in form, everything else a plain 401.
function denyHttp(req, res) {
    const wantsPage = (req.method === "GET" || req.method === "HEAD") && String(req.headers.accept || "").includes("text/html");
    res.writeHead(401, {
        "Content-Type": wantsPage ? "text/html; charset=utf-8" : "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
    });
    res.end(req.method === "HEAD" ? undefined : wantsPage ? loginPage() : "Depoxy: sign in required");
}

function handleLogin(req, res) {
    const ip = clientIp(req);
    const a = attempts.get(ip) || { n: 0, since: Date.now() };
    if (a.n >= 8 && Date.now() - a.since < 10 * 60 * 1000) {
        res.writeHead(429, { "Retry-After": "600", "Cache-Control": "no-store" });
        return res.end("Too many attempts");
    }
    let body = "";
    req.on("data", (c) => {
        body += c;
        if (body.length > 4096) req.destroy();
    });
    req.on("end", () => {
        let supplied = "";
        try {
            supplied = String(JSON.parse(body).password || "");
        } catch {}
        if (safeEqual(supplied, PASSWORD)) {
            attempts.delete(ip);
            res.writeHead(204, { "Set-Cookie": authCookie(req, makeToken(), AUTH_TTL_MS / 1000), "Cache-Control": "no-store" });
            return res.end();
        }
        attempts.set(ip, { n: a.n + 1, since: a.n ? a.since : Date.now() });
        setTimeout(() => {
            res.writeHead(401, { "Cache-Control": "no-store" });
            res.end("Wrong password");
        }, 400); // a small fixed delay on every failure
    });
}

function handleLogout(req, res) {
    res.writeHead(204, { "Set-Cookie": authCookie(req, "", 0), "Cache-Control": "no-store" });
    res.end();
}

/* ================================================================== */
/* 1. Static files                                                     */
/* ================================================================== */

const HTML = "text/html; charset=utf-8";
const JS = "application/javascript; charset=utf-8";
const STATIC = {
    "/": ["index.html", HTML],
    "/index.html": ["index.html", HTML],
    "/__depoxy/home": ["index.html", HTML], // always the launcher, even when "/" would mean a proxied site's root
    "/sw.js": ["sw.js", JS, { "Service-Worker-Allowed": "/" }],
    "/favicon.png": ["favicon.png", "image/png"],
    "/__depoxy/inject.js": ["inject.js", JS],
    // shared with the service worker (importScripts)
    "/__depoxy/rewrite.js": ["rewrite.js", JS],
    "/__depoxy/jsrewrite.js": ["jsrewrite.js", JS],
    "/__depoxy/cookiejar.js": ["cookiejar.js", JS],
    "/__depoxy/acorn.js": ["vendor/acorn.js", JS],
    "/__depoxy/libcurl-loader.js": ["libcurl-loader.js", JS],
    "/__depoxy/ws-worker.js": ["ws-worker.js", JS],
    // libcurl.js: hosted by us if present (npm install libcurl.js), otherwise the service worker falls back to a CDN
    "/__depoxy/libcurl.js": [["vendor/libcurl.js", "node_modules/libcurl.js/libcurl.js", "node_modules/libcurl.js/dist/libcurl.js", "node_modules/libcurl.js/out/libcurl.js"], JS],
    "/__depoxy/libcurl.wasm": [["vendor/libcurl.wasm", "node_modules/libcurl.js/libcurl.wasm", "node_modules/libcurl.js/dist/libcurl.wasm", "node_modules/libcurl.js/out/libcurl.wasm"], "application/wasm"],
};

function plain(res, status, text) {
    if (res.headersSent) return res.end();
    res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8" });
    res.end(text);
}

function sendStatic(res, [file, type, extra]) {
    const candidates = (Array.isArray(file) ? file : [file]).map((f) => path.join(__dirname, f));
    const tryNext = (i) => {
        if (i >= candidates.length) return plain(res, 404, "Not found");
        fs.readFile(candidates[i], (err, data) => {
            if (err) return tryNext(i + 1);
            res.writeHead(200, { "Content-Type": type, "Cache-Control": "no-cache", ...extra });
            res.end(data);
        });
    };
    tryNext(0);
}

/* ================================================================== */
/* 2. Sessions + cookie jar                                            */
/*    All proxied sites share ONE origin (ours), so the browser's own  */
/*    cookie store can't hold them. We keep a per-visitor jar here.    */
/* ================================================================== */

const sessions = new Map(); // sid -> { cookies: [], seen: ms }

function getSession(req, res) {
    const m = /(?:^|;\s*)depoxy_sid=([a-f0-9]{32})/.exec(req.headers.cookie || "");
    let sid = m && m[1];
    if (!sid || !sessions.has(sid)) {
        sid = crypto.randomBytes(16).toString("hex");
        sessions.set(sid, { cookies: [], seen: Date.now() });
        res.setHeader("Set-Cookie", `depoxy_sid=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`);
    }
    const s = sessions.get(sid);
    s.seen = Date.now();
    return s;
}
setInterval(() => {
    const cutoff = Date.now() - 24 * 3600 * 1000;
    for (const [sid, s] of sessions) if (s.seen < cutoff) sessions.delete(sid);
}, 3600 * 1000).unref();

const storeCookies = (session, target, lines, fromScript = false) => {
    session.cookies = Cookies.store(session.cookies, target, lines, fromScript);
};
const cookieHeader = (session, target) => Cookies.header(session.cookies, target);
const visibleCookies = (session, target) => Cookies.visible(session.cookies, target);

// document.cookie writes from the client runtime. POST + a custom header, so other websites can't forge it.
function handleCookiePost(req, res) {
    if (req.headers["x-depoxy"] !== "1") return plain(res, 403, "forbidden");
    try {
        const q = new URL(req.url, "http://x").searchParams;
        storeCookies(getSession(req, res), new URL(q.get("u")), [String(q.get("c"))], true);
        res.writeHead(204);
        res.end();
    } catch {
        plain(res, 400, "bad cookie request");
    }
}

/* ================================================================== */
/* 3. SSRF guard                                                       */
/* ================================================================== */

function isPrivateIp(ip) {
    if (net.isIPv4(ip)) {
        const [a, b] = ip.split(".").map(Number);
        return (
            a === 0 || a === 10 || a === 127 || a >= 224 ||
            (a === 169 && b === 254) ||
            (a === 172 && b >= 16 && b <= 31) ||
            (a === 192 && b === 168) ||
            (a === 100 && b >= 64 && b <= 127)
        );
    }
    if (net.isIPv6(ip)) {
        const l = ip.toLowerCase();
        if (l === "::1" || l === "::") return true;
        const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(l);
        if (mapped) return isPrivateIp(mapped[1]);
        return /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
    }
    return true;
}

// Used as the `lookup` option of http(s).request, so the address we *check*
// is the address we *connect to* (no DNS-rebinding window).
function safeLookup(hostname, options, cb) {
    dns.lookup(hostname, options, (err, address, family) => {
        if (err) return cb(err);
        const list = Array.isArray(address) ? address : [{ address, family }];
        if (!ALLOW_PRIVATE && list.some((a) => isPrivateIp(a.address))) return cb(new Error("blocked private address"));
        cb(null, address, family);
    });
}

/* ================================================================== */
/* 4. The gateway                                                      */
/* ================================================================== */

const DROP_REQUEST_HEADERS = new Set([
    "host", "cookie", "referer", "origin", "accept-encoding",
    "connection", "keep-alive", "transfer-encoding", "upgrade", "te", "proxy-connection",
]);
const DROP_RESPONSE_HEADERS = [
    "content-security-policy", "content-security-policy-report-only",
    "x-frame-options", "strict-transport-security",
    "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
    "report-to", "nel", "clear-site-data", // clear-site-data would wipe *our* origin's storage
    "set-cookie", // replaced by the jar
];

function buildRequestHeaders(req, target, session) {
    const h = {};
    for (const [k, v] of Object.entries(req.headers)) if (!DROP_REQUEST_HEADERS.has(k)) h[k] = v;
    h.host = target.host;
    h["accept-encoding"] = "gzip, deflate, br";

    // The browser's Referer/Origin point at *us*. Translate them back to the real site.
    const realReferer = req.headers.referer ? decodeProxyUrl(req.headers.referer) : null;
    if (realReferer) h.referer = realReferer;
    if (req.headers.origin) h.origin = realReferer ? new URL(realReferer).origin : target.origin;

    const cookies = cookieHeader(session, target);
    if (cookies) h.cookie = cookies;
    return h;
}

function decodeText(buf, contentType) {
    const m = /charset\s*=\s*["']?([^\s;"']+)/i.exec(contentType);
    let label = m && m[1];
    if (!label) {
        const sniff = /<meta[^>]+charset\s*=\s*["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString("latin1"));
        label = sniff ? sniff[1] : "utf-8";
    }
    try {
        return new TextDecoder(label).decode(buf);
    } catch {
        return buf.toString("utf8");
    }
}

function decompressed(remoteRes) {
    switch ((remoteRes.headers["content-encoding"] || "").toLowerCase()) {
        case "gzip":
        case "x-gzip":
            return remoteRes.pipe(zlib.createGunzip());
        case "deflate":
            return remoteRes.pipe(zlib.createInflate());
        case "br":
            return remoteRes.pipe(zlib.createBrotliDecompress());
        default:
            return remoteRes;
    }
}

function handleGateway(req, res) {
    const realHref = decodeProxyUrl(req.url);
    if (!realHref) return plain(res, 400, "Depoxy: missing or malformed target URL");
    if (DEBUG) console.log("[depoxy] gateway", req.method, realHref.slice(0, 120));
    const target = new URL(realHref);
    if (target.host === req.headers.host) return plain(res, 400, "Depoxy: refusing to proxy my own address"); // never fetch ourselves
    const hostname = target.hostname.replace(/^\[|\]$/g, "");
    if (!ALLOW_PRIVATE && net.isIP(hostname) && isPrivateIp(hostname)) return plain(res, 403, "Depoxy: blocked address");

    const session = getSession(req, res);
    const secure = target.protocol === "https:";

    const remoteReq = (secure ? https : http).request(
        {
            hostname,
            port: target.port || (secure ? 443 : 80),
            path: target.pathname + target.search,
            method: req.method,
            headers: buildRequestHeaders(req, target, session),
            lookup: safeLookup,
        },
        (remoteRes) => {
            if (remoteRes.statusCode >= 400)
                console.log(`[depoxy] ${remoteRes.statusCode} ${req.method} ${target.href.slice(0, 160)} (${remoteRes.headers["content-type"] || "no type"})`);
            storeCookies(session, target, remoteRes.headers["set-cookie"] || []);

            const headers = { ...remoteRes.headers };
            for (const h of DROP_RESPONSE_HEADERS) delete headers[h];
            if (headers.location) headers.location = proxyUrl(headers.location, target.href);
            // Every request is same-origin (it goes to us), so we can safely make the
            // browser send the full proxy URL as Referer. buildRequestHeaders decodes it.
            headers["referrer-policy"] = "same-origin";
            // Tell the page which cookies document.cookie should now show (it applies this before its own code runs).
            const pageUrl = req.headers.referer ? decodeProxyUrl(req.headers.referer) : null;
            if (pageUrl) headers["x-depoxy-cookies"] = visibleCookies(session, new URL(pageUrl));

            const type = (headers["content-type"] || "").toLowerCase();
            const isHtml = /^(text\/html|application\/xhtml\+xml)/.test(type);
            const isCss = /^text\/css/.test(type);
            const isJs = /^(text|application)\/(x-)?(java|ecma)script/.test(type);
            const hasBody = req.method !== "HEAD" && remoteRes.statusCode !== 204 && remoteRes.statusCode !== 304;

            if (!(isHtml || isCss || isJs) || !hasBody) {
                res.writeHead(remoteRes.statusCode, headers);
                return remoteRes.pipe(res);
            }

            // Rewritten types: buffer, decode, rewrite, re-send.
            const chunks = [];
            const body = decompressed(remoteRes);
            body.on("data", (c) => chunks.push(c));
            body.on("error", (e) => plain(res, 502, "Depoxy: bad response body: " + e.message));
            body.on("end", () => {
                let text = decodeText(Buffer.concat(chunks), type);
                if (isHtml) {
                    const cfg = JSON.stringify({ cookies: visibleCookies(session, target) }).replace(/</g, "\\u003c");
                    const injection =
                        `<script>self.__DEPOXY__=${cfg}</script>` + `<script src="/__depoxy/inject.js"></script>`;
                    text = rewriteHtml(text, target.href, injection, rewriteJs);
                    headers["content-type"] = "text/html; charset=utf-8";
                } else if (isCss) {
                    text = rewriteCss(text, target.href);
                    headers["content-type"] = "text/css; charset=utf-8";
                } else {
                    text = rewriteJs(text, { module: /\.mjs(\?|$)/.test(target.pathname + target.search) });
                    headers["content-type"] = "application/javascript; charset=utf-8";
                }
                // The body no longer matches the upstream validators, and a newer rewriter should
                // never be shadowed by an older cached copy, so make browsers ask us each time.
                delete headers.etag;
                delete headers["last-modified"];
                headers["cache-control"] = "no-cache";
                delete headers["content-encoding"];
                delete headers["transfer-encoding"];
                headers["content-length"] = Buffer.byteLength(text);
                res.writeHead(remoteRes.statusCode, headers);
                res.end(text);
            });
        },
    );

    remoteReq.setTimeout(30000, () => remoteReq.destroy(new Error("upstream timeout")));
    remoteReq.on("error", (e) => {
        console.log(`[depoxy] upstream error ${req.method} ${target.href.slice(0, 160)}: ${e.message}`);
        plain(res, 502, "Depoxy: could not reach " + target.host + " (" + e.message + ")");
    });
    res.on("close", () => remoteReq.destroy());
    req.pipe(remoteReq);
}

/* ================================================================== */
/* 5. WebSocket tunnel                                                 */
/*    The browser opens wss://<us>/service/<encoded wss://real/...>.   */
/*    We open the real connection, then just shovel bytes both ways.   */
/* ================================================================== */

function handleUpgrade(req, socket, head) {
    if (DEBUG) console.log("[depoxy] ws tunnel", req.url.slice(0, 100));
    const realHref = decodeProxyUrl(req.url);
    if (!realHref) return socket.destroy();
    const target = new URL(realHref);
    const hostname = target.hostname.replace(/^\[|\]$/g, "");
    if (!ALLOW_PRIVATE && net.isIP(hostname) && isPrivateIp(hostname)) return socket.destroy();

    const secure = target.protocol === "wss:" || target.protocol === "https:";

    // find (never create) this visitor's session so their cookies reach the real server
    const m = /(?:^|;\s*)depoxy_sid=([a-f0-9]{32})/.exec(req.headers.cookie || "");
    const session = (m && sessions.get(m[1])) || { cookies: [] };

    const headers = { ...req.headers, host: target.host };
    delete headers.cookie;
    const realReferer = req.headers.referer ? decodeProxyUrl(req.headers.referer) : null;
    if (realReferer) headers.referer = realReferer;
    else delete headers.referer;
    if (headers.origin) headers.origin = realReferer ? new URL(realReferer).origin : target.origin.replace(/^ws/, "http");
    const cookies = cookieHeader(session, new URL(target.href.replace(/^ws/, "http")));
    if (cookies) headers.cookie = cookies;

    const upstream = (secure ? https : http).request({
        hostname,
        port: target.port || (secure ? 443 : 80),
        path: target.pathname + target.search,
        method: "GET",
        headers,
        lookup: safeLookup,
    });

    upstream.on("upgrade", (res, upSocket, upHead) => {
        // Relay the 101 exactly as the real server sent it (Sec-WebSocket-Accept matches because
        // we forwarded the client's Sec-WebSocket-Key untouched), then pipe the raw sockets.
        let out = `HTTP/1.1 101 ${res.statusMessage || "Switching Protocols"}\r\n`;
        for (let i = 0; i < res.rawHeaders.length; i += 2) out += `${res.rawHeaders[i]}: ${res.rawHeaders[i + 1]}\r\n`;
        socket.write(out + "\r\n");
        if (upHead && upHead.length) socket.write(upHead);
        if (head && head.length) upSocket.write(head);
        upSocket.pipe(socket);
        socket.pipe(upSocket);
        upSocket.on("error", () => socket.destroy());
        socket.on("error", () => upSocket.destroy());
        upSocket.on("close", () => socket.destroy());
        socket.on("close", () => upSocket.destroy());
    });
    upstream.on("response", (res) => {
        // the real server said no (e.g. 403/404): tell the browser and hang up
        socket.end(`HTTP/1.1 ${res.statusCode} ${res.statusMessage || ""}\r\nConnection: close\r\n\r\n`);
        res.resume();
    });
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
    upstream.end();
}

/* ================================================================== */
/* 6. Wisp relay                                                       */
/*    https://github.com/MercuryWorkshop/wisp-protocol                  */
/*    One WebSocket carries many TCP streams. The browser (libcurl.js)  */
/*    asks us to CONNECT to host:port, then speaks TLS+HTTP over it.    */
/*    We just shovel bytes, so we can't read the traffic.               */
/* ================================================================== */

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WISP = { CONNECT: 1, DATA: 2, CONTINUE: 3, CLOSE: 4 };
const WISP_BUFFER = 128; // how many packets the client may have in flight per stream
const MAX_STREAMS = 100;

// --- minimal WebSocket framing (RFC 6455); the browser's frames are masked, ours aren't ---
function wsFrame(payload, opcode = 0x2) {
    const len = payload.length;
    let head;
    if (len < 126) head = Buffer.from([0x80 | opcode, len]);
    else if (len < 65536) {
        head = Buffer.alloc(4);
        head[0] = 0x80 | opcode;
        head[1] = 126;
        head.writeUInt16BE(len, 2);
    } else {
        head = Buffer.alloc(10);
        head[0] = 0x80 | opcode;
        head[1] = 127;
        head.writeBigUInt64BE(BigInt(len), 2);
    }
    return Buffer.concat([head, payload]);
}

function wsReader({ onMessage, onPing, onClose }) {
    let buf = Buffer.alloc(0);
    let fragments = [];
    return (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        for (;;) {
            if (buf.length < 2) return;
            const fin = !!(buf[0] & 0x80);
            const opcode = buf[0] & 0x0f;
            const masked = !!(buf[1] & 0x80);
            let len = buf[1] & 0x7f;
            let off = 2;
            if (len === 126) {
                if (buf.length < 4) return;
                len = buf.readUInt16BE(2);
                off = 4;
            } else if (len === 127) {
                if (buf.length < 10) return;
                len = Number(buf.readBigUInt64BE(2));
                off = 10;
            }
            if (len > 16 * 1024 * 1024) return onClose();
            if (buf.length < off + (masked ? 4 : 0) + len) return;
            let payload;
            if (masked) {
                const mask = buf.subarray(off, off + 4);
                payload = Buffer.from(buf.subarray(off + 4, off + 4 + len));
                for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
                off += 4;
            } else payload = buf.subarray(off, off + len);
            buf = buf.subarray(off + len);

            if (opcode === 0x8) return onClose();
            if (opcode === 0x9) onPing(payload);
            else if (opcode === 0x0 || opcode === 0x1 || opcode === 0x2) {
                if (opcode !== 0x0) fragments = [];
                fragments.push(payload);
                if (fin) {
                    const msg = Buffer.concat(fragments);
                    fragments = [];
                    onMessage(msg);
                }
            }
        }
    };
}

const wispPacket = (type, id, payload) => {
    const head = Buffer.alloc(5);
    head[0] = type;
    head.writeUInt32LE(id, 1);
    return Buffer.concat([head, payload]);
};
const wispContinue = (id) => {
    const p = Buffer.alloc(4);
    p.writeUInt32LE(WISP_BUFFER);
    return wispPacket(WISP.CONTINUE, id, p);
};
const wispClose = (id, reason) => wispPacket(WISP.CLOSE, id, Buffer.from([reason]));

// Wisp close reasons
const R = { VOLUNTARY: 0x02, NETWORK: 0x03, UNREACHABLE: 0x42, TIMEOUT: 0x43, REFUSED: 0x44, BLOCKED: 0x48, CLIENT: 0x81 };
function closeReason(err) {
    if (/blocked/.test(err.message)) return R.BLOCKED;
    if (err.code === "ENOTFOUND" || err.code === "EAI_AGAIN" || err.code === "EHOSTUNREACH" || err.code === "ENETUNREACH") return R.UNREACHABLE;
    if (err.code === "ECONNREFUSED") return R.REFUSED;
    if (err.code === "ETIMEDOUT") return R.TIMEOUT;
    return R.NETWORK;
}

function handleWisp(req, socket) {
    // Browsers always send Origin; refuse other websites using this relay from a visitor's browser.
    const origin = req.headers.origin;
    let sameOrigin = true;
    if (origin) {
        try {
            sameOrigin = new URL(origin).host === req.headers.host;
        } catch {
            sameOrigin = false;
        }
    }
    const key = req.headers["sec-websocket-key"];
    if (!sameOrigin || !key || String(req.headers.upgrade).toLowerCase() !== "websocket") {
        socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
    }
    const accept = crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
    socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n",
    );
    socket.setNoDelay(true);

    const streams = new Map(); // id -> net.Socket
    const send = (packet) => {
        if (socket.destroyed) return;
        if (!socket.write(wsFrame(packet))) for (const s of streams.values()) s.pause(); // backpressure
    };
    socket.on("drain", () => {
        for (const s of streams.values()) s.resume();
    });

    const endStream = (id, reason) => {
        const s = streams.get(id);
        if (!s) return;
        streams.delete(id);
        s.destroy();
        send(wispClose(id, reason));
    };

    function connect(id, payload) {
        if (id === 0 || streams.has(id) || streams.size >= MAX_STREAMS || payload.length < 4) return send(wispClose(id, R.CLIENT));
        const streamType = payload[0];
        const port = payload.readUInt16LE(1);
        const host = payload.subarray(3).toString("utf8");
        if (streamType !== 0x01 || !host || host.length > 255) return send(wispClose(id, R.CLIENT)); // TCP only
        if (!ALLOW_PRIVATE && !WISP_PORTS.has(port)) return send(wispClose(id, R.BLOCKED));
        if (!ALLOW_PRIVATE && net.isIP(host) && isPrivateIp(host)) return send(wispClose(id, R.BLOCKED));
        if (DEBUG) console.log("[depoxy] wisp CONNECT", host + ":" + port);

        const sock = net.connect({ host, port, lookup: safeLookup });
        sock.setNoDelay(true);
        streams.set(id, sock);
        sock.setTimeout(20000, () => sock.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
        sock.once("connect", () => {
            sock.setTimeout(0);
            send(wispContinue(id)); // tell the client it may start sending
        });
        sock.on("data", (d) => send(wispPacket(WISP.DATA, id, d)));
        sock.on("end", () => endStream(id, R.VOLUNTARY));
        sock.on("error", (e) => {
            if (DEBUG) console.log("[depoxy] wisp stream error", host + ":" + port, e.message);
            endStream(id, closeReason(e));
        });
        sock.on("close", () => endStream(id, R.VOLUNTARY));
    }

    const feed = wsReader({
        onMessage(msg) {
            if (msg.length < 5) return;
            const type = msg[0];
            const id = msg.readUInt32LE(1);
            const payload = msg.subarray(5);
            if (type === WISP.CONNECT) connect(id, payload);
            else if (type === WISP.DATA) {
                const s = streams.get(id);
                if (s) s.write(payload, () => send(wispContinue(id))); // credit back once handed to the kernel
            } else if (type === WISP.CLOSE) {
                const s = streams.get(id);
                if (s) {
                    streams.delete(id);
                    s.destroy();
                }
            }
        },
        onPing: (p) => socket.write(wsFrame(p, 0xa)),
        onClose: () => socket.end(wsFrame(Buffer.alloc(0), 0x8)),
    });
    socket.on("data", feed);
    const cleanup = () => {
        for (const s of streams.values()) s.destroy();
        streams.clear();
    };
    socket.on("close", cleanup);
    socket.on("error", cleanup);

    send(wispContinue(0)); // Wisp v1: the server speaks first, granting the connection-level buffer
}

/* ================================================================== */
/* 7. Router                                                           */
/* ================================================================== */

// One bad request must never take the whole proxy down.
process.on("uncaughtException", (e) => console.error("[depoxy] uncaught exception:", e));
process.on("unhandledRejection", (e) => console.error("[depoxy] unhandled rejection:", e));

const server = http.createServer((req, res) => {
    try {
        const pathname = req.url.split("?")[0];
        if (GATE) {
            if (pathname === "/__depoxy/login" && req.method === "POST") return handleLogin(req, res);
            if (pathname === "/__depoxy/logout" && req.method === "POST") return handleLogout(req, res);
            if (!isAuthed(req)) return denyHttp(req, res); // nothing below is reachable without signing in
        }
        if (pathname === "/__depoxy/auth-status") {
            res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            return res.end(JSON.stringify({ gate: GATE, temporaryPassword: PASSWORD_GENERATED }));
        }
        if (STATIC[pathname]) return sendStatic(res, STATIC[pathname]);
        if (pathname === "/__depoxy/cookie" && req.method === "POST") return handleCookiePost(req, res);
        if (pathname.startsWith(SERVICE_PREFIX)) return handleGateway(req, res);
        plain(res, 404, "Not found");
    } catch (err) {
        plain(res, 500, "Depoxy internal error: " + err.message);
    }
});
server.on("upgrade", (req, socket, head) => {
    try {
        if (!isAuthed(req)) {
            socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n"); // no relay, no tunnels without signing in
            return;
        }
        if (req.url.split("?")[0].startsWith("/wisp")) handleWisp(req, socket);
        else handleUpgrade(req, socket, head);
    } catch {
        socket.destroy();
    }
});
server.listen(PORT, "0.0.0.0", () => {
    console.log(`Depoxy listening on :${PORT}`);
    if (!GATE) console.warn("[depoxy] WARNING: DEPOXY_OPEN=1, so there is NO password. Anyone who finds this URL can use your proxy.");
    else if (PASSWORD_GENERATED)
        console.warn(`[depoxy] No DEPOXY_PASSWORD is set. Temporary password for this run: ${PASSWORD}\n[depoxy] Set DEPOXY_PASSWORD in Replit Secrets or a .env file to choose your own (and keep it across restarts).`);
    else console.log("[depoxy] Password protection is on.");
});
