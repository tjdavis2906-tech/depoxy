"use strict";
/**
 * cookiejar.js — a tiny cookie jar, shared by the Node server (legacy gateway)
 * and the service worker (Wisp transport).
 *
 * All proxied sites live on ONE origin (ours), so the browser's own cookie store
 * can't hold them. The jar is a plain array of cookie objects; every function
 * takes it as an argument, so the caller decides where it lives (server memory,
 * or IndexedDB in the browser).
 */
(function () {
    function defaultPath(pathname) {
        const i = pathname.lastIndexOf("/");
        return i > 0 ? pathname.slice(0, i) : "/";
    }

    // "name=value; Domain=...; Path=...; Expires=...; Max-Age=...; Secure; HttpOnly"  ->  cookie | null
    function parse(str, target) {
        const [nv, ...attrs] = str.split(";");
        const eq = nv.indexOf("=");
        if (eq < 1) return null;
        const c = {
            name: nv.slice(0, eq).trim(),
            value: nv.slice(eq + 1).trim(),
            domain: target.hostname,
            hostOnly: true,
            path: defaultPath(target.pathname),
            secure: false,
            httpOnly: false,
            expires: null,
        };
        for (const a of attrs) {
            const j = a.indexOf("=");
            const key = (j < 0 ? a : a.slice(0, j)).trim().toLowerCase();
            const val = j < 0 ? "" : a.slice(j + 1).trim();
            if (key === "domain" && val) {
                const d = val.replace(/^\./, "").toLowerCase();
                // a site may only set cookies for itself or a parent domain
                if (target.hostname !== d && !target.hostname.endsWith("." + d)) return null;
                c.domain = d;
                c.hostOnly = false;
            } else if (key === "path" && val.startsWith("/")) c.path = val;
            else if (key === "expires") {
                const t = Date.parse(val);
                if (!Number.isNaN(t) && c.expires === null) c.expires = t;
            } else if (key === "max-age") {
                const s = parseInt(val, 10);
                if (!Number.isNaN(s)) c.expires = Date.now() + s * 1000;
            } else if (key === "secure") c.secure = true;
            else if (key === "httponly") c.httpOnly = true;
        }
        return c;
    }

    // Apply Set-Cookie lines; returns the new jar.
    function store(jar, target, lines, fromScript = false) {
        for (const line of lines) {
            const c = parse(line, target);
            if (!c) continue;
            if (fromScript) c.httpOnly = false; // JS can't create HttpOnly cookies
            jar = jar.filter((o) => !(o.name === c.name && o.domain === c.domain && o.path === c.path));
            if (c.expires !== null && c.expires <= Date.now()) continue; // it was a deletion
            jar.push(c);
        }
        if (jar.length > 500) jar = jar.slice(jar.length - 500);
        return jar;
    }

    function matching(jar, target, includeHttpOnly) {
        const host = target.hostname;
        const p = target.pathname || "/";
        const now = Date.now();
        return jar
            .filter((c) => {
                if (c.expires !== null && c.expires <= now) return false;
                if (c.httpOnly && !includeHttpOnly) return false;
                if (c.secure && target.protocol !== "https:") return false;
                if (c.hostOnly ? host !== c.domain : !(host === c.domain || host.endsWith("." + c.domain))) return false;
                return p === c.path || p.startsWith(c.path.endsWith("/") ? c.path : c.path + "/");
            })
            .sort((a, b) => b.path.length - a.path.length);
    }

    const join = (list) => list.map((c) => `${c.name}=${c.value}`).join("; ");
    const api = {
        parse,
        store,
        matching,
        header: (jar, target) => join(matching(jar, target, true)), // what to send upstream
        visible: (jar, target) => join(matching(jar, target, false)), // what document.cookie may see
    };
    if (typeof module !== "undefined" && module.exports) module.exports = api;
    else self.DepoxyCookies = api;
})();
