(function () {
"use strict";
/**
 * rewrite.js — the "rewriting" half of a web proxy.
 *
 * A proxied page lives at   /service/<scheme>/<host>/<path>?<query>   (the real URL, directory structure intact)
 * so every URL carries its own context and the proxy never has to remember
 * "which site am I on" (the old design kept that in one global variable).
 *
 * Everything here is pure string -> string, so it's easy to test and easy to
 * read. Later you can swap the hand-written HTML tokenizer for parse5.
 */

const SERVICE_PREFIX = "/service/";

/* ------------------------------------------------------------------ */
/* URL codec                                                           */
/* ------------------------------------------------------------------ */

/**
 * The URL scheme. A proxied page lives at
 *
 *     /service/<scheme>/<host>/<path>?<query>        e.g.  /service/https/github.com/a/b?x=1
 *
 * i.e. the real URL with its directory structure intact. That matters: relative URLs that scripts
 * compute at runtime (webpack's chunk loader, new URL('./x', import.meta.url), <base href>...) resolve
 * correctly in the BROWSER, with no help from us. (The first design packed the whole URL into a single
 * encoded path segment, which had no "directory", so every relative URL escaped to /service/<file>.)
 *
 * The old encoded form (/service/https%3A%2F%2Fhost%2F...) is still understood when decoding.
 */
function encodeProxyUrl(href) {
    const u = new URL(href);
    if (!/^(https?|wss?):$/.test(u.protocol)) return null;
    return SERVICE_PREFIX + u.protocol.slice(0, -1) + "/" + u.host + u.pathname + u.search; // fragment stays out
}

/** real URL (absolute or relative to `base`) -> /service/<scheme>/<host>/<path> */
function proxyUrl(raw, base) {
    const s = String(raw).trim();
    if (!s || s.startsWith("#")) return raw; // same-document fragment
    if (/^(javascript|data|blob|mailto|tel|sms|about):/i.test(s)) return raw;

    let abs;
    try {
        abs = new URL(s, base);
    } catch {
        return raw;
    }
    const encoded = encodeProxyUrl(abs.href);
    return encoded === null ? raw : encoded + abs.hash;
}

/**
 * /service/... -> real URL string, or null. Accepts a path or a full URL (e.g. a Referer header).
 */
function decodeProxyUrl(href) {
    try {
        const u = new URL(href, "http://proxy.invalid");
        if (!u.pathname.startsWith(SERVICE_PREFIX)) return null;
        const rest = u.pathname.slice(SERVICE_PREFIX.length);

        const m = /^(https?|wss?)\/([^\/]+)(\/.*)?$/.exec(rest);
        let real;
        if (m) {
            real = new URL(m[1] + "://" + m[2] + (m[3] || "/") + u.search);
        } else {
            // legacy: /service/<encodeURIComponent(real URL)>; a query on the proxy URL then meant "the form's query"
            real = new URL(decodeURIComponent(rest));
            if (u.search) real.search = u.search;
        }
        return /^(https?|wss?):$/.test(real.protocol) ? real.href : null;
    } catch {
        return null;
    }
}

/* ------------------------------------------------------------------ */
/* CSS                                                                 */
/* ------------------------------------------------------------------ */

function rewriteCss(css, base) {
    return css
        .replace(/url\(\s*(["']?)(.*?)\1\s*\)/gi, (m, q, u) => `url(${q}${proxyUrl(u, base)}${q})`)
        .replace(/@import\s+(["'])(.*?)\1/gi, (m, q, u) => `@import ${q}${proxyUrl(u, base)}${q}`);
}

/* ------------------------------------------------------------------ */
/* HTML                                                                */
/* ------------------------------------------------------------------ */

// attribute -> tags where it holds a URL
const URL_ATTRS = {
    href: new Set(["a", "area", "link"]),
    src: new Set(["img", "script", "iframe", "frame", "embed", "source", "track", "audio", "video", "input"]),
    action: new Set(["form"]),
    formaction: new Set(["button", "input"]),
    poster: new Set(["video"]),
    data: new Set(["object"]),
    manifest: new Set(["html"]),
    background: new Set(["body", "table", "td", "th"]),
};
const SRCSET_ATTRS = new Set(["srcset", "imagesrcset"]);
// Contents of these tags are not markup: copy them through untouched.
const RAW_TEXT_TAGS = new Set(["script", "textarea", "title"]);

const ATTR_RE = /([^\s"'<>\/=]+)(\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };
function decodeEntities(s) {
    return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
        if (e[0] === "#") {
            const cp = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
            try {
                return String.fromCodePoint(cp);
            } catch {
                return m;
            }
        }
        const v = ENTITIES[e.toLowerCase()];
        return v === undefined ? m : v;
    });
}
function escapeAttr(s) {
    return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}

function rewriteSrcset(value, base) {
    return value
        .split(/,\s+/)
        .map((part) => {
            const bits = part.trim().split(/\s+/);
            if (!bits[0]) return part;
            bits[0] = proxyUrl(bits[0], base);
            return bits.join(" ");
        })
        .join(", ");
}

function rewriteRefresh(content, base) {
    return content.replace(/(url\s*=\s*)(['"]?)([^'"]+)\2/i, (m, p, q, u) => p + q + proxyUrl(u.trim(), base) + q);
}

/** Find the '>' that closes a tag, ignoring '>' inside quoted attribute values. */
function findTagEnd(s, i) {
    let quote = null;
    for (; i < s.length; i++) {
        const c = s[i];
        if (quote) {
            if (c === quote) quote = null;
        } else if (c === '"' || c === "'") {
            let j = i - 1;
            while (j >= 0 && /\s/.test(s[j])) j--;
            if (s[j] === "=") quote = c;
        } else if (c === ">") {
            return i;
        }
    }
    return -1;
}

/** Rewrite the attribute string of one tag. Returns { attrs, seen } */
function rewriteAttrs(tag, attrsStr, base, jsRewriter) {
    // pass 1: read the attributes we need to make decisions (http-equiv)
    const seen = {};
    attrsStr.replace(ATTR_RE, (full, name, eq, dq, sq, uq) => {
        if (eq !== undefined) seen[name.toLowerCase()] = decodeEntities(dq ?? sq ?? uq ?? "");
        return full;
    });
    const isRefresh = tag === "meta" && /^refresh$/i.test(seen["http-equiv"] || "");

    const attrs = attrsStr.replace(ATTR_RE, (full, name, eq, dq, sq, uq) => {
        const lname = name.toLowerCase();
        // SRI hashes and CSP nonces stop matching once we modify content.
        if (lname === "integrity" || lname === "nonce") return "";
        if (eq === undefined) return full; // boolean attribute

        const val = decodeEntities(dq ?? sq ?? uq ?? "");
        let next = val;
        if (URL_ATTRS[lname] && URL_ATTRS[lname].has(tag)) {
            if (jsRewriter && /^\s*javascript:/i.test(val)) {
                next = "javascript:" + jsRewriter(val.replace(/^\s*javascript:/i, ""), { fnBody: true });
            } else next = proxyUrl(val, base);
        } else if (jsRewriter && /^on[a-z]+$/.test(lname)) {
            next = jsRewriter(val, { fnBody: true }); // onclick="location.href=..."
        } else if (SRCSET_ATTRS.has(lname)) next = rewriteSrcset(val, base);
        else if (lname === "style") next = rewriteCss(val, base);
        else if (isRefresh && lname === "content") next = rewriteRefresh(val, base);

        return next === val ? full : `${name}="${escapeAttr(next)}"`;
    });
    return { attrs, seen };
}

/**
 * Rewrite an HTML document.
 *   html      – source text
 *   baseUrl   – the real URL the document came from
 *   injection – markup to insert as early as possible in <head>
 *   jsRewriter – optional (code, {module, fnBody}) => code, applied to inline scripts and on* handlers
 */
function rewriteHtml(html, baseUrl, injection = "", jsRewriter = null) {
    let base = baseUrl;
    let out = "";
    let i = 0;
    let injected = false;
    const n = html.length;
    const inject = () => {
        if (injected) return "";
        injected = true;
        return injection;
    };

    while (i < n) {
        const lt = html.indexOf("<", i);
        if (lt === -1) {
            out += html.slice(i);
            break;
        }
        out += html.slice(i, lt);

        // <!-- comment -->
        if (html.startsWith("<!--", lt)) {
            const e = html.indexOf("-->", lt + 4);
            const stop = e === -1 ? n : e + 3;
            out += html.slice(lt, stop);
            i = stop;
            continue;
        }
        // <!doctype>, <![CDATA[, <?xml ?>, and closing tags: copy through
        const next = html[lt + 1];
        if (next === "!" || next === "?" || next === "/") {
            const e = html.indexOf(">", lt);
            const stop = e === -1 ? n : e + 1;
            out += html.slice(lt, stop);
            i = stop;
            continue;
        }

        const m = /^<([a-zA-Z][^\s\/>]*)/.exec(html.slice(lt, lt + 80));
        if (!m) {
            out += "<";
            i = lt + 1;
            continue;
        }
        const tag = m[1].toLowerCase();
        const end = findTagEnd(html, lt + m[0].length);
        if (end === -1) {
            out += html.slice(lt);
            break;
        }

        const { attrs, seen } = rewriteAttrs(tag, html.slice(lt + m[0].length, end), base, jsRewriter);
        let tagText = `<${m[1]}${attrs}>`;
        i = end + 1;

        // ---- tags that need special treatment ----
        if (tag === "base" && seen.href !== undefined) {
            // Honour <base href> for everything we rewrite after it, AND keep the tag, pointing at the proxied
            // directory: URLs the page builds at runtime must resolve against the real base, not the page.
            try {
                base = new URL(seen.href, base).href;
            } catch {}
            tagText = `<base href="${escapeAttr(proxyUrl(base, base))}"${seen.target ? ` target="${escapeAttr(seen.target)}"` : ""}>`;
        }
        if (tag === "meta" && /^content-security-policy$/i.test(seen["http-equiv"] || "")) continue;

        if (tag === "head") out += tagText + inject();
        else {
            if (tag !== "html") out += inject(); // no <head> in the source: inject before first real tag
            out += tagText;
        }

        if (tag === "style") {
            const re = /<\/style/gi;
            re.lastIndex = i;
            const mm = re.exec(html);
            const stop = mm ? mm.index : n;
            out += rewriteCss(html.slice(i, stop), base);
            i = stop;
        } else if (RAW_TEXT_TAGS.has(tag)) {
            const re = new RegExp("</" + tag, "gi");
            re.lastIndex = i;
            const mm = re.exec(html);
            const stop = mm ? mm.index : n;
            const body = html.slice(i, stop);
            const type = (seen.type || "").trim().toLowerCase();
            const isModule = type === "module";
            const isJs = !type || isModule || /^(text|application)\/(x-)?(java|ecma)script/.test(type);
            out += tag === "script" && jsRewriter && isJs ? jsRewriter(body, { module: isModule }) : body;
            i = stop;
        }
    }

    if (!injected) {
        // Degenerate document (no tags at all): put the runtime first, after any doctype.
        const dt = /^\s*<!doctype[^>]*>/i.exec(out);
        out = dt ? dt[0] + injection + out.slice(dt[0].length) : injection + out;
    }
    return out;
}

const api = { SERVICE_PREFIX, encodeProxyUrl, proxyUrl, decodeProxyUrl, rewriteCss, rewriteHtml };
if (typeof module !== "undefined" && module.exports) module.exports = api; // Node (server)
else self.DepoxyRewrite = api; // service worker (importScripts)
})();
