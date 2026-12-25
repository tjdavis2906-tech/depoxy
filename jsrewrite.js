(function () {
"use strict";
/**
 * jsrewrite.js — the JavaScript rewriter (the part that makes this "Scramjet-like").
 *
 * Why rewrite JS at all? Some things a page can do can't be intercepted from
 * outside, because the browser makes them un-overridable. The big one is
 * `location`: scripts read it to learn where they are ("am I on tiktok.com?")
 * and assign to it to navigate. In a proxy, the real `location` says
 * "https://your-proxy/service/..." and navigating with it leaves the proxy.
 *
 * The trick (same idea Ultraviolet and Scramjet use): rewrite the *source*.
 *
 *     location.href            ->  $dp_location.href
 *     window.location = url    ->  window.$dp_location = url
 *     eval(code)               ->  eval($dp_js(code))
 *
 * `$dp_location` is defined by inject.js: a fake Location that reports the REAL
 * URL and navigates through the proxy. For ordinary objects that merely have a
 * property called "location" (React Router's `history.location`...), inject.js
 * makes `$dp_location` fall back to the normal property, so nothing breaks.
 *
 * We parse with acorn (so strings, comments, regexes and templates are handled
 * correctly), find the nodes to change, and splice replacements into the
 * original text. Scope tracking makes sure we only touch the *global*
 * `location`, not a local variable that happens to share the name.
 *
 * If a file can't be parsed we return it unchanged ("fail open").
 */

const IN_NODE = typeof module !== "undefined" && !!module.exports;
const acorn = IN_NODE ? require("./vendor/acorn") : self.acorn; // in the service worker acorn.js is loaded by importScripts
const crypto = IN_NODE ? require("crypto") : null;

// cache key for a source text: sha1 in Node, a 53-bit hash (cyrb53) + length in the browser
function hashOf(code, tag) {
    if (crypto) return crypto.createHash("sha1").update(code).update(tag).digest("hex");
    let h1 = 0xdeadbeef ^ tag.length, h2 = 0x41c6ce57 ^ code.length;
    for (let i = 0; i < code.length; i++) {
        const ch = code.charCodeAt(i);
        h1 = Math.imul(h1 ^ ch, 2654435761);
        h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return tag + ":" + code.length + ":" + (4294967296 * (2097151 & h2) + (h1 >>> 0));
}

const RENAMES = new Map([["location", "$dp_location"]]);
const TRIGGER = /\blocation\b|\beval\b|\bpostMessage\b/; // cheap pre-check: most files need no work
const MAX_SIZE = 20 * 1024 * 1024;

/* ------------------------------------------------------------------ */
/* parsing helpers                                                     */
/* ------------------------------------------------------------------ */

function parse(src, preferModule) {
    const options = {
        ecmaVersion: "latest",
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowHashBang: true,
    };
    for (const sourceType of preferModule ? ["module", "script"] : ["script", "module"]) {
        try {
            return acorn.parse(src, { ...options, sourceType });
        } catch {}
    }
    return null;
}

const isFunction = (n) =>
    n.type === "FunctionDeclaration" || n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression";

function* childNodes(n) {
    for (const key of Object.keys(n)) {
        if (key === "type" || key === "start" || key === "end") continue;
        const v = n[key];
        if (Array.isArray(v)) {
            for (const item of v) if (item && typeof item.type === "string") yield item;
        } else if (v && typeof v.type === "string") yield v;
    }
}

// every name bound by a pattern: `a`, `{b, c: [d]}`, `...rest`, `e = 1`
function patternNames(p, out) {
    if (!p) return out;
    switch (p.type) {
        case "Identifier":
            out.add(p.name);
            break;
        case "ObjectPattern":
            for (const prop of p.properties) patternNames(prop.type === "RestElement" ? prop.argument : prop.value, out);
            break;
        case "ArrayPattern":
            for (const el of p.elements) patternNames(el, out);
            break;
        case "RestElement":
            patternNames(p.argument, out);
            break;
        case "AssignmentPattern":
            patternNames(p.left, out);
            break;
    }
    return out;
}

// Names declared anywhere inside a function/program body (not inside nested
// functions). This treats let/const as function-wide, which is slightly
// over-cautious but never wrong in the direction that breaks pages.
function collectDecls(root, out = new Set()) {
    const walk = (n) => {
        switch (n.type) {
            case "VariableDeclaration":
                for (const d of n.declarations) patternNames(d.id, out);
                break;
            case "FunctionDeclaration":
            case "ClassDeclaration":
                if (n.id) out.add(n.id.name);
                break;
            case "CatchClause":
                patternNames(n.param, out);
                break;
            case "ImportDeclaration":
                for (const s of n.specifiers) out.add(s.local.name);
                break;
        }
        if (n !== root && isFunction(n)) return; // don't look inside nested functions
        for (const c of childNodes(n)) walk(c);
    };
    walk(root);
    return out;
}

/* ------------------------------------------------------------------ */
/* the rewriter                                                        */
/* ------------------------------------------------------------------ */

/**
 * @param code  JavaScript source
 * @param opts  { module: bool }  prefer parsing as an ES module
 *              { fnBody: bool }  code is a function body / event-handler attribute
 */
function rewriteJs(code, opts = {}) {
    if (typeof code !== "string" || code.length > MAX_SIZE || !TRIGGER.test(code)) return code;

    // Parsing is the slow part (acorn does roughly 1-2 MB/s cold), and sites reload
    // the same bundles constantly, so remember results by content hash.
    const big = code.length > 20000;
    const key = big && hashOf(code, opts.fnBody ? "f" : opts.module ? "m" : "s");
    if (key && cache.has(key)) return cache.get(key);

    let out;
    try {
        out = rewriteUnsafe(code, opts);
    } catch {
        out = code; // fail open
    }
    if (key) remember(key, out);
    return out;
}

const CACHE_LIMIT = 64 * 1024 * 1024; // characters; keeps Replit's memory in check
const cache = new Map(); // insertion-ordered, so the first key is the oldest
let cacheSize = 0;
function remember(key, value) {
    cache.set(key, value);
    cacheSize += value.length;
    for (const [k, v] of cache) {
        if (cacheSize <= CACHE_LIMIT) break;
        cache.delete(k);
        cacheSize -= v.length;
    }
}

function rewriteUnsafe(code, opts) {
    const prefix = opts.fnBody ? "(function(){" : "";
    const suffix = opts.fnBody ? "\n})" : "";
    const src = prefix + code + suffix;

    const ast = parse(src, opts.module);
    if (!ast) return code;

    const edits = []; // { start, end, text } — replace src[start,end) with text
    const edit = (start, end, text) => edits.push({ start, end, text });
    const isFree = (name, scopes) => !scopes.some((s) => s.has(name));

    // A reference to a (possibly global) identifier.
    function ref(id, scopes) {
        const to = RENAMES.get(id.name);
        if (to && isFree(id.name, scopes)) edit(id.start, id.end, to);
    }

    // Patterns: `decl` = they declare names (don't rename), `assign` = they write to existing ones.
    function pattern(p, scopes, mode) {
        if (!p) return;
        switch (p.type) {
            case "Identifier":
                if (mode === "assign") ref(p, scopes);
                break;
            case "MemberExpression":
                visit(p, scopes);
                break;
            case "ObjectPattern":
                for (const prop of p.properties) {
                    if (prop.type === "RestElement") {
                        pattern(prop.argument, scopes, mode);
                        continue;
                    }
                    if (prop.computed) {
                        visit(prop.key, scopes);
                    } else if (prop.key.type === "Identifier" && RENAMES.has(prop.key.name)) {
                        // `const {location} = window`  ->  `const {$dp_location: location} = window`
                        if (prop.shorthand) edit(prop.key.start, prop.key.start, RENAMES.get(prop.key.name) + ": ");
                        else edit(prop.key.start, prop.key.end, RENAMES.get(prop.key.name));
                        if (prop.shorthand && mode === "assign") {
                            if (prop.value.type === "AssignmentPattern") visit(prop.value.right, scopes);
                            continue;
                        }
                    }
                    pattern(prop.value, scopes, mode);
                }
                break;
            case "ArrayPattern":
                for (const el of p.elements) pattern(el, scopes, mode);
                break;
            case "RestElement":
                pattern(p.argument, scopes, mode);
                break;
            case "AssignmentPattern":
                pattern(p.left, scopes, mode);
                visit(p.right, scopes);
                break;
        }
    }

    function visitFunction(fn, scopes) {
        const own = new Set();
        for (const param of fn.params) patternNames(param, own);
        if (fn.body.type === "BlockStatement") collectDecls(fn.body, own);
        if (fn.type === "FunctionExpression" && fn.id) own.add(fn.id.name);
        own.add("arguments");
        const inner = scopes.concat([own]);
        for (const param of fn.params) pattern(param, inner, "decl");
        visit(fn.body, inner);
    }

    function visit(n, scopes) {
        if (!n) return;
        switch (n.type) {
            case "Identifier":
                return ref(n, scopes);

            case "MemberExpression": {
                visit(n.object, scopes);
                const p = n.property;
                if (n.computed) {
                    if (p.type === "Literal" && typeof p.value === "string" && RENAMES.has(p.value))
                        edit(p.start, p.end, JSON.stringify(RENAMES.get(p.value))); // window["location"]
                    else visit(p, scopes);
                } else if (RENAMES.has(p.name)) {
                    edit(p.start, p.end, RENAMES.get(p.name)); // x.location
                }
                return;
            }

            case "ObjectExpression":
                for (const prop of n.properties) {
                    if (prop.type !== "Property") {
                        visit(prop, scopes); // spread
                        continue;
                    }
                    if (prop.computed) visit(prop.key, scopes);
                    if (prop.shorthand && prop.value.type === "Identifier") {
                        const to = RENAMES.get(prop.value.name);
                        if (to && isFree(prop.value.name, scopes)) edit(prop.start, prop.end, `${prop.value.name}: ${to}`);
                    } else visit(prop.value, scopes);
                }
                return;

            case "VariableDeclaration":
                for (const d of n.declarations) {
                    pattern(d.id, scopes, "decl");
                    visit(d.init, scopes);
                }
                return;

            case "FunctionDeclaration":
            case "FunctionExpression":
            case "ArrowFunctionExpression":
                return visitFunction(n, scopes);

            case "AssignmentExpression":
                if (n.left.type === "ObjectPattern" || n.left.type === "ArrayPattern") pattern(n.left, scopes, "assign");
                else visit(n.left, scopes);
                return visit(n.right, scopes);

            case "ForInStatement":
            case "ForOfStatement":
                if (n.left.type === "ObjectPattern" || n.left.type === "ArrayPattern") pattern(n.left, scopes, "assign");
                else visit(n.left, scopes);
                visit(n.right, scopes);
                return visit(n.body, scopes);

            case "CatchClause":
                pattern(n.param, scopes, "decl");
                return visit(n.body, scopes);

            case "ClassDeclaration":
            case "ClassExpression":
                visit(n.superClass, scopes);
                return visit(n.body, scopes);

            case "MethodDefinition":
            case "PropertyDefinition":
                if (n.computed) visit(n.key, scopes);
                return visit(n.value, scopes);

            case "CallExpression": {
                // x.postMessage(data, "https://real-origin", ...): that origin never matches our single proxy origin, so the
                // browser would drop the message. Fix the argument HERE, at the call site, and leave the call itself native:
                // then the browser sees the true sender (event.source), which captcha widgets check. $dp_po turns real
                // origins into "*" and leaves every other kind of second argument (transfer lists, topics...) alone.
                if (n.callee.type === "MemberExpression" && n.arguments.length >= 2 && n.arguments[1].type !== "SpreadElement") {
                    const pp = n.callee.property;
                    const method = n.callee.computed ? (pp.type === "Literal" ? pp.value : null) : pp.name;
                    if (method === "postMessage") {
                        const a1 = n.arguments[1];
                        edit(a1.start, a1.start, "$dp_po(");
                        edit(a1.end, a1.end, ")");
                    }
                }
                // direct eval: keep it a direct eval (so it sees local scope), but rewrite the code string first
                if (n.callee.type === "Identifier" && n.callee.name === "eval" && isFree("eval", scopes)) {
                    const a = n.arguments[0];
                    if (a && a.type !== "SpreadElement") {
                        edit(a.start, a.start, "$dp_js(");
                        edit(a.end, a.end, ")");
                    }
                    for (const arg of n.arguments) visit(arg, scopes);
                    return;
                }
                break;
            }

            case "LabeledStatement":
                return visit(n.body, scopes);
            case "BreakStatement":
            case "ContinueStatement":
            case "MetaProperty":
            case "ImportDeclaration":
            case "ExportAllDeclaration":
                return;
            case "ExportNamedDeclaration":
                return n.declaration ? visit(n.declaration, scopes) : undefined;
            case "ExportDefaultDeclaration":
                return visit(n.declaration, scopes);
        }
        for (const c of childNodes(n)) visit(c, scopes);
    }

    visit(ast, [collectDecls(ast)]);
    if (!edits.length) return code;

    // Splice edits into the source (ascending; insertions at the same spot keep their order).
    edits.sort((a, b) => a.start - b.start || a.end - b.end);
    let out = "";
    let pos = 0;
    for (const e of edits) {
        if (e.start < pos) continue; // overlapping edit: skip rather than corrupt
        out += src.slice(pos, e.start) + e.text;
        pos = e.end;
    }
    out += src.slice(pos);
    return opts.fnBody ? out.slice(prefix.length, out.length - suffix.length) : out;
}

if (IN_NODE) module.exports = { rewriteJs };
else self.DepoxyJs = { rewriteJs };
})();
