"use strict";
/**
 * libcurl-loader.js — loads libcurl.js (TLS + HTTP + WebSocket, compiled to WebAssembly) inside a worker.
 * Shared by the service worker (HTTP requests) and ws-worker.js (page WebSockets), so both load it the same way.
 *
 * We fetch the script and run it ourselves instead of using importScripts: browsers only allow importScripts for
 * scripts present at install time, so a source that failed once could never be retried. This way every attempt is
 * recorded, and the launcher can show exactly what happened.
 *
 *   self.DepoxyLibcurl.load(origin)  ->  Promise (resolves once self.libcurl is ready and pointed at our Wisp relay)
 *   self.DepoxyLibcurl.source        ->  the source that worked, or null
 *   self.DepoxyLibcurl.attempts      ->  one line per source tried
 */
(function () {
    const CDN = "https://cdn.jsdelivr.net/npm/libcurl.js@0.7.1/"; // pinned: jsDelivr serves versioned files immutably
    const sourcesFor = (origin) => [
        { js: "/__depoxy/libcurl.js", wasm: origin + "/__depoxy/libcurl.wasm", label: "this server" },
        { js: CDN + "libcurl.js", wasm: CDN + "libcurl.wasm", label: "jsDelivr CDN" },
        { js: CDN + "libcurl_full.js", wasm: null, label: "jsDelivr CDN (single-file build)" }, // WASM bundled inside the JS
    ];
    const errText = (e) => String((e && e.message) || e);
    const state = { source: null, attempts: [], ready: null };

    async function tryLoad(src, origin) {
        const r = await fetch(src.js, { cache: "no-cache" }); // a worker's own fetches don't go through the service worker
        if (!r.ok) throw new Error("HTTP " + r.status);
        const code = await r.text();
        delete self.libcurl; // so we can tell whether THIS script provided it

        // Run the script as a function body, NOT with eval. Strict-mode code run through eval keeps its top-level
        // `var`s to itself, which hid `var libcurl = ...` from us. In a function we can read that variable directly,
        // and we also accept the other ways a build might expose it: module.exports, or a global assignment.
        const mod = { exports: {} };
        const run = new Function(
            "module",
            "exports",
            code +
                '\n;return (typeof libcurl !== "undefined" && libcurl) || (module.exports && (module.exports.libcurl || (Object.keys(module.exports).length ? module.exports : undefined)));',
        );
        const found = run.call(self, mod, mod.exports);
        if (found && !self.libcurl) self.libcurl = found;
        if (!self.libcurl || typeof self.libcurl.load_wasm !== "function") {
            const flat = (t) => t.replace(/\s+/g, " ");
            throw new Error(
                "the script ran but did not provide libcurl (" + code.length + " bytes; starts: «" + flat(code.slice(0, 70)) + "» ends: «" + flat(code.slice(-70)) + "»)",
            );
        }
        await self.libcurl.load_wasm(src.wasm || ""); // single-file build: the argument is ignored
        self.libcurl.set_websocket(origin.replace(/^http/, "ws") + "/wisp/"); // our relay (must end with /)
    }

    function load(origin) {
        if (!state.ready) {
            state.ready = (async () => {
                state.attempts.length = 0;
                for (const src of sourcesFor(origin)) {
                    try {
                        await tryLoad(src, origin);
                        state.source = src;
                        state.attempts.push(src.label + ": loaded");
                        return;
                    } catch (e) {
                        state.attempts.push(src.label + ": " + errText(e));
                    }
                }
                throw new Error("libcurl.js could not be loaded:\n" + state.attempts.join("\n"));
            })().catch((e) => {
                state.ready = null; // allow a retry later
                throw e;
            });
        }
        return state.ready;
    }

    self.DepoxyLibcurl = {
        load,
        attempts: state.attempts,
        get source() {
            return state.source;
        },
    };
})();
