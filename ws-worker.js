"use strict";
/**
 * ws-worker.js — holds the REAL sockets for a page's WebSockets.
 *
 * A page that opens `new WebSocket("wss://chat.example.com/...")` gets a stand-in (see inject.js) that talks to this
 * worker. Here we open the connection with libcurl.js, which does the TLS handshake and WebSocket framing itself in
 * WebAssembly and reaches the internet through our Wisp relay — so the relay only ever sees encrypted bytes.
 *
 * Why a worker and not the service worker? A service worker can be shut down by the browser at any time, taking
 * open sockets with it. A dedicated worker lives exactly as long as its page.
 *
 *   page -> worker   {t:"open", id, url, protocols, headers} | {t:"send", id, data} | {t:"close", id, code, reason}
 *   worker -> page   {t:"unavailable", id, reason} | {t:"open", id} | {t:"message", id, data} | {t:"error", id, code} | {t:"close", id, code, reason, clean}
 */
importScripts("/__depoxy/libcurl-loader.js");

const post = (message, transfer) => self.postMessage(message, transfer || []);
const sockets = new Map(); // id -> libcurl.CurlWebSocket

let ready = null;
const ensure = () => ready || (ready = self.DepoxyLibcurl.load(self.location.origin).catch((e) => ((ready = null), Promise.reject(e))));

async function open(m) {
    try {
        await ensure();
    } catch (e) {
        return post({ t: "unavailable", id: m.id, reason: String((e && e.message) || e) });
    }
    let ws;
    try {
        ws = new self.libcurl.CurlWebSocket(m.url, m.protocols || [], { headers: m.headers || {} });
    } catch (e) {
        return post({ t: "unavailable", id: m.id, reason: "CurlWebSocket: " + ((e && e.message) || e) });
    }
    sockets.set(m.id, ws);
    ws.onopen = () => post({ t: "open", id: m.id });
    ws.onmessage = (data) => {
        if (typeof data === "string") return post({ t: "message", id: m.id, data });
        const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength); // own copy, transferable
        post({ t: "message", id: m.id, data: buf }, [buf]);
    };
    ws.onclose = () => {
        if (sockets.delete(m.id)) post({ t: "close", id: m.id, code: 1000, reason: "", clean: true });
    };
    ws.onerror = (code) => {
        if (sockets.delete(m.id)) post({ t: "error", id: m.id, code });
    };
}

self.onmessage = (e) => {
    const m = e.data || {};
    if (m.t === "open") return open(m);
    const ws = sockets.get(m.id);
    if (!ws) return;
    if (m.t === "send") {
        try {
            ws.send(m.data instanceof ArrayBuffer ? new Uint8Array(m.data) : m.data);
        } catch {}
    } else if (m.t === "close") {
        sockets.delete(m.id);
        try {
            ws.close();
        } catch {}
        post({ t: "close", id: m.id, code: m.code || 1000, reason: m.reason || "", clean: true });
    }
};
