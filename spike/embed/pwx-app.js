/* <pwx-app>: runs signed PWX apps in a web page. Built by spike/embed/build.mjs; don't edit. Apache-2.0. */
(() => {
if (customElements.get("pwx-app")) return;
// PWX v0 spike: package verification shared by the loader (browser) and tests (Node).
// Uses only WebCrypto (globalThis.crypto.subtle). Every failure throws PwxError.

class PwxError extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.code = code;
  }
}

const te = new TextEncoder();

// ---------- Strict JSON: rejects duplicate keys, which JSON.parse silently accepts ----------

const MAX_DEPTH = 64, MAX_TEXT = 64 * 1024 * 1024;
function strictParse(text) {
  if (typeof text !== "string" || text.length > MAX_TEXT) throw new PwxError("json", "input too large");
  let i = 0, depth = 0;
  const ws = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  const fail = (m) => { throw new PwxError("json", `${m} at ${i}`); };
  function value() {
    ws();
    const c = text[i];
    if (c === "{" || c === "[") {
      if (++depth > MAX_DEPTH) fail("nested too deeply");
      const v = c === "{" ? object() : array();
      depth--;
      return v;
    }
    if (c === '"') return string();
    if (c === "t" && text.startsWith("true", i)) { i += 4; return true; }
    if (c === "f" && text.startsWith("false", i)) { i += 5; return false; }
    if (c === "n" && text.startsWith("null", i)) { i += 4; return null; }
    if (c === "-" || (c >= "0" && c <= "9")) return number();
    fail("unexpected token");
  }
  function object() {
    i++; const out = Object.create(null); const seen = new Set(); ws();
    if (text[i] === "}") { i++; return out; }
    for (;;) {
      ws(); if (text[i] !== '"') fail("expected key");
      const k = string();
      if (seen.has(k)) fail(`duplicate key "${k}"`);
      seen.add(k); ws();
      if (text[i] !== ":") fail("expected :"); i++;
      out[k] = value(); ws();
      if (text[i] === ",") { i++; continue; }
      if (text[i] === "}") { i++; return out; }
      fail("expected , or }");
    }
  }
  function array() {
    i++; const out = []; ws();
    if (text[i] === "]") { i++; return out; }
    for (;;) {
      out.push(value()); ws();
      if (text[i] === ",") { i++; continue; }
      if (text[i] === "]") { i++; return out; }
      fail("expected , or ]");
    }
  }
  function string() {
    const start = i; i++;
    while (i < text.length && text[i] !== '"') { if (text[i] === "\\") i++; i++; }
    if (text[i] !== '"') fail("unterminated string");
    i++;
    return JSON.parse(text.slice(start, i));
  }
  function number() {
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i));
    if (!m) fail("bad number");
    if (m[2] || m[3]) fail("only integers are allowed in a PWX manifest");
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isSafeInteger(n)) fail("integer out of range");
    return n;
  }
  const v = value(); ws();
  if (i !== text.length) fail("trailing data");
  return v;
}

// ---------- Canonical JSON (RFC 8785 subset: strings, safe integers, booleans, null) ----------

function canonicalize(v) {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new PwxError("json", "non-integer number");
    return String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
  const keys = Object.keys(v).sort((a, b) => {
    // RFC 8785 sorts by UTF-16 code units, which is JS's default string order.
    return a < b ? -1 : a > b ? 1 : 0;
  });
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(v[k])).join(",") + "}";
}

// ---------- Manifest validation ----------

// https or wss, lowercase LDH host (or IPv4), optional port, nothing else.
const ORIGIN_RE = /^(https|wss):\/\/((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?::([1-9][0-9]{0,4}))?$/;
const PATH_RE = /^app\/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*\/)*[A-Za-z0-9_-][A-Za-z0-9._-]*$/;
const HASH_RE = /^sha256-[A-Za-z0-9+/]{43}=$/;

// IP literals, localhost and private-use names: an app must not reach the user's machine,
// home network or cloud metadata. (A future, separately granted capability could allow LAN.)
function isLocalHost(host) {
  if (/^\d+(\.\d+){3}$/.test(host)) return true;          // any IPv4 literal
  if (/^\d+$/.test(host.split(".").pop())) return true;      // numeric last label
  return host === "localhost" || /\.(localhost|local|internal|home\.arpa|lan)$/.test(host);
}

function checkOrigin(o, { allowLoopbackHttp = false } = {}) {
  if (typeof o !== "string") throw new PwxError("manifest", "origin must be a string");
  if (allowLoopbackHttp && /^(http|ws):\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(o)) return o;
  const m = ORIGIN_RE.exec(o);
  if (!m) throw new PwxError("manifest", `bad origin ${JSON.stringify(o)}`);
  if (m[3] && Number(m[3]) > 65535) throw new PwxError("manifest", `bad port in ${o}`);
  if (m[2].split(".").some((l) => l.startsWith("xn--") && l.length < 5)) throw new PwxError("manifest", `bad label in ${o}`);
  if (isLocalHost(m[2])) throw new PwxError("manifest", `local or private host not allowed: ${o}`);
  return o;
}

const CAPS = new Set(["network", "storage", "files", "clipboard", "camera", "microphone", "location", "notifications", "sync"]);

function validateManifest(m, opts = {}) {
  const need = (cond, msg) => { if (!cond) throw new PwxError("manifest", msg); };
  need(m && typeof m === "object" && !Array.isArray(m), "manifest must be an object");
  need(m.pwx === "0", "unsupported pwx version");
  need(typeof m.id === "string" && /^[a-z0-9]+(\.[a-z0-9-]+)+$/.test(m.id), "bad id");
  need(typeof m.version === "string" && /^\d{1,9}\.\d{1,9}\.\d{1,9}$/.test(m.version), "bad version");
  need(typeof m.publisher === "string" && m.publisher.startsWith("ed25519:"), "bad publisher");
  // author (since 0.5.6): the publisher's key history (M4 section 4), named by the key that began
  // it. Absent means the publisher key is its own author. A different signing key is accepted
  // only if the author's history in the public log trusts it (lib/pwx-keys.mjs, in the loader).
  need(m.author === undefined || (typeof m.author === "string" && /^ed25519:[A-Za-z0-9+/]{43}=$/.test(m.author)), "bad author");
  need(typeof m.entry === "string" && PATH_RE.test(m.entry), "bad entry");
  const caps = m.capabilities ?? {};
  need(typeof caps === "object" && !Array.isArray(caps), "capabilities must be an object");
  for (const k of Object.keys(caps)) need(CAPS.has(k), `unknown capability ${k}`);
  const net = caps.network ?? {};
  const connect = net.connect ?? [];
  need(Array.isArray(connect), "network.connect must be a list");
  connect.forEach((o) => checkOrigin(o, opts));
  need(new Set(connect).size === connect.length, "duplicate origin");
  need(["none", "peer-only", "any", undefined].includes(net.webrtc), "bad network.webrtc");
  if (caps.storage !== undefined) {
    const st = caps.storage;
    need(st && typeof st === "object" && !Array.isArray(st), "storage must be an object");
    for (const k of Object.keys(st)) need(k === "local" || k === "persistent", `unknown storage key ${k}`);
    for (const k of ["local", "persistent"]) need(st[k] === undefined || typeof st[k] === "boolean", `storage.${k} must be boolean`);
    need(!st.persistent || st.local === true, "storage.persistent needs storage.local");
  }
  for (const k of ["camera", "microphone", "location", "notifications"]) {
    need(caps[k] === undefined || typeof caps[k] === "boolean", `${k} must be boolean`);
  }
  need(m.files && typeof m.files === "object" && !Array.isArray(m.files), "files must be an object");
  for (const [p, h] of Object.entries(m.files)) {
    need(PATH_RE.test(p) && !p.split("/").includes(".."), `bad path ${p}`);
    need(typeof h === "string" && HASH_RE.test(h), `bad hash for ${p}`);
  }
  need(Object.hasOwn(m.files, m.entry), "entry is not a listed file");
  need(m.runtime === undefined || ["standard", "strict"].includes(m.runtime), "bad runtime");
  if (m.runtime === "strict") need(m.entry.endsWith(".js"), "strict entry must be a worker script");
  return m;
}

// ---------- Headers from a fixed template (never joined from raw input) ----------

function buildHeaders(m, frameAncestor) {
  const connect = m.capabilities?.network?.connect ?? [];
  const webrtc = m.capabilities?.network?.webrtc ?? "none";
  const directives = [
    ["default-src", ["'self'"]],
    ["script-src", ["'self'", "'wasm-unsafe-eval'"]],
    ["style-src", ["'self'"]],
    ["img-src", ["'self'", "blob:", "data:"]],
    ["font-src", ["'self'"]],
    ["media-src", ["'self'", "blob:"]],
    ["connect-src", connect.length ? connect : ["'none'"]],
    ["worker-src", ["'self'"]],
    ["frame-src", ["'none'"]],
    ["child-src", ["'none'"]],
    ["object-src", ["'none'"]],
    ["manifest-src", ["'none'"]],
    ["base-uri", ["'none'"]],
    ["form-action", ["'none'"]],
    ["frame-ancestors", [frameAncestor]],
  ];
  if (webrtc === "none") directives.push(["webrtc", ["'block'"]]);
  // Values were validated by checkOrigin; this assertion is a second guard.
  for (const [, vals] of directives) for (const v of vals) {
    if (/[;,\s]/.test(v)) throw new PwxError("headers", `unsafe header token ${v}`);
  }
  const csp = directives.map(([d, v]) => `${d} ${v.join(" ")}`).join("; ");
  const allow = (k) => (m.capabilities?.[k] ? "(self)" : "()");
  const pp = [
    `camera=${allow("camera")}`, `microphone=${allow("microphone")}`,
    `geolocation=${allow("location")}`, "usb=()", "serial=()", "hid=()",
    "bluetooth=()", "payment=()", "display-capture=()", "publickey-credentials-get=()",
  ].join(", ");
  return {
    "Content-Security-Policy": csp,
    "Permissions-Policy": pp,
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  };
}

// ---------- Package verification ----------

const b64 = {
  dec: (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)),
  enc: (u8) => btoa(String.fromCharCode(...u8)),
};

async function sha256(bytes) {
  return "sha256-" + b64.enc(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

// pkg: { manifest: <JSON text>, sig: { alg, key, sig }, files: { path: base64 }, receipt?: { ... } }
// The receipt (M4) proves the release is in the public log; it's added after signing, so it isn't
// covered by the signature, and lib/pwx-receipt.mjs checks it on its own.
async function verifyPackage(pkgText, opts = {}) {
  const pkg = strictParse(pkgText);
  for (const k of Object.keys(pkg)) {
    if (!["manifest", "sig", "files", "receipt"].includes(k)) throw new PwxError("package", `unknown field ${k}`);
  }
  if ("receipt" in pkg && (typeof pkg.receipt !== "object" || pkg.receipt === null || Array.isArray(pkg.receipt))) throw new PwxError("package", "receipt must be an object");
  if (typeof pkg.manifest !== "string") throw new PwxError("package", "manifest must be text");
  const manifest = validateManifest(strictParse(pkg.manifest), opts);
  const canonical = te.encode(canonicalize(manifest));

  const { alg, key, sig } = pkg.sig ?? {};
  if (alg !== "ed25519") throw new PwxError("signature", "unsupported algorithm");
  if (`ed25519:${key}` !== manifest.publisher) throw new PwxError("signature", "key does not match publisher");
  if (opts.trustedPublisher && manifest.publisher !== opts.trustedPublisher) {
    throw new PwxError("signature", "publisher changed");
  }
  if (opts.trustedAuthor && (manifest.author ?? manifest.publisher) !== opts.trustedAuthor) {
    throw new PwxError("signature", "publisher changed");
  }
  const pub = await crypto.subtle.importKey("raw", b64.dec(key), { name: "Ed25519" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "Ed25519" }, pub, b64.dec(sig), canonical))) {
    throw new PwxError("signature", "invalid signature");
  }

  const files = {};
  const listed = Object.keys(manifest.files);
  for (const p of Object.keys(pkg.files ?? {})) {
    if (!Object.hasOwn(manifest.files, p)) throw new PwxError("files", `unlisted file ${p}`);
  }
  for (const p of listed) {
    if (!Object.hasOwn(pkg.files ?? {}, p)) throw new PwxError("files", `missing file ${p}`);
    const bytes = b64.dec(pkg.files[p]);
    if ((await sha256(bytes)) !== manifest.files[p]) throw new PwxError("files", `hash mismatch ${p}`);
    files[p] = bytes;
  }
  if (opts.installedVersion && cmpVersion(manifest.version, opts.installedVersion) <= 0) {
    throw new PwxError("rollback", `${manifest.version} is not newer than ${opts.installedVersion}`);
  }
  return { manifest, files };
}

function cmpVersion(a, b) {
  const x = a.split(".").map(Number), y = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}



// "Keep this app" links: <loader>/#app=<package, base64url>. The whole signed package travels in
// the part after "#", which browsers never send to a server, so the loader contacts nobody to
// get it. Nothing about a link is trusted: the package goes through the same checks and the same
// consent as any install (loader.mjs).


const LINK_MAX = 1_000_000; // characters after "#app="; browsers cap addresses at about 1-2 MB

// Text of the package in a link's fragment, or null when the fragment isn't one.
function packageFromHash(hash) {
  if (!hash.startsWith("#app=")) return null;
  const s = hash.slice(5);
  if (s.length > LINK_MAX) throw new PwxError("link", "the app in this link is too big");
  if (!/^[A-Za-z0-9_-]+$/.test(s) || s.length % 4 === 1) throw new PwxError("link", "this link is damaged");
  const bytes = Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch { throw new PwxError("link", "this link is damaged"); }
}

function hashForPackage(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return "#app=" + btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// The site that sent the user, from the browser's referrer. A site can hide it, but it can't name
// another site. Returns a host name or null.
function senderFrom(referrer, own) {
  try { const u = new URL(referrer); return u.origin !== own && /^https?:$/.test(u.protocol) ? u.host : null; } catch { return null; }
}

const RUNTIME = "// PWX sealed runtime (Quarantine Part 1). Runs inline in a sandboxed frame the loader builds\n// (sandbox=\"allow-scripts\", no allow-same-origin): the frame has an opaque origin, so it has no\n// storage, no cookies and no access to the loader or to any other app. Its exact bytes are\n// pinned by hash in the loader's CSP and in the frame's own CSP, so no other script can run here.\n// App code never runs in this document. It runs in a worker started from a data: URL, sends\n// UI operations through the fixed allowlist below, and reaches storage only by asking the\n// loader over the port. The loader decides what the app may do from the verified manifest.\n(() => {\n  \"use strict\";\n  let port = null, mode = \"passive\", unsafe = false;\n  const TAGS = new Set([\"div\", \"p\", \"span\", \"h1\", \"h2\", \"h3\", \"ul\", \"ol\", \"li\", \"button\",\n    \"input\", \"label\", \"strong\", \"em\", \"img\", \"section\", \"header\", \"footer\",\n    \"textarea\", \"nav\", \"aside\", \"main\", \"article\", \"small\"]);\n  const ATTRS = new Set([\"class\", \"id\", \"type\", \"value\", \"placeholder\", \"alt\", \"title\", \"disabled\",\n    \"checked\", \"rows\", \"maxlength\", \"aria-label\", \"aria-current\", \"spellcheck\"]);\n  const PROPS = new Set([\"value\", \"checked\", \"disabled\"]);\n  const EVENTS = new Set([\"click\", \"input\", \"change\", \"keydown\"]);\n  // Node 0 is the body. Resolved at use time: this script runs in \u003chead>, before \u003cbody> exists.\n  const nodes = new Map();\n  const node = (id) => (id === 0 ? document.body : nodes.get(id));\n  const rejected = [];\n  const reject = (op, why) => rejected.push(`${op.t}:${why}:${String(op.tag || op.name || \"\")}`);\n  window.__pwxRejected = rejected; // test visibility; no app code runs in this document\n  let worker = null;\n  const toWorker = (msg) => worker && worker.postMessage(msg);\n\n  function apply(op) {\n    switch (op && op.t) {\n      case \"create\": {\n        const tag = String(op.tag).toLowerCase();\n        if (!unsafe && !TAGS.has(tag)) return reject(op, \"tag\");\n        nodes.set(op.id, document.createElement(tag));\n        return;\n      }\n      case \"attr\": {\n        const n = nodes.get(op.id); if (!n) return;\n        const name = String(op.name).toLowerCase(), value = String(op.value);\n        if (unsafe) return n.setAttribute(name, value);\n        if (name === \"src\" && n.localName === \"img\" && value.startsWith(\"blob:\")) return n.setAttribute(name, value);\n        if (!ATTRS.has(name)) return reject(op, \"attr\");\n        return n.setAttribute(name, value);\n      }\n      case \"text\": { const n = nodes.get(op.id); if (n) n.textContent = String(op.value); return; }\n      case \"prop\": {\n        const n = nodes.get(op.id), name = String(op.name);\n        if (!n || !PROPS.has(name)) return reject(op, \"prop\");\n        n[name] = name === \"value\" ? String(op.value) : Boolean(op.value);\n        return;\n      }\n      case \"focus\": { const n = nodes.get(op.id); if (n && n.focus) n.focus(); return; }\n      case \"append\": { const a = node(op.parent), c = node(op.id); if (a && c) a.append(c); return; }\n      case \"remove\": { const n = nodes.get(op.id); if (n) n.remove(); nodes.delete(op.id); return; }\n      case \"listen\": {\n        const n = nodes.get(op.id), type = String(op.type);\n        if (!n || !EVENTS.has(type)) return reject(op, \"event\");\n        n.addEventListener(type, (e) => toWorker({\n          t: \"event\", id: op.id, type, value: e.target.value ?? null, key: e.key ?? null,\n        }));\n        return;\n      }\n      default: return reject(op || {}, \"op\");\n    }\n  }\n\n  // ---------- storage: kept by the loader, per app; the loader checks the grant ----------\n  let grants = { storage: false }, srid = 0;\n  const waiting = new Map();\n  function store(op, key, value) {\n    if (!grants.storage) return Promise.reject(new Error(\"storage not declared in the manifest\"));\n    return new Promise((resolve, reject) => {\n      const id = ++srid; waiting.set(id, { resolve, reject });\n      port.postMessage({ type: \"store\", rid: id, op, key, value });\n    });\n  }\n\n  // ---------- the client library every app worker gets, ahead of its own code ----------\n  const PRELUDE = `self.PwxUI = (() => {\n  let nextId = 1, queue = [], scheduled = false, rid = 0;\n  const handlers = new Map(), pending = new Map();\n  const op = (o) => {\n    queue.push(o);\n    if (!scheduled) { scheduled = true; queueMicrotask(() => { scheduled = false; const ops = queue; queue = []; postMessage({ ops }); }); }\n  };\n  function el(tag, attrs = {}, ...children) {\n    const kids = children.flat().filter((c) => c !== null && c !== undefined && c !== false);\n    const id = nextId++;\n    op({ t: \"create\", id, tag });\n    for (const [k, v] of Object.entries(attrs)) {\n      if (k.startsWith(\"on\") && typeof v === \"function\") { handlers.set(id + \":\" + k.slice(2), v); op({ t: \"listen\", id, type: k.slice(2) }); }\n      else if (v !== undefined && v !== null && v !== false) op({ t: \"attr\", id, name: k, value: v === true ? \"\" : String(v) });\n    }\n    if (kids.length === 1 && typeof kids[0] === \"string\") op({ t: \"text\", id, value: kids[0] });\n    else for (const c of kids) op({ t: \"append\", parent: id, id: typeof c === \"number\" ? c : el(\"span\", {}, String(c)) });\n    return id;\n  }\n  const call = (o, key, value) => new Promise((resolve, reject) => { const id = ++rid; pending.set(id, { resolve, reject }); postMessage({ t: \"store\", rid: id, op: o, key, value }); });\n  self.addEventListener(\"message\", (e) => {\n    const d = e.data || {};\n    if (d.t === \"event\") handlers.get(d.id + \":\" + d.type)?.(d.value, d.key);\n    if (d.t === \"store-result\") { const q = pending.get(d.rid); if (q) { pending.delete(d.rid); d.ok ? q.resolve(d.value) : q.reject(new Error(d.error)); } }\n  });\n  return {\n    el,\n    text: (id, value) => op({ t: \"text\", id, value: String(value) }),\n    attr: (id, name, value) => op({ t: \"attr\", id, name, value: String(value) }),\n    prop: (id, name, value) => op({ t: \"prop\", id, name, value }),\n    append: (parent, id) => op({ t: \"append\", parent, id }),\n    remove: (id) => { op({ t: \"remove\", id }); for (const k of handlers.keys()) if (k.startsWith(id + \":\")) handlers.delete(k); },\n    focus: (id) => op({ t: \"focus\", id }),\n    mount: (id) => op({ t: \"append\", parent: 0, id }),\n    /*STORE*/\n  };\n})();\n`;\n  // Added to PwxUI only when the manifest declares storage, so apps can feature-detect it.\n  const STORE_API = `store: { get: (k) => call(\"get\", k), put: (k, v) => call(\"put\", k, v), del: (k) => call(\"delete\", k), all: () => call(\"all\") },`;\n\n  function toDataUrl(text) {\n    const bytes = new TextEncoder().encode(text);\n    let bin = \"\";\n    for (let i = 0; i \u003c bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));\n    return \"data:text/javascript;base64,\" + btoa(bin);\n  }\n\n  // The loader hands over a port once; after that, only messages on it count.\n  addEventListener(\"message\", function connect(e) {\n    if (port || e.source !== parent || e.data?.type !== \"pwx-connect\" || !e.ports[0]) return;\n    removeEventListener(\"message\", connect);\n    port = e.ports[0];\n    port.onmessage = (m) => {\n      const d = m.data || {};\n      if (d.type === \"store-result\") { const q = waiting.get(d.rid); if (q) { waiting.delete(d.rid); d.ok ? q.resolve(d.value) : q.reject(new Error(d.error)); } }\n      if (d.type === \"start\" && !worker) start(d);\n    };\n    port.postMessage({ type: \"connected\" });\n  });\n\n  function start(d) {\n    if (typeof d.code !== \"string\") return reject({ t: \"load\" }, \"missing-entry\");\n    grants = { storage: d.grants?.storage === true };\n    mode = typeof d.mode === \"string\" ? d.mode : \"passive\";\n    unsafe = d.unsafe === true;\n    const prelude = PRELUDE.replace(\"/*STORE*/\", grants.storage ? STORE_API : \"\");\n    worker = new Worker(toDataUrl(prelude + \"\\n;\\n\" + d.code));\n    worker.onmessage = async (e) => {\n      const w = e.data || {};\n      if (Array.isArray(w.ops)) w.ops.forEach(apply);\n      if (w.t === \"store\") {\n        try { toWorker({ t: \"store-result\", rid: w.rid, ok: true, value: await store(String(w.op), w.key, w.value) }); }\n        catch (err) { toWorker({ t: \"store-result\", rid: w.rid, ok: false, error: String(err && err.message || err) }); }\n      }\n      if (w.report) port.postMessage({ type: \"report\", report: { ...w.report, rejected } });\n    };\n    toWorker({ t: \"init\", mode });\n  }\n  parent.postMessage({ type: \"pwx-sealed-ready\" }, \"*\");\n})();\n";
const RUNTIME_BLOB = "// PWX sealed runtime (Quarantine Part 1). Runs inline in a sandboxed frame the loader builds\n// (sandbox=\"allow-scripts\", no allow-same-origin): the frame has an opaque origin, so it has no\n// storage, no cookies and no access to the loader or to any other app. Its exact bytes are\n// pinned by hash in the loader's CSP and in the frame's own CSP, so no other script can run here.\n// App code never runs in this document. It runs in a worker started from a data: URL, sends\n// UI operations through the fixed allowlist below, and reaches storage only by asking the\n// loader over the port. The loader decides what the app may do from the verified manifest.\n(() => {\n  \"use strict\";\n  let port = null, mode = \"passive\", unsafe = false;\n  const TAGS = new Set([\"div\", \"p\", \"span\", \"h1\", \"h2\", \"h3\", \"ul\", \"ol\", \"li\", \"button\",\n    \"input\", \"label\", \"strong\", \"em\", \"img\", \"section\", \"header\", \"footer\",\n    \"textarea\", \"nav\", \"aside\", \"main\", \"article\", \"small\"]);\n  const ATTRS = new Set([\"class\", \"id\", \"type\", \"value\", \"placeholder\", \"alt\", \"title\", \"disabled\",\n    \"checked\", \"rows\", \"maxlength\", \"aria-label\", \"aria-current\", \"spellcheck\"]);\n  const PROPS = new Set([\"value\", \"checked\", \"disabled\"]);\n  const EVENTS = new Set([\"click\", \"input\", \"change\", \"keydown\"]);\n  // Node 0 is the body. Resolved at use time: this script runs in \u003chead>, before \u003cbody> exists.\n  const nodes = new Map();\n  const node = (id) => (id === 0 ? document.body : nodes.get(id));\n  const rejected = [];\n  const reject = (op, why) => rejected.push(`${op.t}:${why}:${String(op.tag || op.name || \"\")}`);\n  window.__pwxRejected = rejected; // test visibility; no app code runs in this document\n  let worker = null;\n  const toWorker = (msg) => worker && worker.postMessage(msg);\n\n  function apply(op) {\n    switch (op && op.t) {\n      case \"create\": {\n        const tag = String(op.tag).toLowerCase();\n        if (!unsafe && !TAGS.has(tag)) return reject(op, \"tag\");\n        nodes.set(op.id, document.createElement(tag));\n        return;\n      }\n      case \"attr\": {\n        const n = nodes.get(op.id); if (!n) return;\n        const name = String(op.name).toLowerCase(), value = String(op.value);\n        if (unsafe) return n.setAttribute(name, value);\n        if (name === \"src\" && n.localName === \"img\" && value.startsWith(\"blob:\")) return n.setAttribute(name, value);\n        if (!ATTRS.has(name)) return reject(op, \"attr\");\n        return n.setAttribute(name, value);\n      }\n      case \"text\": { const n = nodes.get(op.id); if (n) n.textContent = String(op.value); return; }\n      case \"prop\": {\n        const n = nodes.get(op.id), name = String(op.name);\n        if (!n || !PROPS.has(name)) return reject(op, \"prop\");\n        n[name] = name === \"value\" ? String(op.value) : Boolean(op.value);\n        return;\n      }\n      case \"focus\": { const n = nodes.get(op.id); if (n && n.focus) n.focus(); return; }\n      case \"append\": { const a = node(op.parent), c = node(op.id); if (a && c) a.append(c); return; }\n      case \"remove\": { const n = nodes.get(op.id); if (n) n.remove(); nodes.delete(op.id); return; }\n      case \"listen\": {\n        const n = nodes.get(op.id), type = String(op.type);\n        if (!n || !EVENTS.has(type)) return reject(op, \"event\");\n        n.addEventListener(type, (e) => toWorker({\n          t: \"event\", id: op.id, type, value: e.target.value ?? null, key: e.key ?? null,\n        }));\n        return;\n      }\n      default: return reject(op || {}, \"op\");\n    }\n  }\n\n  // ---------- storage: kept by the loader, per app; the loader checks the grant ----------\n  let grants = { storage: false }, srid = 0;\n  const waiting = new Map();\n  function store(op, key, value) {\n    if (!grants.storage) return Promise.reject(new Error(\"storage not declared in the manifest\"));\n    return new Promise((resolve, reject) => {\n      const id = ++srid; waiting.set(id, { resolve, reject });\n      port.postMessage({ type: \"store\", rid: id, op, key, value });\n    });\n  }\n\n  // ---------- the client library every app worker gets, ahead of its own code ----------\n  const PRELUDE = `self.PwxUI = (() => {\n  let nextId = 1, queue = [], scheduled = false, rid = 0;\n  const handlers = new Map(), pending = new Map();\n  const op = (o) => {\n    queue.push(o);\n    if (!scheduled) { scheduled = true; queueMicrotask(() => { scheduled = false; const ops = queue; queue = []; postMessage({ ops }); }); }\n  };\n  function el(tag, attrs = {}, ...children) {\n    const kids = children.flat().filter((c) => c !== null && c !== undefined && c !== false);\n    const id = nextId++;\n    op({ t: \"create\", id, tag });\n    for (const [k, v] of Object.entries(attrs)) {\n      if (k.startsWith(\"on\") && typeof v === \"function\") { handlers.set(id + \":\" + k.slice(2), v); op({ t: \"listen\", id, type: k.slice(2) }); }\n      else if (v !== undefined && v !== null && v !== false) op({ t: \"attr\", id, name: k, value: v === true ? \"\" : String(v) });\n    }\n    if (kids.length === 1 && typeof kids[0] === \"string\") op({ t: \"text\", id, value: kids[0] });\n    else for (const c of kids) op({ t: \"append\", parent: id, id: typeof c === \"number\" ? c : el(\"span\", {}, String(c)) });\n    return id;\n  }\n  const call = (o, key, value) => new Promise((resolve, reject) => { const id = ++rid; pending.set(id, { resolve, reject }); postMessage({ t: \"store\", rid: id, op: o, key, value }); });\n  self.addEventListener(\"message\", (e) => {\n    const d = e.data || {};\n    if (d.t === \"event\") handlers.get(d.id + \":\" + d.type)?.(d.value, d.key);\n    if (d.t === \"store-result\") { const q = pending.get(d.rid); if (q) { pending.delete(d.rid); d.ok ? q.resolve(d.value) : q.reject(new Error(d.error)); } }\n  });\n  return {\n    el,\n    text: (id, value) => op({ t: \"text\", id, value: String(value) }),\n    attr: (id, name, value) => op({ t: \"attr\", id, name, value: String(value) }),\n    prop: (id, name, value) => op({ t: \"prop\", id, name, value }),\n    append: (parent, id) => op({ t: \"append\", parent, id }),\n    remove: (id) => { op({ t: \"remove\", id }); for (const k of handlers.keys()) if (k.startsWith(id + \":\")) handlers.delete(k); },\n    focus: (id) => op({ t: \"focus\", id }),\n    mount: (id) => op({ t: \"append\", parent: 0, id }),\n    /*STORE*/\n  };\n})();\n`;\n  // Added to PwxUI only when the manifest declares storage, so apps can feature-detect it.\n  const STORE_API = `store: { get: (k) => call(\"get\", k), put: (k, v) => call(\"put\", k, v), del: (k) => call(\"delete\", k), all: () => call(\"all\") },`;\n\n  function toDataUrl(text) {\n    const bytes = new TextEncoder().encode(text);\n    let bin = \"\";\n    for (let i = 0; i \u003c bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));\n    return \"data:text/javascript;base64,\" + btoa(bin);\n  }\n\n  // The loader hands over a port once; after that, only messages on it count.\n  addEventListener(\"message\", function connect(e) {\n    if (port || e.source !== parent || e.data?.type !== \"pwx-connect\" || !e.ports[0]) return;\n    removeEventListener(\"message\", connect);\n    port = e.ports[0];\n    port.onmessage = (m) => {\n      const d = m.data || {};\n      if (d.type === \"store-result\") { const q = waiting.get(d.rid); if (q) { waiting.delete(d.rid); d.ok ? q.resolve(d.value) : q.reject(new Error(d.error)); } }\n      if (d.type === \"start\" && !worker) start(d);\n    };\n    port.postMessage({ type: \"connected\" });\n  });\n\n  function start(d) {\n    if (typeof d.code !== \"string\") return reject({ t: \"load\" }, \"missing-entry\");\n    grants = { storage: d.grants?.storage === true };\n    mode = typeof d.mode === \"string\" ? d.mode : \"passive\";\n    unsafe = d.unsafe === true;\n    const prelude = PRELUDE.replace(\"/*STORE*/\", grants.storage ? STORE_API : \"\");\n    worker = new Worker(URL.createObjectURL(new Blob([prelude + \"\\n;\\n\" + d.code], { type: \"text/javascript\" })));\n    worker.onmessage = async (e) => {\n      const w = e.data || {};\n      if (Array.isArray(w.ops)) w.ops.forEach(apply);\n      if (w.t === \"store\") {\n        try { toWorker({ t: \"store-result\", rid: w.rid, ok: true, value: await store(String(w.op), w.key, w.value) }); }\n        catch (err) { toWorker({ t: \"store-result\", rid: w.rid, ok: false, error: String(err && err.message || err) }); }\n      }\n      if (w.report) port.postMessage({ type: \"report\", report: { ...w.report, rejected } });\n    };\n    toWorker({ t: \"init\", mode });\n  }\n  parent.postMessage({ type: \"pwx-sealed-ready\" }, \"*\");\n})();\n";
const STYLE = "/* PWX strict runtime: loader-owned styles. Apps pick classes; they can't add CSS,\n   so nothing here may reference a URL. */\n:root { color-scheme: light dark; --bg: #fafaf9; --panel: #ffffff; --line: #e4e4e0;\n  --text: #1c1c1a; --muted: #6b6b66; --accent: #2f6f5e; --danger: #a33b2b; }\n@media (prefers-color-scheme: dark) {\n  :root { --bg: #161615; --panel: #1f1f1d; --line: #33332f; --text: #ecece8;\n    --muted: #a0a09a; --accent: #6fbfa8; --danger: #e0806f; }\n}\n* { box-sizing: border-box; }\nbody { margin: 0; font: 15px/1.45 system-ui, -apple-system, \"Segoe UI\", sans-serif;\n  background: var(--bg); color: var(--text); }\n.app { display: flex; flex-direction: column; height: 100vh; }\n.bar { display: flex; align-items: center; justify-content: space-between; gap: 12px;\n  padding: 10px 16px; border-bottom: 1px solid var(--line); background: var(--panel); }\n.title { font-size: 17px; font-weight: 600; margin: 0; }\n.muted { color: var(--muted); font-size: 13px; }\n.split { display: flex; flex: 1; min-height: 0; }\n.list { width: 34%; min-width: 160px; max-width: 280px; overflow: auto; margin: 0; padding: 8px;\n  list-style: none; border-right: 1px solid var(--line); }\n.item { display: block; width: 100%; text-align: left; padding: 8px 10px; border: 0; border-radius: 8px;\n  background: transparent; color: inherit; font: inherit; cursor: pointer;\n  white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\n.item:hover { background: var(--line); }\n.item[aria-current=\"true\"] { background: var(--accent); color: #fff; }\n.editor { flex: 1; display: flex; flex-direction: column; gap: 8px; padding: 12px 16px; min-width: 0; }\n.field { width: 100%; font: inherit; color: inherit; background: var(--panel);\n  border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; }\n.field-title { font-size: 18px; font-weight: 600; }\n.field-body { flex: 1; resize: none; }\n.row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }\n.btn { font: inherit; padding: 6px 12px; border-radius: 8px; border: 1px solid var(--line);\n  background: var(--panel); color: inherit; cursor: pointer; }\n.btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }\n.btn-danger { color: var(--danger); }\n.empty { margin: auto; color: var(--muted); text-align: center; }\n.hidden { display: none; }\n.pwx-confirm { padding: 12px 16px; }\n.pwx-confirm p { margin: 0 0 8px; }\n.pwx-confirm-title { font-weight: 600; }\n";
// <pwx-app src="card.pwx.json" publisher="ed25519:..." keep="https://pwx.example"></pwx-app>
// Checks a signed PWX package and runs it, sealed, inside any web page. build.mjs puts the PWX
// verifier (lib/pwx-verify.mjs) and the loader's sealed runtime in front of this, unchanged:
// verifyPackage, sha256, RUNTIME, RUNTIME_BLOB and STYLE come from there.
const utf8 = new TextEncoder();
const MAX = 5 * 1024 * 1024;

const SHELL = `<style>
:host{display:block;border:2px solid;font:16px/1.45 system-ui,Roboto,sans-serif}
:host([hidden]){display:none}
*{box-sizing:border-box}p,ul{margin:0}ul{padding:0;list-style:none}
.head{padding:12px 14px;display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;justify-content:space-between}
.head div{min-width:0}b{font-size:1.1em}small{font-size:14px;overflow-wrap:anywhere}
button,a{font:inherit;font-weight:600;color:inherit;min-height:44px;padding:8px 14px;border:2px solid;background:none;cursor:pointer}
a{display:inline-flex;align-items:center;text-decoration:none}button:focus-visible,a:focus-visible{outline:3px solid;outline-offset:2px}
iframe{display:block;width:100%;border:0;border-block:2px solid}
.can{padding:10px 14px;font-size:14px}.stop{padding:14px;font-weight:600}.go{display:flex;flex-wrap:wrap;gap:8px}
[hidden]{display:none!important}</style>
<div class="head"><div><b id="name">Checking the app</b><br><small id="who"></small></div><div class="go"><button id="run" type="button" hidden>Try it here</button><a id="keep" target="_blank" rel="noopener" referrerpolicy="origin" hidden>Keep this app</a></div></div>
<div id="stage"></div><p class="stop" id="stop" role="alert" hidden></p><ul class="can" id="can"></ul>`;

const frameCsp = async (runtime, scheme) => ["default-src 'none'", `script-src '${await sha256(utf8.encode(runtime))}'`, `style-src '${await sha256(utf8.encode(STYLE))}'`,
  `worker-src ${scheme}`, "img-src blob:", "connect-src 'none'", "font-src 'none'", "media-src 'none'", "frame-src 'none'",
  "manifest-src 'none'", "base-uri 'none'", "form-action 'none'"].join("; ");

// The frame inherits this page's security policy, so ask the page which kind of worker it allows.
let kind = null;
const starts = (url) => new Promise((resolve) => {
  let w; const done = (ok) => { clearTimeout(t); w?.terminate(); resolve(ok); }, t = setTimeout(() => done(false), 3000);
  try { w = new Worker(url); w.onmessage = () => done(true); w.onerror = (e) => { e.preventDefault(); done(false); }; } catch { done(false); }
});
const workerKind = () => kind ??= (async () => {
  if (await starts("data:text/javascript,postMessage(1)")) return "data:";
  const url = URL.createObjectURL(new Blob(["postMessage(1)"], { type: "text/javascript" }));
  try { return await starts(url) ? "blob:" : null; } finally { URL.revokeObjectURL(url); }
})();

// Data typed into an embedded app lives in this tab's memory only. The page around it could read
// it, so real use belongs in PWX, not here.
function memoryStore() {
  const m = new Map();
  return (op, key, value) => {
    if (op === "all") return [...m.values()];
    if (typeof key !== "string" || !key || key.length > 256) throw new Error("bad key");
    if (op === "get") return m.get(key);
    if (op === "put") { if (m.size >= 500 && !m.has(key)) throw new Error("full"); m.set(key, value); return; }
    if (op === "delete") { m.delete(key); return; }
    throw new Error("unknown storage request");
  };
}

// A link that opens PWX with this exact package in it. The package is after the "#", which is
// never sent to a server. PWX checks it again and asks before keeping it.
function keepLink(loader, text) {
  let u; try { u = new URL(loader); } catch { return null; }
  if (u.protocol !== "https:" && u.hostname !== "127.0.0.1") return null;
  const hash = hashForPackage(text);
  return hash.length - 5 > LINK_MAX ? null : `${u.origin}/${hash}`;
}

customElements.define("pwx-app", class extends HTMLElement {
  #turn = 0; #app = null; #stopListening = null;
  static observedAttributes = ["src", "publisher", "keep"];
  connectedCallback() { if (!this.shadowRoot) this.attachShadow({ mode: "open" }).innerHTML = SHELL; this.#$("run").onclick = () => this.run(); this.#fetch(); }
  disconnectedCallback() { this.#turn++; this.#close(); }
  attributeChangedCallback(_, a, b) { if (this.isConnected && this.shadowRoot && a !== b) this.#fetch(); }
  #$(id) { return this.shadowRoot.getElementById(id); }
  #close() { this.#stopListening?.(); this.#stopListening = null; this.#$("stage").replaceChildren(); }

  async #fetch() {
    const src = this.getAttribute("src"), turn = ++this.#turn;
    if (!src) return;
    try {
      const r = await fetch(src, { credentials: "omit" });
      if (!r.ok) throw new Error("the app file couldn't be loaded");
      const text = await r.text();
      if (turn === this.#turn) await this.load(text);
    } catch (e) { if (turn === this.#turn) this.#refuse(e); }
  }

  // Checks a package given as text. Resolves to true when it's safe to offer.
  async load(text) {
    const turn = ++this.#turn;
    this.#close(); this.#app = null; this.#$("run").hidden = this.#$("keep").hidden = true; this.#$("keep").removeAttribute("href"); this.#$("stop").hidden = true; this.#$("can").replaceChildren();
    try {
      if (text.length > MAX) throw new Error("the app file is too big");
      const pin = this.getAttribute("publisher");
      const { manifest: m, files } = await verifyPackage(text, pin ? { trustedPublisher: pin } : {});
      if (m.runtime !== "strict") throw new Error("only Strict apps can run inside a page");
      const print = (await sha256(utf8.encode(m.publisher))).slice(7, 23).match(/.{4}/g).join(" ");
      if (turn !== this.#turn) return false;
      this.#app = { manifest: m, code: new TextDecoder().decode(files[m.entry]) };
      const caps = m.capabilities ?? {}, wants = ["camera", "microphone", "location", "notifications"].filter((k) => caps[k]);
      this.#$("name").textContent = `${m.name ?? m.id} ${m.version}`;
      this.#$("who").textContent = `Signature checked. Signer ${print}${pin ? ", as this page expects" : ", not one this page named"}`;
      this.#$("can").replaceChildren(...[
        "It can't go online, use the camera or read this page.",
        caps.storage?.local ? `Here, what you type is forgotten when you leave, and this page could read it. ${this.hasAttribute("keep") ? "Press Keep this app" : "Open the app in PWX"} to use it for real.` : "It keeps nothing.",
        (caps.network?.connect?.length || wants.length) ? `In PWX it also asks for: ${[...(caps.network?.connect ?? []), ...wants].join(", ")}.` : null,
      ].filter(Boolean).map((t) => Object.assign(document.createElement("li"), { textContent: t })));
      this.#$("run").hidden = false;
      const href = this.hasAttribute("keep") ? keepLink(this.getAttribute("keep"), text) : null;
      if (href) { this.#$("keep").href = href; this.#$("keep").hidden = false; }
      this.setAttribute("state", "checked");
      this.dispatchEvent(new CustomEvent("pwx-checked", { bubbles: true, detail: { manifest: m } }));
      if (this.hasAttribute("open")) await this.run();
      return true;
    } catch (e) { if (turn === this.#turn) this.#refuse(e); return false; }
  }

  #refuse(e) {
    this.#close(); this.#app = null; this.#$("run").hidden = this.#$("keep").hidden = true; this.#$("keep").removeAttribute("href");
    const why = { signature: "the signature isn't right, or it's signed by someone else", files: "a file inside it was changed", manifest: "its description isn't valid", json: "the file is damaged", package: "it isn't a PWX app" }[e.code] ?? e.message;
    this.#$("name").textContent = "This app was stopped"; this.#$("who").textContent = ""; this.#$("can").replaceChildren();
    this.#$("stop").textContent = `It didn't run, because ${why}.`; this.#$("stop").hidden = false;
    this.setAttribute("state", "stopped");
    this.dispatchEvent(new CustomEvent("pwx-stopped", { bubbles: true, detail: { why, code: e.code ?? null } }));
  }

  async run() {
    const app = this.#app, turn = this.#turn;
    if (!app) return;
    const scheme = await workerKind();
    if (turn !== this.#turn) return;
    if (!scheme) return this.#refuse(new Error("this page's security settings block it"));
    const runtime = scheme === "data:" ? RUNTIME : RUNTIME_BLOB, csp = await frameCsp(runtime, scheme);
    if (turn !== this.#turn) return;
    this.#close(); this.#$("run").hidden = true;
    const grants = { storage: app.manifest.capabilities?.storage?.local === true }, store = memoryStore();
    const frame = document.createElement("iframe");
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("allow", "camera 'none'; microphone 'none'; geolocation 'none'");
    frame.title = String(app.manifest.name ?? app.manifest.id);
    frame.style.height = `${Math.min(Math.max(Number(this.getAttribute("height")) || 520, 200), 2000)}px`;
    frame.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><style>${STYLE}</style><script>${runtime}</script></head><body></body></html>`;
    let port = null;
    const ready = (e) => {
      if (port || e.source !== frame.contentWindow || e.data?.type !== "pwx-sealed-ready") return;
      const ch = new MessageChannel(); port = ch.port1;
      port.onmessage = ({ data: d }) => {
        if (d?.type === "connected") {
          clearTimeout(timer);
          port.postMessage({ type: "start", code: app.code, grants, mode: "passive", unsafe: false });
          this.setAttribute("state", "running");
          this.dispatchEvent(new CustomEvent("pwx-running", { bubbles: true }));
        }
        if (d?.type === "report") this.dispatchEvent(new CustomEvent("pwx-report", { detail: d.report }));
        if (d?.type === "store") {
          let reply;
          try { if (!grants.storage) throw new Error("storage not declared in the manifest"); reply = { ok: true, value: store(String(d.op), d.key, d.value) }; }
          catch (err) { reply = { ok: false, error: err.message }; }
          port.postMessage({ type: "store-result", rid: d.rid, ...reply });
        }
      };
      frame.contentWindow.postMessage({ type: "pwx-connect" }, "*", [ch.port2]);
    };
    const timer = setTimeout(() => this.#refuse(new Error("this page's security settings didn't let it start")), 15000);
    addEventListener("message", ready);
    this.#stopListening = () => { clearTimeout(timer); removeEventListener("message", ready); port?.close(); };
    this.#$("stage").append(frame);
  }
});
})();
