// Installs an app's files into this origin's cache. It does NOT trust the loader for them:
// the loader hands over the signed package, and this page verifies the signature and every
// file itself, computes the CSP itself, and holds this origin's own pin (app id, publisher key,
// version). So even a loader that has been replaced can only install a genuine package from the
// same publisher, never an older one, and never another app's code next to this app's data.
// v1 (post-quantum hybrid) packages (PQX-03, decision D17): the loader hands over the two public keys
// it resolved from the publisher's key history; this page checks both signatures with them itself
// and pins the publisher and the two key IDs. Later packages must use the same keys. A v0 pin moves
// to v1 only if the v1 package's Ed25519 key is the v0 key pinned here; and once v1, never back.
// It works only inside a frame. Its CSP frame-ancestors (sent by the server and re-applied by
// the service worker) lets only the loader frame it. Instructions arrive only on a
// MessageChannel port the parent hands over; nothing is read from the URL.
(() => {
  if (window.parent === window) {
    document.title = "PWX";
    return; // opened as a tab: do nothing
  }
  const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript", mjs: "text/javascript", css: "text/css", json: "application/json", wasm: "application/wasm", svg: "image/svg+xml", png: "image/png" };
  const GUARD = '<script src="/__pwx/guard.js"></script>';
  const ready = navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "all" }).then(() => navigator.serviceWorker.ready);
  const lib = import("/__pwx/verify.mjs");
  // Test builds only: the service worker says whether this is one. The loader can't.
  const isTest = ready.then((reg) => new Promise((resolve) => {
    const ch = new MessageChannel();
    const timer = setTimeout(() => resolve(false), 3000);
    ch.port1.onmessage = (m) => { clearTimeout(timer); resolve(m.data?.test === true); };
    reg.active.postMessage({ type: "pwx-test" }, [ch.port2]);
  })).catch(() => false);
  let connected = false;

  // This origin's pin. Opened and closed per use, so it never blocks a wipe.
  async function pinStore(mode, fn) {
    const db = await new Promise((ok, no) => {
      const r = indexedDB.open("pwx-origin", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("pin");
      r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
    });
    try {
      return await new Promise((ok, no) => {
        const t = db.transaction("pin", mode);
        const q = fn(t.objectStore("pin"));
        t.oncomplete = () => ok(q.result); t.onerror = () => no(t.error);
      });
    } finally { db.close(); }
  }

  const b64dec = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function verifyEither(text, keys, allowLoopbackHttp) {
    const { verifyPackage, strictParse } = await lib;
    let isV1 = false;
    try { const p = strictParse(text); isV1 = p !== null && typeof p === "object" && !Array.isArray(p) && Object.hasOwn(p, "format"); } catch { isV1 = false; }
    if (!isV1) return { ...(await verifyPackage(text, { allowLoopbackHttp })), v1: null };
    if (!Array.isArray(keys) || keys.length !== 2) throw new Error("a v1 package needs the publisher's two public keys");
    const handed = new Map();
    for (const k of keys) {
      if (!k || typeof k.kid !== "string" || typeof k.alg !== "string" || typeof k.key !== "string" || handed.has(k.kid)) throw new Error("bad public keys");
      handed.set(k.kid, { alg: k.alg, key: k.key });
    }
    const { verifyPackageV1 } = await import("/__pwx/lib/pqx/package.mjs");
    // Each key must hash to the key ID the signed statement names (checked in verifyPackageV1).
    const r = await verifyPackageV1(text, { allowLoopbackHttp, resolveKey: async ({ kid, alg }) => { const k = handed.get(kid); return k && k.alg === alg ? b64dec(k.key) : null; } });
    const ed = r.statement.keys.find((k) => k.alg === "ed25519");
    return { manifest: { pwx: "1", ...r.app, publisher: r.publisher, files: r.statement.files }, files: r.files,
      v1: { kids: r.statement.keys.map((k) => k.kid), ed25519: handed.get(ed.kid).key } };
  }

  async function installPackage({ text, dev, guard, keys }, loaderOrigin) {
    if (typeof text !== "string") throw new Error("expected a signed package");
    const { buildHeaders, cmpVersion, canonicalize, sha256 } = await lib;
    await ready;
    let verified;
    try { verified = await verifyEither(text, keys, dev === true && (await isTest)); }
    catch (err) { throw new Error(err?.code ? `${err.code}` : String(err?.message ?? err)); }
    const { manifest, files, v1 } = verified;
    const manifestHash = await sha256(new TextEncoder().encode(canonicalize(manifest)));
    const pin = await pinStore("readonly", (s) => s.get("app"));
    if (pin) {
      if (pin.id !== manifest.id) throw new Error(`this origin belongs to ${pin.id}, not ${manifest.id}`);
      if (v1) {
        const same = pin.kids
          ? pin.publisher === manifest.publisher && pin.kids.join(" ") === v1.kids.join(" ")
          : pin.publisher === `ed25519:${v1.ed25519}`;            // v0 -> v1: the pinned key vouches for the switch
        if (!same) throw new Error("publisher changed");
      } else {
        if (pin.kids) throw new Error("this app moved to post-quantum signatures; an older-format package can't replace it");
        if (pin.publisher !== manifest.publisher) throw new Error("publisher changed");
      }
      const order = cmpVersion(manifest.version, pin.version);
      if (order < 0) throw new Error(`${manifest.version} is older than installed ${pin.version}`);
      if (order === 0 && pin.manifestHash !== manifestHash) throw new Error(`version ${manifest.version} was already installed with different content`);
    }
    const headers = buildHeaders(manifest, loaderOrigin);
    await caches.delete("pwx-verified");
    const cache = await caches.open("pwx-verified");
    for (const [path, raw] of Object.entries(files)) {
      const ext = path.split(".").pop();
      // Optional guard: loader code placed ahead of the verified bytes, which are unchanged.
      let bytes = raw;
      if (guard && ext === "html") {
        const html = new TextDecoder().decode(raw);
        const at = html.search(/<head[^>]*>/i);
        const cut = at < 0 ? 0 : at + html.slice(at).indexOf(">") + 1;
        bytes = new TextEncoder().encode(html.slice(0, cut) + GUARD + html.slice(cut));
      }
      await cache.put("/" + path, new Response(bytes, {
        headers: { ...headers, "Content-Type": TYPES[ext] ?? "application/octet-stream" },
      }));
    }
    // grants: what the runtime may hand the app, read from the manifest verified just above.
    // The renderer reads them here, so neither the loader nor the app can widen them.
    const grants = { storage: manifest.capabilities?.storage?.local === true };
    await pinStore("readwrite", (s) => s.put({ id: manifest.id, publisher: manifest.publisher, version: manifest.version, manifestHash, grants, name: String(manifest.name ?? manifest.id).slice(0, 80),
      ...(v1 ? { kids: v1.kids } : {}) }, "app"));
  }

  // Remove: erase everything the app left on this origin, so the origin can be reused safely.
  // A database another tab still holds open blocks deletion; that fails the wipe (the loader
  // then keeps the app) instead of leaving data behind for the next app.
  function dropDatabase(name) {
    return new Promise((resolve, reject) => {
      const r = indexedDB.deleteDatabase(name);
      const timer = setTimeout(() => reject(new Error(`database ${name} is still open`)), 5000);
      r.onsuccess = () => { clearTimeout(timer); resolve(); };
      r.onerror = () => { clearTimeout(timer); reject(r.error); };
    });
  }
  async function wipe() {
    const names = new Set(["pwx-app-store", "pwx-origin"]);
    if (indexedDB.databases) for (const d of await indexedDB.databases()) if (d.name) names.add(d.name);
    for (const name of names) await dropDatabase(name);
    for (const key of await caches.keys()) await caches.delete(key);
    try { localStorage.clear(); sessionStorage.clear(); } catch {}
  }

  // Moving out (Quarantine Part 3): Strict apps now keep their data in the loader, encrypted.
  // Data an app kept here before goes to the loader only after the user's own click, here, the
  // same way as erasing. Only this origin's own app, and only if its manifest declared storage.
  function readStore() {
    return new Promise((ok, no) => {
      const r = indexedDB.open("pwx-app-store", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onerror = () => no(r.error);
      r.onsuccess = () => {
        const d = r.result, out = [];
        if (!d.objectStoreNames.contains("kv")) { d.close(); return ok(out); }
        const t = d.transaction("kv", "readonly");
        t.objectStore("kv").openCursor().onsuccess = (e) => { const c = e.target.result; if (c) { out.push([c.key, c.value]); c.continue(); } };
        t.oncomplete = () => { d.close(); ok(out); }; t.onerror = () => { d.close(); no(t.error); };
      };
    });
  }
  let exported = false;
  async function exportData(id) {
    const pin = await pinStore("readonly", (s) => s.get("app")).catch(() => null);
    if (!pin || pin.id !== id) throw new Error(`this origin doesn't hold ${id}`);
    const entries = pin.grants?.storage ? (await readStore()).filter(([k]) => typeof k === "string") : [];
    if (!entries.length) return []; // nothing to move, and nothing here gets erased
    await confirmBox(`Move the data for ${pin.name ?? pin.id} (${pin.id}) into the PWX loader on this device?`,
      "There it's encrypted, and only you can unlock it. The copy here is then erased.", "Move it", "Not now", "btn btn-primary");
    exported = true;
    return entries;
  }

  // Erasing needs the user's own click, here, on this origin. The loader can ask, but it can't
  // answer: it can't script this frame or click in it. So a loader that has been replaced can't
  // erase an app's data on its own. The button stays off for a moment, and where the browser
  // can tell (Chromium), a click is ignored while this box is covered or see-through.
  let asking = null;
  async function confirmWipe() {
    const pin = await pinStore("readonly", (s) => s.get("app")).catch(() => null);
    const what = pin ? `${pin.name ?? pin.id} (${pin.id})` : "the app on this origin";
    return confirmBox(`Erase ${what} and all its data from this device?`, "This can't be undone. Only you can approve it, here.",
      "Erase this app and its data", "Keep it", "btn btn-danger");
  }
  function confirmBox(title, text, yes, no, yesClass) {
    // One box at a time, each for its own action: a click on one box never approves another.
    if (asking) return Promise.reject(new Error("another confirmation is already open"));
    return (asking = (async () => {
      const make = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls, textContent: text });
      const box = make("div", "pwx-confirm", "");
      const note = make("p", "muted", text);
      const erase = make("button", yesClass, yes);
      const keep = make("button", "btn", no);
      erase.type = keep.type = "button"; erase.disabled = true;
      box.append(make("p", "pwx-confirm-title", title), note, erase, " ", keep);
      document.body.append(box);
      let seen = true; // browsers that can't report visibility: rely on the delay and the click
      if ("IntersectionObserver" in window) {
        new IntersectionObserver((entries) => {
          const e = entries[entries.length - 1];
          seen = e.isVisible === undefined ? e.isIntersecting : e.isVisible;
        }, { threshold: 1, trackVisibility: true, delay: 100 }).observe(box);
      }
      setTimeout(() => { erase.disabled = false; }, 1000);
      try {
        await new Promise((resolve, reject) => {
          erase.addEventListener("click", (e) => {
            if (!e.isTrusted) return;
            if (!seen) { note.textContent = "This box is covered or hidden, so the click was ignored."; return; }
            resolve();
          });
          keep.addEventListener("click", (e) => { if (e.isTrusted) reject(new Error("cancelled")); });
        });
      } finally { box.remove(); asking = null; }
    })());
  }

  addEventListener("message", (e) => {
    if (connected || e.source !== window.parent || e.data?.type !== "connect" || !e.ports[0]) return;
    connected = true;
    const port = e.ports[0], loaderOrigin = e.origin;
    port.onmessage = async (m) => {
      if (m.data?.type === "install") {
        try { await installPackage(m.data, loaderOrigin); port.postMessage({ type: "installed" }); }
        catch (err) { port.postMessage({ type: "install-failed", error: String(err?.message ?? err) }); }
      }
      if (m.data?.type === "export") {
        port.postMessage({ type: "export-asking" });
        try { port.postMessage({ type: "exported", entries: await exportData(String(m.data.id)) }); }
        catch (err) { port.postMessage({ type: "export-failed", error: String(err?.message ?? err) }); }
      }
      // After a move the user approved here: erase the copy left on this origin.
      // Only the moved data goes: the app's store. The pin stays, so this origin stays reserved.
      if (m.data?.type === "moved" && exported) {
        exported = false;
        try { await dropDatabase("pwx-app-store"); port.postMessage({ type: "wiped" }); }
        catch (err) { port.postMessage({ type: "wipe-failed", error: String(err?.message ?? err) }); }
      }
      if (m.data?.type === "wipe") {
        try { await confirmWipe(); await wipe(); port.postMessage({ type: "wiped" }); }
        catch (err) { port.postMessage({ type: "wipe-failed", error: String(err?.message ?? err) }); }
      }
    };
  });
  window.parent.postMessage({ type: "bootstrap-ready" }, "*");
})();
