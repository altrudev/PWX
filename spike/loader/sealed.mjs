// Quarantine Part 1: run a Strict app in a sealed frame instead of on an app origin.
// The frame is sandboxed without allow-same-origin, so its origin is opaque: no storage, no
// cookies, no access to this page or to other apps. Its only script is the sealed runtime,
// inlined, with its hash pinned in this page's CSP (by the signed loader release) and in the
// frame's own CSP. App data is kept here, on the loader origin, separately for each app, and
// only for apps whose verified manifest declares storage, and encrypted (vault.mjs).

const enc = new TextEncoder();
async function hashOf(text) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
  let s = ""; for (const b of d) s += String.fromCharCode(b);
  return "sha256-" + btoa(s);
}

// The runtime and its stylesheet come from this origin, served by the loader's service worker
// from the signed release. If either were changed, its hash wouldn't match the one pinned in
// this page's CSP and the browser would refuse to run it: the frame stays empty.
let parts = null;
const runtimeParts = () => parts ??= Promise.all(["/sealed-runtime.js", "/sealed.css"].map(async (p) => {
  const r = await fetch(p); if (!r.ok) throw new Error(`${p}: ${r.status}`); return r.text();
})).then(async ([js, css]) => ({ js, css, jsHash: await hashOf(js), cssHash: await hashOf(css) }));

const frameCsp = (p) => [
  "default-src 'none'", `script-src '${p.jsHash}'`, `style-src '${p.cssHash}'`, "worker-src data:", "img-src blob:",
  "connect-src 'none'", "font-src 'none'", "media-src 'none'", "frame-src 'none'", "manifest-src 'none'",
  "base-uri 'none'", "form-action 'none'",
].join("; ");

// ---------- app data ----------
// Kept per app on the loader origin, encrypted (vault.mjs, Quarantine Part 3).
import { storeOp, eraseAppData, appDataCount } from "/vault.mjs";
export { eraseAppData, appDataCount };

// ---------- the sealed frame ----------
// files: the package's verified files ({ path: Uint8Array }); manifest: the verified manifest.
// Returns the frame element (already in the page) and a promise for when the app has started.
export async function launchSealed({ stage, manifest, files, mode, unsafe, onReport, unlock }) {
  const p = await runtimeParts();
  const entry = files[manifest.entry];
  if (!entry) throw new Error("the package has no entry file");
  const code = new TextDecoder().decode(entry);
  const grants = { storage: manifest.capabilities?.storage?.local === true };
  const frame = document.createElement("iframe");
  frame.className = "app sealed";
  frame.setAttribute("sandbox", "allow-scripts");
  frame.setAttribute("allow", "camera 'none'; microphone 'none'; geolocation 'none'");
  frame.title = String(manifest.name ?? manifest.id);
  frame.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${frameCsp(p)}"><style>${p.css}</style><script>${p.js}</script></head><body></body></html>`;
  const started = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("the sealed runtime didn't start")), 15000);
    addEventListener("message", function ready(e) {
      if (e.source !== frame.contentWindow || e.data?.type !== "pwx-sealed-ready") return;
      removeEventListener("message", ready);
      const ch = new MessageChannel();
      ch.port1.onmessage = async (m) => {
        const d = m.data || {};
        if (d.type === "connected") {
          clearTimeout(timer);
          ch.port1.postMessage({ type: "start", code, grants, mode, unsafe });
          resolve();
        }
        if (d.type === "store") {
          try {
            if (!grants.storage) throw new Error("storage not declared in the manifest");
            await unlock(); // the user unlocks app data in this page, never in the app's frame
            ch.port1.postMessage({ type: "store-result", rid: d.rid, ok: true, value: await storeOp(manifest.id, String(d.op), d.key, d.value) });
          } catch (err) { ch.port1.postMessage({ type: "store-result", rid: d.rid, ok: false, error: String(err?.message ?? err) }); }
        }
        if (d.type === "report") onReport?.(d.report);
      };
      // The frame's origin is opaque, so it can't be named as a target; the port is only
      // handed to the frame this page created, checked by window reference above.
      frame.contentWindow.postMessage({ type: "pwx-connect" }, "*", [ch.port2]);
    });
  });
  stage.append(frame);
  return { frame, started };
}
