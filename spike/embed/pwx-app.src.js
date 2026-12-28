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
