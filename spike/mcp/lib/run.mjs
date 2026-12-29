// Runs an app in PWX's real sealed frame (loader/sealed.mjs and sealed-runtime.js, unchanged) in a
// browser with no network at all, tries the steps, and reports everything that was stopped.
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { loaderCsp } from "../../lib/pwx-sealed-csp.mjs";

const LOADER = fileURLToPath(new URL("../../loader/", import.meta.url)), HOME = "https://pwx-try.invalid";
const read = (f) => readFileSync(join(LOADER, f), "utf8");
// Stands in for the loader's encrypted store. It lasts for one test.
const VAULT = `const m = globalThis.__data ??= new Map();
export const eraseAppData = async () => m.clear(), appDataCount = async () => m.size;
export async function storeOp(app, op, key, value) {
  if (op === "all") return [...m.values()].map((v) => structuredClone(v));
  if (typeof key !== "string" || !key || key.length > 256) throw new Error("storage keys are text of 1 to 256 characters");
  if (op === "get") return structuredClone(m.get(key));
  if (op === "put") return void m.set(key, structuredClone(value));
  if (op === "delete") return void m.delete(key);
  throw new Error("unknown storage request");
}`;
const PAGE = `import { launchSealed } from "/sealed.mjs";
globalThis.open_ = async ({ manifest, code }) => {
  document.querySelector("iframe")?.remove();
  const r = await launchSealed({ stage: document.body, manifest, files: { [manifest.entry]: new TextEncoder().encode(code) }, mode: "passive", unsafe: false, unlock: async () => {} });
  await r.started;
};
globalThis.ready_ = true;`;

function savedBrowser() {
  const dir = process.env.PLAYWRIGHT_BROWSERS_PATH ?? join(homedir(), ".cache/ms-playwright");
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((d) => d.startsWith("chromium_headless_shell-")).sort().reverse().map((d) => join(dir, d, "chrome-headless-shell-linux64/chrome-headless-shell")).filter(existsSync);
}
async function browser() {
  const tries = process.env.PWX_BROWSER ? [{ executablePath: process.env.PWX_BROWSER }] : [{ channel: "chrome" }, { channel: "msedge" }, {}, ...savedBrowser().map((executablePath) => ({ executablePath }))];
  // The code being tried isn't signed yet, so the browser's own sandbox stays on.
  const chromiumSandbox = process.env.PWX_NO_BROWSER_SANDBOX !== "1";
  let last; for (const t of tries) try { return await chromium.launch({ ...t, headless: true, chromiumSandbox }); } catch (e) { if (/sandbox/i.test(e.message)) last = e; }
  if (last) throw new Error("The browser's own safety sandbox can't start on this computer, so the app wasn't run. The person can allow it, or set PWX_NO_BROWSER_SANDBOX=1 if they accept the risk.");
  throw new Error("No browser found to try the app in. The person needs Chrome or Edge, or PWX_BROWSER set to one.");
}

// One line added in front of the app for the test only: a refused request is reported even when the
// app hides the error.
const TELL = `addEventListener("securitypolicyviolation",(e)=>console.error("PWX-STOPPED "+e.effectiveDirective+" "+e.blockedURI));`;

const plain = (s) => String(s).replace(/data:text\/javascript[^\s)]*/g, "app/main.js").replace(/\x1b\[[0-9;]*m/g, "").slice(0, 400);

export async function run({ manifest, code, steps = [] }) {
  const b = await browser(), errors = [], blocked = new Set(), logs = [];
  const kill = setTimeout(() => b.close().catch(() => {}), 60000);
  try {
    const ctx = await b.newContext({ viewport: { width: 400, height: 700 }, serviceWorkers: "block", acceptDownloads: false, reducedMotion: "reduce" });
    const own = { "/": ["text/html", `<!doctype html><meta charset="utf-8"><title>PWX</title><link rel="stylesheet" href="/page.css"><body><script type="module" src="/page.mjs"></script>`],
      "/page.css": ["text/css", "html,body{margin:0;height:100%}iframe{display:block;border:0;width:100%;height:100%}"], "/page.mjs": ["text/javascript", PAGE], "/vault.mjs": ["text/javascript", VAULT],
      "/sealed.mjs": ["text/javascript", read("sealed.mjs")], "/sealed-runtime.js": ["text/javascript", read("sealed-runtime.js")], "/sealed.css": ["text/css", read("sealed.css")] };
    let started = false;
    await ctx.route("**/*", (r) => {
      const u = new URL(r.request().url()), f = u.origin === HOME && !started ? own[u.pathname] : null;
      if (f) return r.fulfill({ contentType: f[0], body: f[1], headers: { "Content-Security-Policy": loaderCsp(LOADER, "'self'") } });
      if (u.pathname !== "/favicon.ico") blocked.add(`a request to ${u.origin}`);
      return r.abort();
    });
    await ctx.routeWebSocket(/.*/, (ws) => { blocked.add(`a connection to ${ws.url()}`); ws.close(); });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(plain(e.message ?? e)));
    page.on("console", (m) => {
      const s = plain(m.text());
      if (s.startsWith("PWX-STOPPED ")) { const [, d, uri] = s.split(" "); blocked.add(d === "connect-src" || d === "script-src-elem" ? `going online (${uri})` : d === "script-src" ? "running code made from text" : `${d} ${uri}`); }
      else if (/Content Security Policy|violates the following/i.test(s)) blocked.add(s);
      else if (m.type() === "error") errors.push(s);
      else if (logs.length < 20) logs.push(s);
    });
    page.on("dialog", (d) => { blocked.add("a pop-up"); d.dismiss().catch(() => {}); });
    await page.goto(HOME + "/"); await page.waitForFunction(() => globalThis.ready_);
    const open = () => page.evaluate((a) => globalThis.open_(a), { manifest, code: TELL + code });
    await open(); started = true;
    const frame = () => page.frames().find((f) => f !== page.mainFrame());
    const settle = () => page.waitForTimeout(400);
    await settle();
    const first = async (list) => { const end = Date.now() + 2500; do { for (const l of list) { const n = await l.count(); for (let i = 0; i < n; i++) if (await l.nth(i).isVisible()) return l.nth(i); } await page.waitForTimeout(80); } while (Date.now() < end); return null; };
    const each = (f, how, name, more = {}) => [f[how](name, { ...more, exact: true }), f[how](name, more)];
    const button = (name) => { const f = frame(); return first([f.getByRole("button", { name, exact: true }), f.getByRole("checkbox", { name, exact: true }), f.getByRole("button", { name }), f.getByLabel(name, { exact: true }), f.getByText(name, { exact: true })]); };
    const field = (name) => { const f = frame(); return first([...each(f, "getByLabel", name), ...each(f, "getByPlaceholder", name)]); };
    const visible = async (text) => (await first([frame().getByText(text)])) !== null
      || (await frame().evaluate((t) => [...document.querySelectorAll("input,textarea")].some((e) => e.checkVisibility() && e.value.includes(t)), text));
    const results = [], layout = new Set();
    // Buttons and fields a phone user couldn't fully see: hidden past an edge or clipped by a box.
    const measure = async () => { for (const s of await frame().evaluate(() => [...document.querySelectorAll("button,input,textarea")].filter((e) => e.checkVisibility()).flatMap((e) => {
      const r = e.getBoundingClientRect(); let left = r.left, right = r.right, name = (e.getAttribute("aria-label") || e.textContent || e.placeholder || e.localName).trim().slice(0, 40);
      if (!r.width || !r.height) return [`${name}: has no size`];
      let lo = 0, hi = innerWidth;
      for (let p = e.parentElement; p; p = p.parentElement) if (getComputedStyle(p).overflowX !== "visible") { const b = p.getBoundingClientRect(); lo = Math.max(lo, b.left); hi = Math.min(hi, b.right); }
      return Math.min(right, hi) - Math.max(left, lo) < r.width - 2 ? [`${name}: cut off at the side`] : [];
    }))) layout.add(s); };
    await measure();
    const rejected = async () => { for (const r of await frame().evaluate(() => globalThis.__pwxRejected ?? [])) { const [op, why, name] = r.split(":"); blocked.add(why === "tag" ? `the element <${name}>` : why === "attr" ? `the attribute "${name}"` : why === "event" ? "listening for an event that isn't allowed" : `${op} ${name}`.trim()); } };
    for (const s of steps) {
      let ok = false, why = "";
      try {
        if (s.do === "click") { const l = await button(s.on ?? ""); if (l) { await l.click({ timeout: 2000 }); ok = true; } else why = "nothing on the screen has that name"; }
        else if (s.do === "type") { const l = await field(s.on ?? ""); if (l) { await l.fill(s.text ?? "", { timeout: 2000 }); ok = true; } else why = "no field has that label or placeholder"; }
        else if (s.do === "press") { const l = await field(s.on ?? ""); if (l) { await l.press(s.text || "Enter", { timeout: 2000 }); ok = true; } else why = "no field has that label or placeholder"; }
        else if (s.do === "see") { ok = await visible(s.text ?? ""); if (!ok) why = "it isn't on the screen"; }
        else if (s.do === "not-see") { await settle(); ok = (await frame().getByText(s.text ?? "").filter({ visible: true }).count()) === 0; if (!ok) why = "it's still on the screen"; }
        else if (s.do === "reopen") { await settle(); await rejected(); started = false; await open(); started = true; ok = true; }
      } catch (e) { why = plain(e.message).split("\n")[0]; }
      results.push({ ...s, ok, ...(why && { why }) });
      await settle(); await measure();
      if (!ok) break;
    }
    await rejected();
    const screen = await frame().locator("body").ariaSnapshot().catch(() => "");
    const shown = await frame().evaluate(() => document.body.childElementCount > 0);
    if (!shown) errors.push("Nothing appeared on the screen. Did the app call PwxUI.mount?");
    const picture = (await page.screenshot({ type: "png" })).toString("base64");
    const uniq = [...new Set(errors)].slice(0, 10);
    return { ok: !uniq.length && !blocked.size && !layout.size && results.every((r) => r.ok), errors: uniq, blocked: [...blocked].slice(0, 20), layout: [...layout].slice(0, 10), steps: results, notRun: steps.length - results.length, logs, screen: screen.slice(0, 6000), picture };
  } finally { clearTimeout(kill); await b.close().catch(() => {}); }
}
