import { verifyPackage, buildHeaders, cmpVersion, canonicalize, sha256, strictParse, PwxError } from "/lib/pwx-verify.mjs";
import { library } from "/store.mjs";
import { TEST } from "/config.mjs";
import { checkReceipt } from "/lib/pwx-receipt.mjs";
import { LOG_TRUSTS } from "/log-trust.mjs";
import { launchSealed, eraseAppData } from "/sealed.mjs";
import { keyVerdict } from "/lib/pwx-keys.mjs";
import { diffAccess } from "/lib/pwx-capdiff.mjs";
import { ensureUnlocked, lock as lockVault, isUnlocked as vaultUnlocked, storeOp } from "/vault.mjs";
import { checkStatus, statusFor, sameHistory } from "/lib/pwx-status.mjs";
import { checkV1, checkV0Policy, mergePin, packageFormat, manifestView, PqxError } from "/lib/pqx/load.mjs";

const LOADER = location.origin;
// Hosted spike: each app gets its own origin from a fixed pool (ports stand in for per-app
// subdomains). The assignment is kept with the installed app, so it never changes.
// App origins follow from the loader's own address, so the same signed files work on any host:
//   test host  http://127.0.0.1:8100 -> http://127.0.0.1:8110 ... :8129 (20 origins)
//   real host  https://pwx.example   -> https://app1.pwx.example ... app4 (one subdomain each)
const HOSTED_POOL = location.hostname === "127.0.0.1"
  ? Array.from({ length: 20 }, (_, i) => `http://127.0.0.1:${8110 + i}`)
  : Array.from({ length: 4 }, (_, i) => `${location.protocol}//app${i + 1}.${location.host}`);
const $ = (id) => document.getElementById(id);
const state = (window.__pwx = { phase: "start", messages: [] });
const status = (t, cls = "") => { $("status").textContent = t; $("status").className = cls; };
const params = new URLSearchParams(location.search);
// Test switches exist only when the server provides a test config. Production builds (and
// pwx-local) ship TEST = false, so no link can change how the loader behaves.
const test = (name) => (TEST && params.has(name) ? params.get(name) : null);
const dev = test("dev") === "1";           // accept http/ws loopback hosts (test canary)
const mode = test("mode") ?? "";           // passed to leak-test apps
const guard = test("guard") === "1";       // inject the guard script
const unsafe = dev && test("unsafe") === "1"; // positive control: renderer allowlist off
if (!/^[a-z-]*$/.test(mode)) throw new PwxError("loader", "bad mode");
// Where an app's own home address points; it names the app's source when known, so a fresh
// home-screen copy (iPhone) can install it the same way.
const appHomeUrl = (r) => `/app/${r.id}/` + (/^[a-z0-9-]+$/.test(r.source ?? "") ? `?src=${r.source}` : "");
// An app's own home address, /app/<id>/, opens that app directly. It can be installed on its own,
// so the home screen shows the app, not the library. (The service worker gives the page that
// app's install manifest and icon.) An app opened any other way moves here once it runs.
let appHome = location.pathname.match(/^\/app\/([a-z0-9][a-z0-9.-]{0,99})\/$/)?.[1] ?? null;
const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;

// Quarantine Part 2: the hosted loader's service worker is a kernel that never changes. The
// worker that served this page, and whether this device already runs on the kernel, are noted
// before anything else, so a worker swapped in while the page starts is still caught. (A
// worker can't read or clear localStorage; only a page can.)
const startController = ("serviceWorker" in navigator && navigator.serviceWorker.controller) || null;
let kernelSeen = null;
try { kernelSeen = localStorage.getItem("pwx-kernel"); } catch {}
if (startController) navigator.serviceWorker.addEventListener("controllerchange", () => {
  if (kernelSeen || state.kernel) { state.swChange = "kernel"; lockdown(true); }
});
// A local loader (pwx-local) answers /__pwx/mode itself; the hosted loader's service worker
// answers it on the device, so asking never reaches a remote host after the first visit.
const modeReady = fetch("/__pwx/mode").then((r) => (r.ok ? r.json() : { local: false })).catch(() => ({ local: false }));
const loaderReady = modeReady.then((m) => {
  state.local = Boolean(m.local);
  if (m.local || !("serviceWorker" in navigator)) return null;
  return navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "all" })
    .then(() => navigator.serviceWorker.ready).catch(() => null);
});
state.loaderReady = loaderReady.then((r) => { state.offlineReady = Boolean(r); });

// ---------- loader updates (hosted tier) ----------
// The service worker holds the signed loader release and checks every file against it. Updates
// happen only from here, when the user asks; nothing checks the host in the background.
async function controller() {
  if (navigator.serviceWorker.controller) return navigator.serviceWorker.controller;
  await new Promise((resolve) => {
    navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true });
    setTimeout(resolve, 10000);
  });
  return navigator.serviceWorker.controller;
}
async function askSw(type) {
  const sw = await controller();
  if (!sw) return { ok: false, error: "the loader isn't installed for offline use" };
  return new Promise((resolve) => {
    const ch = new MessageChannel();
    const timer = setTimeout(() => resolve({ ok: false, error: "the loader's service worker didn't answer" }), 60000);
    ch.port1.onmessage = (m) => { clearTimeout(timer); resolve(m.data); };
    sw.postMessage({ type }, [ch.port2]);
  });
}
const updateMsg = (t, cls = "") => { $("update-msg").textContent = t; $("update-msg").className = cls; };
// The page and its worker come from the same signed release, but the browser swaps in a new
// sw.js only when its own cache allows (up to a day). After an update, fetch sw.js past that
// cache and let the browser install it now. The usual check (checkServiceWorkerChange) still
// locks the loader if that sw.js isn't the one the signed release names.
const WORKER = 2;
async function refreshWorker() {
  try {
    await fetch("/sw.js", { cache: "reload" });
    const reg = await navigator.serviceWorker.getRegistration();
    if (!reg) return false;
    const took = new Promise((resolve) => {
      navigator.serviceWorker.addEventListener("controllerchange", () => resolve(true), { once: true });
      setTimeout(() => resolve(false), 15000);
    });
    await reg.update();
    return (reg.installing || reg.waiting) ? await took : false;
  } catch { return false; }
}
async function showLoaderVersion() {
  const s = await askSw("status");
  if (s.ok && !s.kernel && s.worker !== WORKER && !state.locked) {
    let tried = null;
    try { tried = sessionStorage.getItem("pwx-worker-refresh"); } catch {}
    if (tried !== s.version) {
      try { sessionStorage.setItem("pwx-worker-refresh", s.version); } catch {}
      status("Finishing the loader update…");
      if (await refreshWorker() && !state.locked) return location.reload();
    }
  }
  if (s.ok && s.kernel) { state.kernel = s.kernel; try { localStorage.setItem("pwx-kernel", String(s.kernel)); } catch {} }
  state.loaderVersion = s.ok ? s.version : null;
  $("loader-version").textContent = s.ok ? `Loader ${s.version} (signed release).` : `Loader integrity: ${s.error}.`;
  $("loader-update").hidden = false;
}
$("update-check").addEventListener("click", async () => {
  $("update-apply").hidden = true;
  updateMsg("Checking the host for a signed loader update…");
  const r = (state.loaderCheck = await askSw("check-update"));
  if (!r.ok) return updateMsg(`Update refused: ${r.error}.`, "error");
  if (r.upToDate) return updateMsg(`Up to date (${r.version}).`);
  updateMsg(`Signed loader ${r.available} is available. Your apps and their data stay as they are.`);
  $("update-apply").hidden = false;
});
$("update-apply").addEventListener("click", async () => {
  updateMsg("Downloading the update and checking every file against its signature…");
  const r = (state.loaderApply = await askSw("apply-update"));
  if (!r.ok) return updateMsg(`Update refused: ${r.error}. You're still on ${state.loaderVersion}.`, "error");
  updateMsg("Installing the updated loader…");
  await refreshWorker();
  if (!state.locked) location.reload();
});
// The browser re-fetches sw.js from the host by itself and can't be stopped. When it brings a
// new one, compare it with what a signed release says sw.js should be, and say so if it isn't.
// (Advisory: a hostile host can serve this check a different copy than the browser got.)
async function checkServiceWorkerChange() {
  try {
    const body = new Uint8Array(await (await fetch("/sw.js", { cache: "no-store" })).arrayBuffer());
    const got = await sha256(body);
    const cur = await askSw("status");
    if (cur.ok && got === cur.sw) { state.swChange = "same"; return; }
    const next = await askSw("check-update");
    if (next.ok && next.sw === got) {
      state.swChange = "signed";
      updateMsg(`The loader's service worker was updated to match signed release ${next.available ?? next.version}.`);
      if (next.available) $("update-apply").hidden = false;
      return;
    }
    state.swChange = "unsigned";
    lockdown();
  } catch (err) { if (!state.swChange) state.swChange = "error"; }
}
// Lockdown: this page is still the verified loader, but the browser has accepted a service
// worker that no signed release matches. From here this page opens, installs, updates and
// removes nothing. It can't stop the replaced worker from serving the next page load, so it
// says so plainly.
function lockdown(kernel = false) {
  if (state.locked) return;
  state.locked = true;
  document.body.classList.remove("app-mode", "app-standalone", "show-facts");
  for (const id of ["library", "consent", "loader-update", "a2hs"]) $(id).hidden = true;
  showIntro(false);
  lockVault(); // drop the app-data keys: nothing on this page can read app data any more
  for (const f of document.querySelectorAll("iframe.bootstrap, #stage iframe, #vault")) f.remove();
  for (const el of document.querySelectorAll("button, input, a.btn")) { el.disabled = true; el.removeAttribute("href"); }
  const lines = [
    "PWX locked this loader.",
    kernel
      ? "The host replaced the loader's kernel (its service worker). PWX never changes the kernel; loader updates come only as signed releases. The host may be compromised."
      : "The host replaced the loader's service worker with one that no signed PWX release matches. The host may be compromised.",
    "Since then this page has opened, installed, updated and removed nothing. Your apps' data is still on this device, and each app's origin accepts only correctly signed packages from that app's own publisher.",
    "What to do: close this tab, and don't open this loader again until its operator explains the change. If you reopen it, the replaced loader will be running and this warning may not appear again.",
  ];
  $("lock").replaceChildren(...lines.map((t, i) => Object.assign(document.createElement(i ? "p" : "h2"), { textContent: t })));
  $("lock").hidden = false;
  status("Locked: the loader's service worker was replaced without a signed release.", "error");
}
state.vaultUnlocked = vaultUnlocked;
if (TEST) addEventListener("pwx-test-lockdown", () => lockdown(true)); // test builds only
loaderReady.then((reg) => {
  if (!reg) return;
  const onNewWorker = async () => {
    const w = reg.installing;
    // Quarantine Part 2: once the loader runs on the kernel, sw.js never changes, so any new
    // worker is an attack, signed release or not. (Only a pre-kernel worker is checked against
    // the release, which is how a device moves onto the kernel in the first place.)
    if (!state.kernel && !kernelSeen) { const s = await askSw("status"); if (s.ok && s.kernel) state.kernel = s.kernel; }
    if (state.kernel || kernelSeen) { state.swChange = "kernel"; return lockdown(true); }
    // Check as soon as the new worker exists, and again once it has taken over.
    checkServiceWorkerChange();
    w?.addEventListener("statechange", () => { if (w.state === "activated") checkServiceWorkerChange(); });
  };
  reg.addEventListener("updatefound", onNewWorker);
  // A new worker that arrived before this listener did (the browser checks for one as the page loads).
  if (startController && (reg.installing || reg.waiting)) onNewWorker();
  showLoaderVersion();
});

// Local mode gives every app its own origin. Allocation changes state, so it's a POST that
// pwx-local accepts only from this page's own origin.
async function appOrigin(id, record) {
  if (!state.local) {
    if (record.origin) return record.origin;
    const taken = new Set((await library.list()).map((r) => r.origin).filter(Boolean));
    let h = 0x811c9dc5; for (const c of id) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
    for (let n = 0; n < HOSTED_POOL.length; n++) {
      const origin = HOSTED_POOL[(h + n) % HOSTED_POOL.length];
      if (!taken.has(origin)) { await library.put({ ...record, origin }); return origin; }
    }
    throw new PwxError("loader", "no free app origin");
  }
  const r = await fetch(`/__pwx/origin?id=${encodeURIComponent(id)}`, { method: "POST" });
  if (!r.ok) throw new PwxError("loader", "no app origin");
  const { origin, fresh } = await r.json();
  if (fresh) { location.reload(); await new Promise(() => {}); }
  return origin;
}

const enc = new TextEncoder();
const manifestHash = (m) => sha256(enc.encode(canonicalize(m)));
// A short, readable fingerprint of the publisher key, shown before every install.
async function fingerprint(publisher) {
  const b = (await sha256(enc.encode(publisher))).slice(7, 23);
  return b.match(/.{4}/g).join(" ");
}

// M4 soft mode: is this release in the public log? Checked offline from the receipt in the package.
// A missing or bad receipt is shown, never refused (yet).
async function logStatus(text, manifest) {
  if (manifest.pwx === "1") return null;   // v1 releases carry no log receipt yet (PQX-03, D12); their key history is checked instead
  const pkg = strictParse(text);
  if (!pkg.receipt) return { logged: false, reason: "no receipt" };
  try { return await checkReceipt(pkg.receipt, manifest, pkg.sig.key, LOG_TRUSTS); }
  catch (err) { return { logged: false, reason: err.message }; }
}
const when = (t) => new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const stampLine = (s) => s.stampedAt !== undefined
  ? ` Existed by ${when(s.stampedAt)}, by an outside clock (FreeTSA time stamp).`
  : s.stampError ? ` Its outside time stamp couldn't be checked (${s.stampError}).` : "";
const logLine = (s) => s.logged
  ? `In the public log: checked on this device, with ${s.witnesses} witness signatures.${stampLine(s)}`
  : `Not in the public log (${s.reason}). It can still be installed for now; later, PWX will refuse releases that aren't logged.`;

// ---------- publisher key history (M4 section 4) ----------
// May this package's signing key publish for its author? Uses the key events in the saved release
// status list and the time the release was logged (from its receipt). Refusals are for a key the
// history doesn't trust (yet), or one the publisher cut off with their recovery key.
const authorOf = (m) => m.author ?? m.publisher;
async function keyCheck(manifest, log, rs) {
  // The release's time counts only if its receipt is from the same log as the key history;
  // otherwise it's treated as unlogged (signed now).
  const loggedAt = log?.logged && rs?.origin && log.origin === rs.origin ? log.loggedAt : null;
  const v = await keyVerdict(rs?.keyEvents ?? [], authorOf(manifest), manifest.publisher, loggedAt, now());
  state.keyCheck = v.ok ? "ok" : "refused";
  return v;
}

// ---------- post-quantum packages (PQX-03c) ----------
// v1 packages are signed with Ed25519 and ML-DSA-65 (lib/pqx). Per publisher, this device keeps the
// highest policy and the latest key event it has seen proven, and never goes below them
// (lib/pqx/load.mjs): once a publisher has moved to post-quantum keys, its older-format packages
// are refused here, online or not.
const PINS_KEY = "pwx-pqx-pins";
function savedPins() { try { const v = JSON.parse(localStorage.getItem(PINS_KEY)); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; } catch { return {}; } }
function savePin(publisher, pin, replace = false) {
  try { localStorage.setItem(PINS_KEY, JSON.stringify(mergePin(savedPins(), publisher, pin, { replace }))); }
  catch { state.pinWriteFailed = true; }   // the library's own v1 records still act as a floor (verifyAny)
}
const PQX_WORDS = {
  PQX_ERR_DOWNGRADE_FORBIDDEN: "this publisher now signs with post-quantum keys; this package uses the older format, so PWX won't open it",
  PQX_ERR_OFFLINE_PROOF_MISSING: "this device has seen newer key changes from this publisher than it can check right now. Connect to the internet and try again",
  PQX_ERR_LINEAGE_BROKEN: "this publisher's key history doesn't match what this device saw before. Connect to the internet to check it",
  PQX_ERR_REVOKED_OR_UNTRUSTED: "it's signed by keys this publisher's key history doesn't trust (any more)",
  PQX_ERR_PQC_UNSUPPORTED: "it needs a kind of signature this version of PWX doesn't support yet",
  PQX_ERR_HASH_MISMATCH: "one of its files doesn't match what was signed",
  PQX_ERR_CLASSICAL_SIG_INVALID: "its signatures don't check out",
  PQX_ERR_PQC_SIG_INVALID: "its signatures don't check out",
};
const pqxRefusal = (e) => e instanceof PqxError
  ? Object.assign(new PwxError("signature", PQX_WORDS[e.code] ?? "the package is malformed"), { pqx: e.code })
  : e;
// Verify a package of either format. existing: the installed record (same app), or null.
// t: when the release counts as signed (an installed one keeps the time this device first verified it).
async function verifyAny(text, { existing = null, rs = null, t = now(), first = !existing } = {}) {
  if (packageFormat(text) === "v1") {
    let r;
    try { r = await checkV1({ text, status: rs, pins: savedPins(), existing, now: now(), t, trusts: LOG_TRUSTS, allowLoopbackHttp: dev }); }
    catch (e) { throw pqxRefusal(e); }
    savePin(r.publisher, r.pin, r.pinReplaced);
    state.pqx = { format: "v1", checkedOnline: r.checkedOnline };
    return { format: "v1", manifest: r.manifest, files: r.files, v1: r, checkedAt: rs?.checkedAt ?? null, first };
  }
  const { manifest, files } = await verifyPackage(text, { allowLoopbackHttp: dev, ...(existing ? { trustedAuthor: existing.author ?? existing.publisher } : {}) });
  let p;
  try { p = await checkV0Policy({ manifest, status: rs, pins: savedPins(), now: now() }); } catch (e) { throw pqxRefusal(e); }
  if (p.pin) savePin(authorOf(manifest), p.pin);
  state.pqx = { format: "v0", pendingUpgrade: p.pendingUpgrade };
  if (p.refusal) throw pqxRefusal(p.refusal);
  // Even if the pins were lost: an installed post-quantum app from this publisher means it moved.
  if ((await library.list()).some((r) => r.format === "v1" && (r.author ?? r.publisher) === authorOf(manifest))) {
    throw pqxRefusal(new PqxError("PQX_ERR_DOWNGRADE_FORBIDDEN"));
  }
  return { format: "v0", manifest, files, pendingUpgrade: p.pendingUpgrade };
}
const storedManifest = (r) => r.format === "v1"
  ? manifestView(strictParse(strictParse(r.text).statement))
  : strictParse(strictParse(r.text).manifest);
function signatureLines(v) {
  if (v.format === "v1") return ["Signed with Ed25519 + ML-DSA-65 (post-quantum hybrid).",
    v.v1.checkedOnline ? `Its publisher's key history was checked against the public log (known good as of ${when(v.checkedAt)}).`
      : v.first ? "First time on this device; not checked against the public log."
      : "Its publisher's key history hasn't been checked against the public log yet."];
  return ["Classical signature (Ed25519).",
    ...(v.pendingUpgrade ? [`This publisher is moving to post-quantum signatures: from ${when(v.pendingUpgrade.effectiveAt)}, PWX will accept only their new-format packages.`] : [])];
}

// ---------- release status (M4 section 5a) ----------
// The loader keeps a verified copy of the public log's list of withdrawn and revoked releases,
// and when it last checked. Opening an app uses that copy and never waits for the network; the
// list is refreshed in the background at most once a day. It downloads the whole list, so no
// request reveals which apps are on this device, and never accepts an older list than it has.
const DAY = 86400000, STALE_DAYS = 30, STATUS_KEY = "pwx-release-status";
const clockShift = TEST ? Number(test("clock") ?? 0) * DAY : 0; // test builds: pretend days passed
const now = () => Date.now() + clockShift;
function savedStatus() { try { const v = JSON.parse(localStorage.getItem(STATUS_KEY)); return v && Number.isFinite(v.checkedAt) ? v : null; } catch { return null; } }
// At most one request a day reaches the host, even when it fails (a host without a list isn't
// asked again on every launch). An attempt made offline reaches no one, so it doesn't count:
// a device that reconnects checks straight away.
const ATTEMPT_KEY = "pwx-release-status-attempt";
async function refreshStatus({ force = false } = {}) {
  const saved = savedStatus();
  if (!force && saved && now() - saved.checkedAt < DAY) return saved;
  let tried = 0; try { tried = Number(localStorage.getItem(ATTEMPT_KEY)) || 0; } catch {}
  if (!force && now() - tried < DAY) return saved;
  // Two copies of the same list: from the log host, and from a public mirror (docs/ONE-HISTORY.md).
  // Each is checked in full (the whole log, against the witnessed root and against what this
  // device saw before). If both answer they must tell the same history, or neither is used.
  // Either one alone is enough when the other is down.
  const get = async (url) => {
    const res = await fetch(url, { cache: "no-store" });
    try { localStorage.setItem(ATTEMPT_KEY, String(now())); } catch {}
    if (!res.ok) throw new Error(`${url.startsWith("/") ? "the public log" : new URL(url).host} answered ${res.status}`);
    return checkStatus(await res.json(), LOG_TRUSTS, saved?.root ? saved : null);
  };
  const host = await get("/log/status.json").then((v) => ({ v }), (e) => ({ e }));
  const origin = host.v?.origin ?? saved?.origin;
  const trusts = LOG_TRUSTS.filter((t) => (origin ? t.origin === origin : !TEST || t.mirrors?.every((m) => m.startsWith("/"))));
  let mirror = { e: new Error("no mirror") };
  for (const url of trusts.flatMap((t) => t.mirrors ?? [])) { mirror = await get(url).then((v) => ({ v }), (e) => ({ e })); if (mirror.v) break; }
  state.statusSources = host.v && mirror.v ? "both" : host.v ? "host" : mirror.v ? "mirror" : "none";
  let v = host.v ?? mirror.v;
  if (host.v && mirror.v) {
    v = await sameHistory(host.v, mirror.v);
    if (!v) {
      state.statusRefresh = "fork";
      try { localStorage.setItem(FORK_KEY, String(now())); } catch {}
      forkNotice();
      return saved;
    }
  }
  if (!v) { state.statusRefresh = String((host.e ?? mirror.e)?.message ?? "no list"); return saved; }
  const next = { checkedAt: now(), origin: v.origin, size: v.size, root: v.root, entries: v.entries, keyEvents: v.keyEvents.map(({ entry, loggedAt }) => ({ entry, loggedAt })),
    pqxKeyEvents: (v.pqxKeyEvents ?? []).map(({ entry, sig, loggedAt }) => ({ entry, sig, loggedAt })) };
  try { localStorage.setItem(STATUS_KEY, JSON.stringify(next)); } catch {}
  state.statusRefresh = "ok";
  // Host and mirror agree again (or one is down and the other extends what this device had).
  if (host.v && mirror.v) { try { localStorage.removeItem(FORK_KEY); } catch {} state.fork = false; }
  return next;
}
// A disagreement between the log's host and its mirror is kept on the device and shown at every
// launch, until a later check finds them agreeing again (docs/ONE-HISTORY.md).
const FORK_KEY = "pwx-log-fork";
const FORK_MSG = "The public log's host and its public mirror disagree about the log's history. This device keeps the release information it had, and apps run as before. Please report this to ALTRU.";
function forkNotice() {
  let seen = null; try { seen = localStorage.getItem(FORK_KEY); } catch {}
  if (!seen) return false;
  state.fork = true;
  status(FORK_MSG, "error");
  return true;
}
function ago(ms) {
  const d = Math.max(0, now() - ms), m = 60000, h = 60 * m;
  if (d < 2 * m) return "just now";
  if (d < h) return `${Math.round(d / m)} minutes ago`;
  if (d < DAY) return `${Math.round(d / h)} hours ago`;
  const days = Math.round(d / DAY);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}
const statusLine = (s) => s ? `Release status checked against the public log ${ago(s.checkedAt)}.` : "Release status not checked against the public log yet.";
const isStale = (s) => !s || now() - s.checkedAt > STALE_DAYS * DAY;
function statusNotice(entry) {
  if (!entry) return null;
  const said = entry.message ? ` The publisher says: "${entry.message}"` : "";
  return entry.reason === "revoked"
    ? `The publisher revoked this version as unsafe, so it won't start.${said} Its data is still on this device.`
    : `The publisher withdrew this version.${said}${entry.replacement ? ` Version ${entry.replacement} replaces it.` : ""}`;
}
// Asks once before opening an app whose status hasn't been checked for a long time.
function confirmStale(s) {
  return new Promise((resolve) => {
    const make = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls, textContent: text });
    const box = make("div", "panel stale-check", "");
    const open = make("button", "btn", "Open anyway"), wait = make("button", "btn", "Not now");
    open.id = "stale-open"; wait.id = "stale-wait"; open.type = wait.type = "button";
    box.append(make("p", "confirm-title", s ? `This app's release status was last checked ${ago(s.checkedAt)}.` : "This app's release status hasn't been checked yet."),
      make("p", "muted", "Connect to the internet to check it's still safe, or open it anyway."), open, " ", wait);
    $("stage").append(box);
    state.phase = "stale-check";
    open.addEventListener("click", () => { box.remove(); resolve(true); });
    wait.addEventListener("click", () => { box.remove(); resolve(false); });
  });
}

function describe(m, fp, log, sig = null) {
  const c = m.capabilities ?? {};
  const hosts = c.network?.connect ?? [];
  return [
    `${m.name ?? m.id} ${m.version}`,
    m.pwx === "1" ? `Publisher ${fp}` : `Publisher key ${fp}`,
    ...(sig ? signatureLines(sig) : []),
    ...(log ? [logLine(log)] : []),
    hosts.length ? `Can send data to: ${hosts.join(", ")}` : "Cannot send data to any host.",
    // Spike finding: no engine enforces CSP "webrtc 'block'" for pages, and WebKit also
    // lets preconnect through. Strict apps run only in a worker, so neither applies.
    m.runtime === "strict"
      ? "Strict runtime: app code runs in a worker and can't touch the page, open connections from it, or use WebRTC."
      : "Warning: this browser can't fully block WebRTC (or preconnect, in Safari) for this app, so it could still reach other hosts that way.",
    ...["camera", "microphone", "location", "notifications"].filter((k) => c[k]).map((k) => `Can use ${k}`),
  ];
}
const INTRO = ["intro", "how", "why"];
const showIntro = (on) => { for (const id of INTRO) { const el = $(id); if (el) el.hidden = !on; } };
function showLines(lines) {
  showIntro(false);
  $("consent").hidden = false;
  $("consent").replaceChildren(...lines.map((line) => Object.assign(document.createElement("div"), { textContent: line, className: line.startsWith("Release status") ? "status-line" : "" })));
}

// An update that asks for more than the installed version (docs/CAPABILITIES.md, phase 1): the
// new access comes first, and needs its own yes, even in test builds. Saying no keeps the
// installed version, which goes on working. Both manifests are verified ones.
function confirmWiderUpdate(manifest, existing, diff) {
  const name = manifest.name ?? manifest.id;
  showLines([`${name} ${manifest.version} wants new access:`, ...diff.added.map((l) => `${l.text} (new)`),
    diff.kept.length ? `Everything else is the same as ${existing.version}.` : `${existing.version} had none of this.`,
    ...diff.removed.map((l) => `No longer: ${l.text.replace(/^Can /, "can ")}`)]);
  $("consent").classList.add("wider");
  state.phase = "consent-wider";
  state.updateAdds = diff.added.map((l) => l.key);
  return new Promise((resolve) => {
    const yes = Object.assign(document.createElement("button"), { id: "update-allow", className: "btn primary", type: "button", textContent: `Allow and update to ${manifest.version}` });
    const no = Object.assign(document.createElement("button"), { id: "update-keep", className: "btn", type: "button", textContent: `Keep ${existing.version}` });
    yes.addEventListener("click", (e) => { if (e.isTrusted) resolve(true); });
    no.addEventListener("click", () => resolve(false), { once: true });
    $("consent").append(yes, " ", no);
    status(`Review what ${name} ${manifest.version} adds before updating.`);
  }).finally(() => $("consent").classList.remove("wider"));
}

// Consent is a decision: nothing is installed until the user confirms (test builds auto-confirm).
function confirmInstall(manifest, fp, existing, log, sig = null) {
  showLines([existing ? `Update from ${existing.version}` : "Install this app?", ...describe(manifest, fp, log, sig)]);
  state.phase = "consent";
  if (TEST) return Promise.resolve(true);
  return new Promise((resolve) => {
    const yes = Object.assign(document.createElement("button"), { id: "install-confirm", className: "btn", type: "button", textContent: existing ? "Update" : "Install" });
    const no = Object.assign(document.createElement("button"), { id: "install-cancel", className: "btn", type: "button", textContent: "Cancel" });
    yes.addEventListener("click", () => resolve(true), { once: true });
    no.addEventListener("click", () => resolve(false), { once: true });
    $("consent").append(yes, " ", no);
    status("Review this app before installing it.");
  });
}

function waitFor(type, from) {
  return new Promise((resolve) => {
    const on = (e) => {
      if (e.origin !== from || e.data?.type !== type) return;
      removeEventListener("message", on); resolve(e);
    };
    addEventListener("message", on);
  });
}

// Install: verify, ask, then keep the signed package locally. The first install pins the
// publisher key; later versions must come from the same key, never go backwards, and a
// version number can't be reused for different content.
async function install(text, source = null) {
  if (state.locked) throw new PwxError("loader", "this loader is locked");
  // The status list first (newest within a few seconds, if this device has none from today): both
  // package formats check the publisher's key history in it.
  let rs = savedStatus();
  if (!rs || now() - rs.checkedAt >= DAY || test("check") === "now") rs = await Promise.race([refreshStatus({ force: true }), new Promise((r) => setTimeout(() => r(rs), 4000))]);
  const verified = await verifyAny(text, { rs });
  const { manifest } = verified;
  // v1: the exact signed statement (a re-sign for another key event or other keys is "different content").
  const hash = verified.format === "v1" ? await sha256(enc.encode(strictParse(text).statement)) : await manifestHash(manifest);
  const existing = await library.get(manifest.id);
  if (existing && (existing.author ?? existing.publisher) !== authorOf(manifest)) throw new PwxError("signature", "publisher changed");
  if (verified.format === "v0" && existing?.format === "v1") throw new PwxError("signature", PQX_WORDS.PQX_ERR_DOWNGRADE_FORBIDDEN);
  if (existing) {
    const order = cmpVersion(manifest.version, existing.version);
    if (order < 0) throw new PwxError("rollback", `${manifest.version} is older than installed ${existing.version}`);
    const prev = existing.manifestHash ?? await manifestHash(strictParse(strictParse(existing.text).manifest));
    if (order === 0 && prev !== hash) throw new PwxError("rollback", `version ${manifest.version} was already installed with different content`);
  }
  const unchanged = existing && existing.version === manifest.version;
  const log = (state.logStatus = await logStatus(text, manifest));
  // A Standard app's own origin pins the exact signing keys, so a key change can't install there
  // yet (SPEC 4.2, D17). Refuse here, before the library changes, so the installed version stays.
  // A v0 origin moves to v1 only when the v1 Ed25519 key is the key it pinned.
  if (existing && (manifest.runtime ?? "standard") !== "strict") {
    const newKeys = verified.format === "v1" ? verified.v1.keys.map((k) => k.kid).join(" ") : null;
    const same = verified.format === "v1"
      ? (existing.format === "v1" ? existing.keys?.map((k) => k.kid).join(" ") === newKeys : existing.publisher === `ed25519:${verified.v1.keys[0].key}`)
      : existing.publisher === manifest.publisher;
    if (!same) throw new PwxError("signature", "this Standard app is signed with a new key, which its app origin can't accept yet");
  }
  if (verified.format === "v0") {
    const kv = await keyCheck(manifest, log, rs);
    if (!kv.ok) throw new PwxError("signature", `this package can't be trusted: ${kv.reason}`);
  }
  // The installed version's manifest, as verified when it was installed (stored on this device).
  const diff = existing && !unchanged ? diffAccess(storedManifest(existing), manifest) : null;
  if (diff?.added.length) {
    if (!(await confirmWiderUpdate(manifest, existing, diff))) {
      state.updateDeclined = manifest.version;
      status(`Kept ${existing.name} ${existing.version}. Version ${manifest.version} wasn't installed.`);
      return existing.id; // the installed version opens as before
    }
  } else if (!unchanged && !(await confirmInstall(manifest, await fingerprint(manifest.publisher), existing, log, verified))) {
    throw new PwxError("loader", "install cancelled");
  }
  if (!existing) state.justInstalled = manifest.id;
  await library.put({ ...(existing ?? {}), id: manifest.id, name: manifest.name ?? manifest.id, version: manifest.version,
    publisher: manifest.publisher, author: authorOf(manifest), runtime: manifest.runtime ?? "standard", manifestHash: hash, text, installedAt: Date.now(),
    format: verified.format, verifiedAt: unchanged && existing.verifiedAt ? existing.verifiedAt : now(),
    ...(verified.format === "v1" ? { keys: verified.v1.keys } : { keys: undefined }),
    ...(source && /^[a-z0-9-]+$/.test(source) ? { source } : {}) });
  return manifest.id;
}

// Launch: re-verify the stored package from scratch every time, offline, then run it.
async function launch(id) {
  const record = await library.get(id);
  if (!record) throw new PwxError("loader", `${id} is not installed`);
  status("Verifying installed package…");
  if (state.locked) throw new PwxError("loader", "this loader is locked");
  // Release status: the saved copy, or (first time on this device only) a quick check.
  // A copy older than a day, or none: try a quick check first (a few seconds at most), so a device
  // that has just reconnected shows the current status rather than asking.
  let rs = savedStatus();
  if (!rs || now() - rs.checkedAt >= DAY || test("check") === "now") rs = await Promise.race([refreshStatus({ force: test("check") === "now" }), new Promise((r) => setTimeout(() => r(rs), 4000))]);
  // Verified again from scratch, offline: v1 against the publisher's key history at the time this
  // device first verified the release; v0 against the pinned author.
  let verified;
  // "First time on this device" (D8) still holds on the launch right after installing it here.
  const first = state.justInstalled === id; state.justInstalled = null;   // only the launch right after installing here
  try { verified = await verifyAny(record.text, { existing: record, rs, t: Math.min(record.verifiedAt ?? record.installedAt ?? now(), now()), first }); }
  catch (err) {
    if (!err.pqx) throw err;
    $("library").hidden = true;
    const why = `${record.name ?? id} ${record.version} won't start: ${err.message}. Its data is still on this device.`;
    showLines([`${record.name ?? id} ${record.version}`, why, statusLine(rs)]);
    state.phase = "key-refused"; state.error = err.pqx;
    return status(why, "error");
  }
  const { manifest, files } = verified;
  state.manifest = manifest; state.verified = verified;
  const entry = rs ? await statusFor(rs.entries, record, rs.keyEvents ?? [], now()) : null;
  state.releaseStatus = { checkedAt: rs?.checkedAt ?? null, reason: entry?.reason ?? null };
  if (entry?.reason === "revoked") {
    $("library").hidden = true;
    showLines([`${record.name ?? id} ${record.version}`, statusNotice(entry), statusLine(rs)]);
    state.phase = "revoked";
    return status(statusNotice(entry), "error");
  }
  // Key history, checked again at every launch: a key the publisher later reported stolen stops
  // the releases it signed after the theft, on every device that has the newer list.
  const kv = verified.format === "v1" ? { ok: true } : await keyCheck(manifest, await logStatus(record.text, manifest), rs);
  if (!kv.ok) {
    $("library").hidden = true;
    const why = `${record.name ?? id} ${record.version} won't start: ${kv.reason}. Its data is still on this device.`;
    showLines([`${record.name ?? id} ${record.version}`, why, statusLine(rs)]);
    state.phase = "key-refused";
    return status(why, "error");
  }
  // Ask only when this device has checked before and that check is old (a device that never
  // could check, like pwx-local today or a host without a status list, just says so in App facts).
  if (rs && isStale(rs) && !(await confirmStale(rs))) { state.phase = "stale-declined"; return showLibrary(); }
  // The test-only positive control (dev + unsafe, test builds only) still runs unprotected on an
  // app origin: a sealed frame always inherits this page's CSP, so it can't be a control.
  if (manifest.runtime === "strict" && !unsafe) return launchStrictSealed(id, record, manifest, files, rs, entry);
  const headers = buildHeaders(manifest, LOADER);
  state.headers = headers;
  const APP = await appOrigin(manifest.id, record);
  state.appOrigin = APP;
  $("library").hidden = true;
  state.logStatus = await logStatus(record.text, manifest);
  showLines([...describe(manifest, await fingerprint(manifest.publisher), state.logStatus, verified), statusLine(rs), ...(entry ? [statusNotice(entry)] : [])]);

  status("Installing verified files on the app origin…");
  // The app origin verifies the package again itself; it doesn't take files or headers from here.
  // For a v1 package it gets the public keys this loader resolved from the key history, checks both
  // signatures with them and pins them (D17).
  await bootstrapCall(APP, { type: "install", text: record.text, dev, guard, ...(verified.format === "v1" ? { keys: verified.v1.keys } : {}) }, "installed", "install-failed");

  status("Running app (sandboxed: no popups, no top navigation, no forms, no downloads).");
  addEventListener("message", (e) => { if (e.origin === APP) state.messages.push(e.data); });
  const app = document.createElement("iframe");
  app.className = "app";
  app.setAttribute("sandbox", "allow-scripts allow-same-origin");
  app.setAttribute("allow", "camera 'none'; microphone 'none'; geolocation 'none'");
  if (manifest.runtime === "strict") {
    app.src = `${APP}/__pwx/${unsafe ? "strict-unsafe" : "strict"}.html#entry=${encodeURIComponent(manifest.entry)}&mode=${mode || "passive"}`;
  } else {
    app.src = `${APP}/${manifest.entry}${mode ? "#" + mode : ""}`;
  }
  $("stage").append(app);
  const appName = record.name ?? manifest.name ?? id;
  await becomeAppPage({ ...record, id }, appName);
  state.phase = "running";
  afterRunning(record, id, appName, rs, entry);
}

// Once an app runs: its release-status notice, the install offer, and a background refresh of the
// status list; if that changes this app's status while it runs, say so (and stop a revoked app).
function afterRunning(record, id, appName, rs, entry) {
  if (entry) status(statusNotice(entry), "warn");
  forkNotice();
  offerAppInstall({ ...record, id }, appName);
  // Background refresh; if it changes this app's status while it runs, say so (and stop a revoked app).
  refreshStatus({ force: test("check") === "now" }).then(async (next) => {
    if (!next || next.checkedAt === rs?.checkedAt) return;
    const now2 = await statusFor(next.entries, record, next.keyEvents ?? [], now());
    state.releaseStatus = { checkedAt: next.checkedAt, reason: now2?.reason ?? null };
    // A key the publisher cut off while the app runs: stop it now, not only at the next launch.
    if (state.manifest) {
      // Both formats: the publisher's key history (v1), or whether a v0 publisher's move to hybrid is now in effect (v0).
      let kv = await verifyAny(record.text, { existing: record, rs: next, t: Math.min(record.verifiedAt ?? record.installedAt ?? now(), now()) })
        .then(() => ({ ok: true }), (err) => ({ ok: false, reason: err.message }));
      if (kv.ok && record.format !== "v1") kv = await keyCheck(state.manifest, await logStatus(record.text, state.manifest), next);
      if (!kv.ok) {
        for (const f of document.querySelectorAll("#stage iframe")) f.remove();
        state.phase = "key-refused";
        return status(`${appName} stopped: ${kv.reason}. Its data is still on this device.`, "error");
      }
    }
    const line = document.querySelector("#consent .status-line"); if (line) line.textContent = statusLine(next);
    if (!now2) return;
    if (now2.reason === "revoked") { for (const f of document.querySelectorAll("#stage iframe")) f.remove(); state.phase = "revoked"; }
    status(statusNotice(now2), now2.reason === "revoked" ? "error" : "warn");
  });
}

// Once an app runs, the page is that app's: its own address, install manifest, icon and name. So
// "Add to Home Screen" or "Install" saves the app, never the PWX page around it, and the page
// shows the app alone. The per-app files come from the hosted loader's service worker, so this
// needs it (pwx-local still links to the app's home address instead).
// Quarantine Part 1: a Strict app runs in a sealed frame built here from the verified package.
// No app origin, no app service worker, no bootstrap: its data is kept by this loader, per app.
async function launchStrictSealed(id, record, manifest, files, rs, entry) {
  let moving = null;
  state.appOrigin = "sealed";
  $("library").hidden = true;
  state.logStatus = await logStatus(record.text, manifest);
  showLines([...describe(manifest, await fingerprint(manifest.publisher), state.logStatus, state.verified), statusLine(rs), ...(entry ? [statusNotice(entry)] : [])]);
  status("Running app (sealed: no origin of its own, no network, no popups, no downloads).");
  const unlockName = String(record.name ?? manifest.name ?? id).slice(0, 80);
  const { started } = await launchSealed({ stage: $("stage"), manifest, files, mode: mode || "passive", unsafe,
    onReport: (r) => state.messages.push(r),
    unlock: async () => {
      if (state.locked) throw new Error("this loader is locked");
      await ensureUnlocked({ stage: $("stage"), appName: unlockName, onState: (v) => { state.vault = v; } });
      await (moving ??= moveLegacyData(id, unlockName).catch((err) => { state.moveError = String(err?.message ?? err); }));
    } });
  await started;
  const appName = record.name ?? manifest.name ?? id;
  await becomeAppPage({ ...record, id }, appName);
  state.phase = "running";
  afterRunning(record, id, appName, rs, entry);
}

async function becomeAppPage(r, name) {
  if (state.local || !("serviceWorker" in navigator) || !/^[a-z0-9][a-z0-9.-]{0,99}$/.test(r.id)) return;
  if (!(await controller())) return; // on a first visit the worker takes over a moment after "ready"

  const home = `/app/${r.id}/`;
  if (location.pathname !== home) {
    const q = new URLSearchParams(location.search);
    for (const k of ["pkg", "open", "src"]) q.delete(k);
    if (/^[a-z0-9-]+$/.test(r.source ?? "")) q.set("src", r.source);
    const qs = q.toString();
    history.replaceState(history.state, "", home + (qs ? `?${qs}` : ""));
    appHome = r.id;
    installPrompt = null; // an earlier prompt would install the PWX library, not this app
    $("install").hidden = true;
  }
  const set = (sel, attr, val) => document.querySelector(sel)?.setAttribute(attr, val);
  set('link[rel="manifest"]', "href", `${home}manifest.webmanifest`);
  set('link[rel="apple-touch-icon"]', "href", `${home}icon-180.png`);
  set('link[rel="icon"]', "href", `${home}icon-192.png`);
  set('link[rel="icon"]', "type", "image/png");
  set('meta[name="apple-mobile-web-app-title"]', "content", name);
  document.title = name;
  // App mode: the app fills the page. In a browser tab a thin strip names the app and links back
  // to PWX; opened from the home screen there's nothing but the app.
  document.body.classList.add("app-mode");
  if (standalone) document.body.classList.add("app-standalone");
  state.appMode = true;
  if (standalone) return;
  $("app-strip-name").textContent = name;
  for (const id of ["app-strip-home", "app-strip-name", "app-facts-btn"]) $(id).hidden = false;
  $("app-install").hidden = false;
}
$("app-facts-btn").addEventListener("click", () => {
  const on = document.body.classList.toggle("show-facts");
  $("app-facts-btn").setAttribute("aria-expanded", String(on));
});

// The bootstrap only listens to its parent, and only on a channel the parent hands it.
async function bootstrapCall(APP, msg, ok, failed, { keep = true, visible = false } = {}) {
  const boot = Object.assign(document.createElement("iframe"), { className: visible ? "bootstrap confirm" : "bootstrap", src: `${APP}/__pwx/bootstrap.html` });
  if (visible) boot.title = "Confirmation from the app's own origin";
  const booted = waitFor("bootstrap-ready", APP);
  $("stage").append(boot);
  await booted;
  // A confirmation box sits below the library; bring it into view so the person sees it.
  if (visible) boot.scrollIntoView({ block: "center" });
  const channel = new MessageChannel();
  const done = new Promise((resolve, reject) => {
    channel.port1.onmessage = (m) => {
      if (m.data?.type === ok) resolve();
      if (m.data?.type === failed) reject(new PwxError("loader", m.data.error));
    };
  });
  boot.contentWindow.postMessage({ type: "connect" }, APP, [channel.port2]);
  channel.port1.postMessage(msg);
  try { await done; } finally { if (!keep) boot.remove(); }
}

// Quarantine Part 3: a Strict app installed before sealed frames (0.4.x) kept its data on its own
// app origin. Once app data is unlocked, that origin offers to hand it over; only the user's
// click in that origin's own frame releases it. It goes straight into the encrypted store, and
// the origin then erases its copy. An origin still running an older bootstrap doesn't answer;
// its worker updates as the frame loads, so it's tried again a few seconds later, and the offer comes again next time.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function moveLegacyData(id, name) {
  const rec = await library.get(id);
  if (state.local || !rec?.origin || rec.dataMoved || !/^https?:\/\/[a-z0-9.:-]+$/.test(rec.origin)) return;
  const APP = rec.origin;
  for (let attempt = 0; attempt < 3; attempt++) {
    state.moveTries = attempt + 1;
    const boot = Object.assign(document.createElement("iframe"), { className: "bootstrap confirm", src: `${APP}/__pwx/bootstrap.html`,
      title: `Confirmation from the address ${name} used before` });
    const booted = Promise.race([waitFor("bootstrap-ready", APP), sleep(10000)]);
    $("stage").prepend(boot);
    try {
      if (!(await booted)) { state.moveError = "the earlier address didn't load"; return; }
      const ch = new MessageChannel(), inbox = [];
      let wake = null;
      ch.port1.onmessage = (m) => { inbox.push(m.data); wake?.(); };
      const next = (ms) => inbox.length ? Promise.resolve(inbox.shift())
        : new Promise((resolve) => { const t = ms ? setTimeout(() => { wake = null; resolve(null); }, ms) : null; wake = () => { clearTimeout(t); wake = null; resolve(inbox.shift()); }; });
      boot.contentWindow.postMessage({ type: "connect" }, APP, [ch.port2]);
      ch.port1.postMessage({ type: "export", id });
      let m = await next(4000);
      if (!m) { boot.remove(); await sleep(3000); continue; }
      if (m.type === "export-asking") {
        state.vault = "move-asking";
        boot.scrollIntoView({ block: "center" });
        m = await next(0);
      }
      if (m?.type === "export-failed") throw new Error(m.error);
      if (m?.type !== "exported" || !Array.isArray(m.entries)) throw new Error("the earlier address didn't hand over the data");
      // All or nothing: if any entry can't be kept here, the earlier copy stays as it is.
      let kept = 0;
      for (const [key, value] of m.entries) {
        try { await storeOp(id, "put", key, value); kept++; }
        catch (err) { throw new Error(`couldn't move ${key}: ${err.message}; the earlier copy is untouched`); }
      }
      if (kept) {
        ch.port1.postMessage({ type: "moved" });
        const w = await next(15000);
        if (w?.type !== "wiped") throw new Error("the data moved, but the earlier copy wasn't erased");
      }
      // The origin stays in the record, so it isn't handed to another app while its pin remains.
      const fresh = await library.get(id);
      if (fresh) await library.put({ ...fresh, dataMoved: true });
      state.moved = kept;
      state.vault = "unlocked";
      return;
    } finally { boot.remove(); }
  }
  // Still the older bootstrap: browsers refresh an origin's worker at least once a day, so the
  // offer comes on a later launch. Say so, so an empty app doesn't look like lost data.
  state.moveError = "the earlier address hasn't updated yet";
  const note = Object.assign(document.createElement("p"), { id: "move-note", className: "move-note",
    textContent: `${name} kept data at the address it used before, and it's still on this device. PWX offers to move it here when that address has updated, within a day. Nothing is lost.` });
  const ok = Object.assign(document.createElement("button"), { type: "button", className: "btn small", textContent: "OK" });
  ok.addEventListener("click", () => note.remove());
  note.append(" ", ok);
  $("stage").prepend(note);
}

// Sealed apps: the loader keeps their data, so it asks here. Same wording and safeguards as the
// app-origin box: the button stays off for a moment, and only a real click counts.
function confirmRemove(r) {
  return new Promise((resolve, reject) => {
    const make = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls, textContent: text });
    const box = make("div", "panel confirm-remove", "");
    const erase = make("button", "btn btn-danger", "Erase this app and its data");
    const keep = make("button", "btn", "Keep it");
    erase.type = keep.type = "button"; erase.disabled = true;
    box.append(make("p", "confirm-title", `Erase ${r.name ?? r.id} (${r.id}) and all its data from this device?`),
      make("p", "muted", "This can't be undone."), erase, " ", keep);
    $("stage").append(box); box.scrollIntoView({ block: "center" });
    setTimeout(() => { erase.disabled = false; }, 1000);
    erase.addEventListener("click", (e) => { if (e.isTrusted) { box.remove(); resolve(); } });
    keep.addEventListener("click", (e) => { if (e.isTrusted) { box.remove(); reject(new PwxError("loader", "remove cancelled")); } });
  });
}

// Remove: wipe the app's origin first, then forget the app. If the wipe fails the app stays
// installed, so its origin is never handed to another app with data still in it.
async function removeApp(r) {
  if (state.locked) throw new PwxError("loader", "this loader is locked");
  if (r.runtime === "strict") {
    status(`To remove ${r.name}, confirm in the box below.`);
    state.phase = "remove-confirm";
    await confirmRemove(r);
    // Installed before sealed frames: its earlier address still holds its pin (and its data, if
    // never moved in), and only that address can erase it, after its own confirmation.
    if (r.origin && !state.local) {
      status(`${r.name} used another address before. Confirm below to clear that too, so it can be reused.`);
      await bootstrapCall(r.origin, { type: "wipe" }, "wiped", "wipe-failed", { keep: false, visible: true });
    }
    await eraseAppData(r.id);
    await library.remove(r.id);
    state.removed = (state.removed ?? []).concat(r.id);
    return;
  }
  const APP = await appOrigin(r.id, r);
  // The app's own origin asks the user; this page can't answer for them.
  status(`To remove ${r.name}, confirm in the box below. It comes from the app's own origin, so only you can approve erasing its data.`);
  state.phase = "remove-confirm";
  await bootstrapCall(APP, { type: "wipe" }, "wiped", "wipe-failed", { keep: false, visible: true });
  await library.remove(r.id);
  state.removed = (state.removed ?? []).concat(r.id);
}

// Library: installed apps, all local. Opening one makes no network request.
async function showLibrary() {
  const apps = (await library.list()).sort((a, b) => a.name.localeCompare(b.name));
  $("apps").replaceChildren(...apps.map((r) => {
    const li = document.createElement("li");
    const name = Object.assign(document.createElement("strong"), { textContent: `${r.name} ${r.version}` });
    const meta = Object.assign(document.createElement("span"), { className: "meta", textContent: ` ${r.runtime} runtime${r.format === "v1" ? ", post-quantum signature" : ""}` });
    const open = Object.assign(document.createElement("a"), { className: "btn", textContent: "Open", href: `/?open=${encodeURIComponent(r.id)}` });
    open.setAttribute("aria-label", `Open ${r.name}`);
    const del = Object.assign(document.createElement("button"), { className: "btn", textContent: "Remove", type: "button" });
    del.setAttribute("aria-label", `Remove ${r.name}`);
    del.addEventListener("click", async () => {
      try { await removeApp(r); await showLibrary(); }
      catch (err) {
        if (/cancelled$/.test(err.message)) { status(`Kept ${r.name}. Nothing was erased.`); state.phase = "remove-cancelled"; }
        else { status(`Couldn't remove ${r.name}: ${err.message}. It's still installed.`, "error"); state.phase = "remove-failed"; }
      }
    });
    li.append(name, meta, " ", open, " ", del);
    if (/^[a-z0-9][a-z0-9.-]{0,99}$/.test(r.id) && !standalone) {
      const home = Object.assign(document.createElement("a"), { className: "btn quiet", textContent: "Add to home screen", href: appHomeUrl(r) });
      home.setAttribute("aria-label", `Put ${r.name} on your home screen`);
      li.append(" ", home);
    }
    return li;
  }));
  $("empty").hidden = apps.length > 0;
  $("library").hidden = false;
  showIntro(true);
  status(apps.length ? "Your apps. They open without any network connection." : "No apps installed yet.");
  forkNotice();
  state.phase = "library";
  state.apps = apps.map((r) => r.id);
}

// Sideload: install a .pwx file from disk. Same verification and consent as any install.
$("file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0]; if (!file) return;
  try {
    const id = await install(await file.text());
    await showLibrary();
    status(`Installed ${id} from a file.`);
  } catch (err) {
    state.error = err.code ?? "error";
    status(`Rejected: ${err.message}`, "error");
  }
  e.target.value = "";
});

// ---------- Add to Home Screen guide ----------
// On iPhone, adding PWX to the Home Screen replaces an App Store. Teach it once, in Safari only:
// not in other browsers (Chrome, Firefox, Edge and in-app browsers can't or don't add it the same
// way), not on other devices, and not when the loader already runs from the Home Screen.
const A2HS_SEEN = "pwx-a2hs-seen";
function a2hsApplies() {
  const ua = navigator.userAgent;
  if (!/\biPhone\b/.test(ua) || !/\bSafari\//.test(ua)) return false;
  if (/\b(CriOS|FxiOS|EdgiOS|OPiOS|GSA|DuckDuckGo|FBAN|FBAV|Instagram|Line\/|MicroMessenger)\b/.test(ua)) return false;
  return !(navigator.standalone === true || matchMedia("(display-mode: standalone)").matches);
}
function showA2hsGuide() {
  // Not on an app's own home address: there the page offers to install that app, not PWX.
  if (appHome) return;
  try {
    if (!a2hsApplies() || localStorage.getItem(A2HS_SEEN)) return;
    localStorage.setItem(A2HS_SEEN, "1"); // shown once: it won't come back, dismissed or not
  } catch { return; } // no storage, so no way to show it only once: stay quiet
  $("a2hs").hidden = false;
  state.a2hs = "shown";
  $("a2hs-close").addEventListener("click", () => { $("a2hs").hidden = true; state.a2hs = "dismissed"; });
}
showA2hsGuide();

async function main() {
  await loaderReady;
  if (!params.get("pkg") && !params.get("open") && !appHome) refreshStatus({ force: test("check") === "now" }).then((s) => { state.statusCheckedAt = s?.checkedAt ?? null; });
  const name = params.get("pkg"), open = appHome ?? params.get("open");
  if (appHome && !(await library.get(appHome))) {
    // A home-screen app can start with an empty library (iPhone keeps each home-screen app's
    // storage separate). If its address names where it came from, install it from there, with
    // the same checks and the same consent as any install, and only if it's the same app.
    const src = params.get("src");
    if (src && /^[a-z0-9-]+$/.test(src)) {
      status("Downloading and verifying package…");
      const res = await fetch(`/packages/${src}.pwx.json`);
      if (!res.ok) throw new PwxError("loader", `download failed (${res.status})`);
      const text = await res.text();
      const pkgId = packageFormat(text) === "v1" ? strictParse(strictParse(text).statement)?.app?.id : strictParse(strictParse(text).manifest).id;
      if (pkgId !== appHome) throw new PwxError("loader", "that package is a different app");
      return launch(await install(text, src));
    }
    await showLibrary();
    return status("That app isn't in your PWX library on this device anymore. Open another app below, or install it again from its publisher.", "error");
  }
  if (name) {
    if (!/^[a-z0-9-]+$/.test(name)) throw new PwxError("loader", "bad ?pkg=");
    status("Downloading and verifying package…");
    const res = await fetch(`/packages/${name}.pwx.json`);
    if (!res.ok) throw new PwxError("loader", `download failed (${res.status})`);
    return launch(await install(await res.text(), name));
  }
  if (open) return launch(open);
  return showLibrary();
}

// Install: offer the browser's own install prompt where it has one; elsewhere on a phone, say how.
// On the front page that installs the library. On an app's home address it installs that app
// alone, with its own name and icon; from anywhere else a running app links to its home address.
const installUi = (prefix) => ({ box: $(`${prefix}install`), btn: $(`${prefix}install-btn`), hint: $(`${prefix}install-hint`) });
let installPrompt = null;
function sayInstall(ui, text) { ui.hint.textContent = text; ui.hint.hidden = false; ui.box.hidden = false; }
function howToInstall(ui, what) {
  const ua = navigator.userAgent;
  if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) {
    // The illustrated guide already says this; don't show the same step twice.
    if (state.a2hs === "shown" && !appHome) return;
    sayInstall(ui, `To put ${what} on your home screen: tap Share, then Add to Home Screen.`);
  } else if (/Android/.test(ua)) {
    setTimeout(() => { if (!installPrompt && ui.btn.hidden) sayInstall(ui, `To install ${what}: open your browser's menu and tap Install app or Add to Home screen.`); }, 3000);
  }
}
function setupInstall() {
  if (standalone) return;
  // The page can turn from the front page into an app's page, so look up the right UI each time.
  const current = () => installUi(appHome ? "app-" : "");
  addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault(); installPrompt = e;
    if (appHome && state.phase !== "running") return; // shown once the app is running
    const ui = current(); ui.btn.hidden = false; ui.hint.hidden = true; ui.box.hidden = false;
  });
  addEventListener("appinstalled", () => {
    installPrompt = null;
    const ui = current(); ui.btn.hidden = true; ui.hint.hidden = true;
    if (!appHome) ui.box.hidden = true; // an app's strip stays: it names the app
  });
  for (const prefix of ["", "app-"]) {
    const ui = installUi(prefix);
    ui.btn.addEventListener("click", async () => {
      if (!installPrompt) return;
      const p = installPrompt; installPrompt = null; ui.btn.hidden = true;
      p.prompt();
      const choice = await p.userChoice.catch(() => null);
      if (choice?.outcome !== "accepted") sayInstall(ui, "Not installed. You can install later from your browser's menu.");
    });
  }
  if (!appHome) howToInstall(current(), "PWX");
}
setupInstall();
function offerAppInstall(r, name) {
  const id = r.id;
  if (standalone || state.locked) return;
  const ui = installUi("app-");
  if (appHome) {
    ui.btn.textContent = `Install ${name} on this device`;
    if (installPrompt) { ui.btn.hidden = false; ui.box.hidden = false; }
    howToInstall(ui, name);
    return;
  }
  if (!/^[a-z0-9][a-z0-9.-]{0,99}$/.test(id)) return;
  const link = $("app-install-link");
  link.textContent = `Put ${name} on your home screen`;
  link.href = appHomeUrl(r);
  link.hidden = false; ui.box.hidden = false;
}

main().catch((err) => {
  state.phase = "rejected";
  state.error = err.code ?? "error";
  status(`Rejected: ${err.message}`, "error");
});
