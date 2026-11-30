// Quarantine Part 3: app data locked at rest.
// Sealed apps keep their data here, on the loader origin. Every value is encrypted with a data key
// that is never stored as it is: it's wrapped by a key only the user can supply, with a gesture, in
// this page. That's this device's unlock (a passkey with the WebAuthn PRF extension) or a
// passphrase, which is also the backup. The unwrapped keys live only in this page's memory, as
// non-extractable CryptoKeys, and are dropped when the page closes or locks down. So a worker the
// host swaps in finds only ciphertext, and has to get the user to unlock again, after the verified
// page has warned them. Key names are stored as HMACs, so they don't show either.

const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (buf) => { let s = ""; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const DB = "pwx-vault", OLD_DB = "pwx-app-data";
const PBKDF2_ITER = 600000;              // OWASP 2023 figure for PBKDF2-HMAC-SHA256
const MIN_PASS = 10;
const MAX_VALUE = 1 << 20;               // 1 MiB per value: a store for app state, not a file system
const WRAP_AAD = enc.encode("pwx-vault key v1");

// ---------- storage ----------
function openDb() {
  return new Promise((ok, no) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => { r.result.createObjectStore("meta"); r.result.createObjectStore("kv"); };
    r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
  });
}
async function tx(store, mode, fn) {
  const d = await openDb();
  try {
    return await new Promise((ok, no) => {
      const t = d.transaction(store, mode); const q = fn(t.objectStore(store));
      t.oncomplete = () => ok(q?.result); t.onerror = () => no(t.error); t.onabort = () => no(t.error);
    });
  } finally { d.close(); }
}
const range = (appId) => IDBKeyRange.bound([appId, ""], [appId, "￿"]);
const readMeta = () => tx("meta", "readonly", (s) => s.get("vault"));

// ---------- keys ----------
let keys = null;      // { data: AES-GCM, names: HMAC } while unlocked; null otherwise
let meta = null;      // the stored record: salts and wrapped copies of the data key, never the key
export const isUnlocked = () => keys !== null;
let skipped = 0; // records that failed to decrypt and were left out
export const skippedRecords = () => skipped;
export function lock() { keys = null; }

async function useDataKey(raw) {
  const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
  const how = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(info) });
  keys = {
    data: await crypto.subtle.deriveKey(how("pwx-vault data v1"), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
    names: await crypto.subtle.deriveKey(how("pwx-vault names v1"), base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]),
  };
  raw.fill(0);
}
async function passphraseKey(pass, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pass.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function prfKey(prf) {
  const base = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode("pwx-vault device v1") },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function wrap(wk, raw) {
  const iv = random(12);
  return { iv: b64(iv), ct: b64(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: WRAP_AAD }, wk, raw)) };
}
async function unwrap(wk, w) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(w.iv), additionalData: WRAP_AAD }, wk, unb64(w.ct)));
}

// ---------- this device's unlock (WebAuthn PRF) ----------
export async function deviceUnlockAvailable() {
  try {
    if (typeof PublicKeyCredential !== "function" || !isSecureContext) return false;
    return Boolean(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
  } catch { return false; }
}
async function prfEval(credId, salt) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: random(32), allowCredentials: [{ type: "public-key", id: credId }], userVerification: "required", timeout: 120000,
    extensions: { prf: { eval: { first: salt } } },
  } });
  const out = a?.getClientExtensionResults?.().prf?.results?.first;
  if (!out) throw new Error("this device's unlock can't protect data in this browser");
  return new Uint8Array(out);
}
async function enrollDevice(raw) {
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: "PWX" }, challenge: random(32), timeout: 120000,
    user: { id: random(16), name: "PWX app data", displayName: "PWX app data on this device" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "discouraged", userVerification: "required" },
    extensions: { prf: {} },
  } });
  if (!cred) throw new Error("no passkey was made");
  const salt = random(32);
  const wk = await prfKey(await prfEval(cred.rawId, salt));
  return { cred: b64(cred.rawId), salt: b64(salt), ...(await wrap(wk, raw)) };
}

// ---------- set up, unlock, reset ----------
async function create(pass) {
  const raw = random(32), salt = random(16);
  const record = { v: 1, salt: b64(salt), iter: PBKDF2_ITER, pass: await wrap(await passphraseKey(pass, salt, PBKDF2_ITER), raw), device: null };
  await tx("meta", "readwrite", (s) => s.put(record, "vault"));
  meta = record;
  const copy = raw.slice();
  await useDataKey(raw);
  await migratePlain();
  return copy; // kept by the caller only long enough to offer device unlock, then wiped
}
async function unlockWithPassphrase(pass) {
  const wk = await passphraseKey(pass, unb64(meta.salt), meta.iter);
  let raw;
  try { raw = await unwrap(wk, meta.pass); } catch { throw new Error("that passphrase doesn't unlock it"); }
  await useDataKey(raw);
}
async function unlockWithDevice() {
  const d = meta.device;
  const wk = await prfKey(await prfEval(unb64(d.cred), unb64(d.salt)));
  let raw;
  try { raw = await unwrap(wk, d); } catch { throw new Error("this passkey doesn't unlock it"); }
  await useDataKey(raw);
}
async function addDevice(raw) {
  const device = await enrollDevice(raw);
  meta = { ...meta, device };
  await tx("meta", "readwrite", (s) => s.put(meta, "vault"));
}
async function reset() {
  keys = null; meta = null;
  await new Promise((ok, no) => { const r = indexedDB.deleteDatabase(DB); r.onsuccess = ok; r.onerror = () => no(r.error); r.onblocked = ok; });
}

// Data a sealed app stored before encryption (branch builds 0.5.0-0.5.1) moves in, encrypted.
async function migratePlain() {
  if (indexedDB.databases && !(await indexedDB.databases()).some((d) => d.name === OLD_DB)) return;
  const entries = await new Promise((ok) => {
    const r = indexedDB.open(OLD_DB);
    r.onerror = () => ok([]);
    r.onsuccess = () => {
      const d = r.result;
      if (!d.objectStoreNames.contains("kv")) { d.close(); return ok([]); }
      const out = [], t = d.transaction("kv", "readonly");
      t.objectStore("kv").openCursor().onsuccess = (e) => { const c = e.target.result; if (c) { out.push([c.key, c.value]); c.continue(); } };
      t.oncomplete = () => { d.close(); ok(out); };
    };
  });
  for (const [[appId, key], value] of entries) await storeOp(appId, "put", key, value);
  await new Promise((ok) => { const r = indexedDB.deleteDatabase(OLD_DB); r.onsuccess = r.onerror = r.onblocked = ok; });
}

// ---------- app data ----------
async function nameOf(appId, key) {
  return b64(await crypto.subtle.sign("HMAC", keys.names, enc.encode(`${appId}\u0000${key}`)));
}
// Values are plain data (what JSON keeps exactly): anything else is refused at put, rather than
// coming back changed (a Map as {}, a Date as a string).
function plain(v, depth = 0) {
  if (depth > 64) return false;
  if (v === null || typeof v === "string" || typeof v === "boolean") return true;
  if (typeof v === "number") return Number.isFinite(v);
  if (Array.isArray(v)) return v.every((x) => plain(x, depth + 1));
  if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) return Object.values(v).every((x) => plain(x, depth + 1));
  return false;
}
// The associated data binds each value to its app and its key name, so a stored record can't be
// moved to another app or another key without failing to decrypt.
const aad = (appId, name) => enc.encode(`${appId}\u0000${name}`);
async function seal(appId, name, key, value) {
  if (!plain(value)) throw new Error("value must be plain data (objects, arrays, strings, numbers, booleans, null)");
  const text = JSON.stringify({ k: key, v: value });
  if (enc.encode(text).length > MAX_VALUE) throw new Error("value too large");
  const iv = random(12);
  return { iv: b64(iv), ct: b64(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(appId, name) }, keys.data, enc.encode(text))) };
}
async function open(appId, name, rec) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(rec.iv), additionalData: aad(appId, name) }, keys.data, unb64(rec.ct));
  return JSON.parse(dec.decode(pt));
}
// The caller makes sure the vault is unlocked first (ensureUnlocked).
export async function storeOp(appId, op, key, value) {
  if (!keys) throw new Error("app data is locked");
  if (op !== "all" && (typeof key !== "string" || key.length === 0 || key.length > 256)) throw new Error("bad key");
  if (op === "all") {
    // A record that doesn't decrypt (damaged or tampered) is skipped, not allowed to block the rest.
    const d = await openDb(), rows = [];
    try {
      await new Promise((ok, no) => {
        const t = d.transaction("kv", "readonly");
        t.objectStore("kv").openCursor(range(appId)).onsuccess = (e) => { const c = e.target.result; if (c) { rows.push([c.key[1], c.value]); c.continue(); } };
        t.oncomplete = ok; t.onerror = () => no(t.error);
      });
    } finally { d.close(); }
    const out = [];
    for (const [name, rec] of rows) { try { out.push((await open(appId, name, rec)).v); } catch { skipped++; } }
    return out;
  }
  const name = await nameOf(appId, key);
  if (op === "get") {
    const r = await tx("kv", "readonly", (s) => s.get([appId, name]));
    if (!r) return undefined;
    const got = await open(appId, name, r);
    if (got.k !== key) throw new Error("stored value doesn't belong to this key");
    return got.v;
  }
  if (op === "delete") return void await tx("kv", "readwrite", (s) => s.delete([appId, name]));
  if (op === "put") { const rec = await seal(appId, name, key, value); return void await tx("kv", "readwrite", (s) => s.put(rec, [appId, name])); }
  throw new Error("bad op");
}
// Remove: erase this app's data, and nothing else. Needs no key.
export const eraseAppData = (appId) => tx("kv", "readwrite", (s) => s.delete(range(appId)));
export const appDataCount = (appId) => tx("kv", "readonly", (s) => s.count(range(appId)));

// ---------- the unlock card ----------
// One card at a time, in the loader page (never in an app frame). Resolves once unlocked.
let asking = null;
export const vaultState = () => (keys ? "unlocked" : asking ? "asking" : "locked");
export function ensureUnlocked({ stage, appName, onState }) {
  if (keys) return Promise.resolve();
  return (asking ??= (async () => {
    meta = (await readMeta()) ?? null;
    const card = document.createElement("section");
    card.id = "vault"; card.className = "panel vault"; card.setAttribute("aria-live", "polite");
    stage.prepend(card);
    stage.classList.add("vault-asking"); // the app waits out of sight, so it can't look empty
    try {
      if (!meta) await setupFlow(card, appName, onState);
      else await unlockFlow(card, appName, onState);
    } finally { card.remove(); stage.classList.remove("vault-asking"); asking = null; }
    onState?.("unlocked");
  })());
}

const make = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
const field = (id, label, auto) => make("label", { className: "vault-field" }, label,
  make("input", { id, type: "password", autocomplete: auto, minLength: MIN_PASS, required: true, spellcheck: false }));
const button = (id, text, primary) => make("button", { id, type: "button", className: primary ? "btn primary" : "btn", textContent: text });
const busy = async (btns, msg, text, fn) => {
  for (const b of btns) b.disabled = true;
  msg.className = "muted"; msg.textContent = text;
  try { await fn(); } catch (err) { msg.className = "error"; msg.textContent = String(err?.message ?? err) + "."; throw err; } finally { for (const b of btns) b.disabled = false; }
};
const wait = (cb) => new Promise((resolve) => cb(resolve));

async function setupFlow(card, appName, onState) {
  onState?.("setup");
  const msg = make("p", { id: "vault-msg" });
  const go = button("vault-create", "Encrypt and continue", true);
  card.replaceChildren(
    make("h2", { textContent: `Lock the data for ${appName} on this device` }),
    make("p", { textContent: "PWX encrypts app data, so only you can open it, even if the loader's host is taken over. Choose a passphrase. It's also the backup if this device's unlock isn't there. Nobody can recover it for you." }),
    field("vault-pass", `Passphrase (at least ${MIN_PASS} characters)`, "new-password"),
    field("vault-pass2", "The same passphrase again", "new-password"), go, msg);
  const [p1, p2] = [card.querySelector("#vault-pass"), card.querySelector("#vault-pass2")];
  p1.focus();
  let raw;
  await wait((done) => {
    const submit = async () => {
      if (p1.value.length < MIN_PASS) { msg.className = "error"; msg.textContent = `Use at least ${MIN_PASS} characters.`; return; }
      if (p1.value !== p2.value) { msg.className = "error"; msg.textContent = "The two passphrases don't match."; return; }
      try { await busy([go], msg, "Encrypting…", async () => { raw = await create(p1.value); }); done(); } catch {}
    };
    go.addEventListener("click", submit);
    p2.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
  });
  try {
    if (!(await deviceUnlockAvailable())) return;
    onState?.("offer-device");
    const yes = button("vault-device", "Use this device's unlock", true), no = button("vault-skip", "Passphrase only");
    const m2 = make("p", { id: "vault-msg" });
    card.replaceChildren(make("h2", { textContent: "Unlock with this device next time?" }),
      make("p", { textContent: "Use your fingerprint, face or screen lock instead of typing the passphrase. The passphrase still works." }), yes, " ", no, m2);
    await wait((done) => {
      no.addEventListener("click", done);
      yes.addEventListener("click", async () => {
        try { await busy([yes, no], m2, "Follow your device's prompt…", () => addDevice(raw)); done(); } catch {}
      });
    });
  } finally { raw?.fill(0); }
}

async function unlockFlow(card, appName, onState) {
  onState?.("unlock");
  const msg = make("p", { id: "vault-msg" });
  const go = button("vault-unlock", "Unlock with passphrase", !meta.device);
  const forgot = make("button", { id: "vault-forgot", type: "button", className: "btn quiet small", textContent: "Forgot the passphrase?" });
  const kids = [make("h2", { textContent: `The data for ${appName} is locked` }),
    make("p", { textContent: "PWX keeps app data encrypted on this device. Unlock it each time you open the loader." })];
  let device = null;
  if (meta.device && (await deviceUnlockAvailable())) { device = button("vault-device-unlock", "Unlock with this device", true); kids.push(device); }
  kids.push(field("vault-pass", "Passphrase", "current-password"), go, " ", forgot, msg);
  card.replaceChildren(...kids);
  if (!device) card.querySelector("#vault-pass").focus();
  await wait((done) => {
    const pass = card.querySelector("#vault-pass");
    const viaPass = async () => { try { await busy([go, device].filter(Boolean), msg, "Unlocking…", () => unlockWithPassphrase(pass.value)); done(); } catch { pass.select(); } };
    go.addEventListener("click", viaPass);
    pass.addEventListener("keydown", (e) => { if (e.key === "Enter") viaPass(); });
    device?.addEventListener("click", async () => { try { await busy([go, device], msg, "Follow your device's prompt…", unlockWithDevice); done(); } catch {} });
    forgot.addEventListener("click", () => {
      const erase = make("button", { id: "vault-reset", type: "button", className: "btn btn-danger", textContent: "Erase all app data and start over", disabled: true });
      const keep = button("vault-keep", "Keep it");
      const box = make("div", { className: "vault-reset" },
        make("p", { textContent: "Without the passphrase or this device's unlock, nobody can open the data, including PWX. You can erase it all and start over. This can't be undone." }), erase, " ", keep);
      forgot.replaceWith(box); setTimeout(() => { erase.disabled = false; }, 1000);
      keep.addEventListener("click", () => box.replaceWith(forgot));
      erase.addEventListener("click", async (e) => {
        if (!e.isTrusted) return;
        await reset();
        try { await setupFlow(card, appName, onState); done(); } catch {}
      });
    });
  });
}
