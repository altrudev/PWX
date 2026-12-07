// Release status: which releases their publishers have withdrawn or revoked (M4 section 5a), and
// every publisher key event (M4 section 4). The loader downloads the whole list from the public
// log, so no request reveals which apps a device has, and checks it here, on the device.
//
//   status = { checkpoint: signed note, leaves: [{ entry, sig, loggedAt }, ...every leaf, in order],
//              revocations: [...], keyEvents: [...] }
//
// Since 0.5.6 the list carries **every leaf of the log**, and the loader rebuilds the tree and
// checks its root against the witnessed checkpoint. So a host can't leave out a revocation or a
// recovery: the list is either the whole log the witnesses signed, or it's refused. With the
// device's previous root, it also checks the new log extends the old one. (revocations and
// keyEvents, each with an inclusion proof, stay in the file for loaders older than 0.5.6.)
// An entry whose signature fails is dropped. Whether a signer may revoke for an author, or make
// a key event, follows the author's key history (lib/pwx-keys.mjs), decided by the caller.
import { canonicalize, b64 } from "./pwx-verify.mjs";
import { leafHash, root as merkleRoot } from "./pwx-merkle.mjs";
import { verifyCheckpointNote } from "./pwx-note.mjs";
import { keyState, keyVerdict, keyId } from "./pwx-keys.mjs";

const te = new TextEncoder();
export const REASONS = new Set(["withdrawn", "revoked"]);
export const MAX_LEAVES = 200000;

async function verifySig(p, value, sig) {
  try {
    if (!p || p.alg !== "ed25519" || typeof p.key !== "string" || typeof sig !== "string") return false;
    const k = await crypto.subtle.importKey("raw", b64.dec(p.key), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, k, b64.dec(sig), te.encode(canonicalize(value)));
  } catch { return false; }
}

const text = (v, max) => (typeof v === "string" ? v.slice(0, max) : undefined);

// trusts: the logs this loader pins (a list). prev: what this device accepted before
// ({ origin, size, root }), or null. Returns { origin, size, root, entries, keyEvents, dropped }
// or throws if the list as a whole can't be trusted.
export async function checkStatus(status, trusts, prev = null) {
  if (!status || typeof status !== "object" || typeof status.checkpoint !== "string") throw new Error("not a release status list");
  if (!Array.isArray(status.leaves)) throw new Error("the release status list doesn't carry the whole log, so it can't prove nothing was left out");
  if (status.leaves.length > MAX_LEAVES) throw new Error("release status list is too long");
  const origin = status.checkpoint.slice(0, status.checkpoint.indexOf("\n"));
  const trust = [].concat(trusts).find((t) => t && t.origin === origin);
  if (!trust) throw new Error(`release status is from a log this loader doesn't know (${origin.slice(0, 80) || "none"})`);
  if (prev && prev.origin && prev.origin !== origin) throw new Error("the release status list comes from a different log than before");
  let cp;
  try { cp = await verifyCheckpointNote(status.checkpoint, trust); } catch (e) { throw new Error(`release status isn't witnessed (${e.message})`); }
  if (status.leaves.length !== cp.size) throw new Error("the release status list doesn't hold exactly the witnessed log");
  const hashes = [];
  for (const leaf of status.leaves) {
    if (!leaf || typeof leaf !== "object" || !Number.isSafeInteger(leaf.loggedAt)) throw new Error("the release status list holds a malformed entry");
    hashes.push(await leafHash(te.encode(canonicalize(leaf))));
  }
  if (b64.enc(await merkleRoot(hashes)) !== cp.root) throw new Error("the release status list isn't the log the witnesses signed");
  if (prev && Number.isSafeInteger(prev.size)) {
    if (cp.size < prev.size) throw new Error("the public log offered an older list than this device has");
    if (prev.root && b64.enc(await merkleRoot(hashes.slice(0, prev.size))) !== prev.root) throw new Error("the public log's history changed since this device last checked");
  }
  const entries = [], keyEvents = [], pqxKeyEvents = []; let dropped = 0;
  for (const [index, leaf] of status.leaves.entries()) {
    const e = leaf.entry;
    if (e?.type === "revoke") {
      const ok = REASONS.has(e.reason) && typeof e.app === "string" && typeof e.manifest === "string" && await verifySig(e.signer, e, leaf.sig);
      if (!ok) { dropped++; continue; }
      entries.push({ app: e.app, version: text(e.version, 64), manifest: e.manifest, key: e.signer.key, author: text(e.author, 100), reason: e.reason,
        message: text(e.message, 140), replacement: text(e.replacement, 64), loggedAt: leaf.loggedAt });
    } else if (e?.type === "key-event") {
      const ok = ["create", "rotate", "recover"].includes(e.op) && typeof e.author === "string" && await verifySig(e.signer, e, leaf.sig);
      if (!ok) { dropped++; continue; }
      keyEvents.push({ index, entry: e, loggedAt: leaf.loggedAt });
    } else if (e?.type === "pqx-key-event") {
      // PQX-03 v1 key events (lib/pqx/lineage.mjs checks them in full, signatures and history).
      // Here only the log's own entry signature, as for every entry.
      if (!(await verifySig(e.signer, e, leaf.sig))) { dropped++; continue; }
      pqxKeyEvents.push({ index, entry: e, sig: leaf.sig, loggedAt: leaf.loggedAt });
    }
  }
  return { origin: cp.origin, size: cp.size, root: cp.root, entries, keyEvents, pqxKeyEvents, dropped, hashes };
}

// The entry that applies to an installed app, if any: same app, same author, same manifest, and
// a revoke signed by a key the author's history allowed to sign then (or a committed recovery key).
// "revoked" outranks "withdrawn" if both exist.
export async function statusFor(entries, { id, publisher, author, manifestHash }, keyEvents = [], now = Date.now()) {
  const au = author ?? publisher;
  const mine = [];
  for (const e of entries) {
    if (e.app !== id || e.manifest !== manifestHash) continue;
    if ((e.author ?? `ed25519:${e.key}`) !== au) continue;
    if (!(await mayRevoke(keyEvents, au, e, now))) continue;
    mine.push(e);
  }
  return mine.find((e) => e.reason === "revoked") ?? mine.find((e) => e.reason === "withdrawn") ?? null;
}
async function mayRevoke(keyEvents, author, e, now) {
  if ((await keyVerdict(keyEvents, author, e.key, e.loggedAt, now)).ok) return true;
  // A recovery key (any the author committed to, now or before) may revoke too (M4 section 5).
  const st = await keyState(keyEvents, author, now);
  if (!st.created) return false;
  const committed = new Set(keyEvents.filter(({ entry: k }) => k.author === author && (k.op === "create" || k.op === "recover")).map(({ entry: k }) => k.recovery));
  return committed.has(await keyId({ key: e.key, alg: "ed25519" }));
}

// Two checked lists (from the log host and a mirror) tell the same history if the shorter one's
// root is the root of the longer one's first entries (docs/ONE-HISTORY.md). Returns the longer.
export async function sameHistory(a, b) {
  if (a.origin !== b.origin) return null;
  const [short, long] = a.size <= b.size ? [a, b] : [b, a];
  return b64.enc(await merkleRoot(long.hashes.slice(0, short.size))) === short.root ? long : null;
}
