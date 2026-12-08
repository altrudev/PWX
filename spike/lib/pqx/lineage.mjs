// PQX v1 publisher key history (docs/PQX-03.md, slice 3b): key events, the history they build, and
// which keys may sign a release bound to a point in that history.
//
// A key event is a log entry { type: "pqx-key-event", signer, statement, sigs }:
//   statement (canonical v1 text, domain pwx:pqx:v1:publisher-key-event):
//     { v: 1, type: "publisher-key-event", publisher, seq, prev, op, policy: "v1-hybrid",
//       keys: [{ alg: "ed25519", key }, { alg: "ml-dsa-65", key }],      (base64 public keys)
//       recovery: "<key ID of the committed SLH-DSA-SHA2-128s recovery key>",
//       v0: { key }                          (v0-to-hybrid-upgrade only: the v0 key that authorises it)
//       recoveryKey, compromisedSince }      (recovery only: the SLH-DSA public key, a time in ms)
//   sigs: [{ alg, kid, sig }], exactly the keys the op requires (below), each over the statement.
//   signer: the Ed25519 key whose outer signature the log checks on append (one of the sigs' keys);
//           it only gets the entry into the log. Trust comes from the sigs.
//
// Ops (decisions D6, D7, D16; M4 section 4):
//   genesis              seq 0, publisher null; the new name is pwx1:<head of this event>.
//                        Signed by the new keys. In effect when logged.
//   v0-to-hybrid-upgrade seq 0, publisher ed25519:<v0 author>. Signed by a v0 key the v0 history
//                        trusts when logged, and by the new keys. In effect WAIT (7 days) after it's
//                        logged, unless a v0 recovery is logged in that time (then it's cancelled and
//                        the history may start again at seq 0).
//   hybrid-rotation      seq n. Signed by the pair in effect when logged and by the new keys; keeps
//                        the recovery commitment (only a recovery changes it, so a thief with the
//                        signing keys can't replace it). In effect WAIT after it's logged unless a
//                        recovery comes first.
//   recovery             seq n. Signed by the committed recovery key (recoveryKey must hash to it)
//                        and by the new keys. In effect at once; cancels every event still waiting;
//                        cuts off all earlier keys from compromisedSince (at most when it's logged).
//
// Log signer: genesis and recovery the new Ed25519 key, an upgrade its v0 key, a rotation the
// Ed25519 key in effect. buildLineage checks that entry signature too.
//
// Every event names the previous one (seq, prev = head of the previous event, head = base64url
// SHA-256 of the canonical statement). Events that don't fit are dropped, as in v0 key histories. A
// second, properly authorised event for a seq already taken means the history forked: the
// history is then refused (PQX_ERR_LINEAGE_BROKEN) until someone sorts it out.
import { canonicalize } from "../pwx-verify.mjs";
import { leafHash, verifyInclusion } from "../pwx-merkle.mjs";
import { verifyCheckpointNote } from "../pwx-note.mjs";
import { keyState, keyVerdict, WAIT } from "../pwx-keys.mjs";
import { PQX_ERR, PqxError, fail } from "./errors.mjs";
import { parseV1, canonicalBytesV1 } from "./canonical.mjs";
import { ALGS, LIMITS, keyIdV1, checkPublicKeyEncoding } from "./registry.mjs";
import * as provider from "./provider.mjs";
import { isObj, exactKeys, b64enc, b64dec, guarded, PUBLISHER_RE, HEAD_RE, KID_RE } from "./package.mjs";

export const DOMAIN = "pwx:pqx:v1:publisher-key-event";
export const ENTRY_TYPE = "pqx-key-event";
export { WAIT };
export const RECOVERY_ALG = "slh-dsa-sha2-128s";
const OPS = ["genesis", "v0-to-hybrid-upgrade", "hybrid-rotation", "recovery"];
const COMMON = ["v", "type", "publisher", "seq", "prev", "op", "policy", "keys", "recovery"];
const EXTRA = { "genesis": [], "v0-to-hybrid-upgrade": ["v0"], "hybrid-rotation": [], "recovery": ["recoveryKey", "compromisedSince"] };
const KEY_ALGS = ["ed25519", "ml-dsa-65"];
const M = PQX_ERR.MALFORMED_PAYLOAD;
const td = new TextDecoder("utf-8", { fatal: true }), te = new TextEncoder();
const sha = async (u) => new Uint8Array(await crypto.subtle.digest("SHA-256", u));
const b64url = (u) => b64enc(u).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function rawKey(alg, s, what) {
  const raw = b64dec(s, what);
  if (raw.length !== ALGS[alg].publicKey) fail(M, `${what} has the wrong length`);
  checkPublicKeyEncoding(alg, raw);
  return raw;
}

// ---------- one event ----------
// Structure and encodings only; who must sign depends on the history (applyEvent).
export async function parseKeyEvent(entry) {
  exactKeys(entry, ["type", "signer", "statement", "sigs"], ["type", "signer", "statement", "sigs"], "key event");
  if (entry.type !== ENTRY_TYPE) fail(PQX_ERR.DOMAIN_MISMATCH, "not a PQX key event");
  if (typeof entry.statement !== "string") fail(M, "statement must be text");
  const s = parseV1(entry.statement);
  const bytes = canonicalBytesV1(s);
  if (td.decode(bytes) !== entry.statement) fail(M, "statement is not in canonical form");
  if (!isObj(s) || typeof s.op !== "string" || !OPS.includes(s.op)) fail(M, "unknown key event");
  exactKeys(s, [...COMMON, ...EXTRA[s.op]], [...COMMON, ...EXTRA[s.op]], "key event statement");
  if (s.v !== 1) fail(M, "unsupported statement version");
  if (s.type !== "publisher-key-event") fail(PQX_ERR.DOMAIN_MISMATCH, "not a key event statement");
  if (s.policy === "v1-pqc") fail(PQX_ERR.PQC_UNSUPPORTED, "v1-pqc is recognised but not enabled yet");
  if (s.policy !== "v1-hybrid") fail(M, "unknown policy");
  if (!Number.isSafeInteger(s.seq) || s.seq < 0 || s.seq >= LIMITS.keyEventsPerPublisher) fail(M, "bad seq");
  const first = s.op === "genesis" || s.op === "v0-to-hybrid-upgrade";
  if (first ? (s.seq !== 0 || s.prev !== null) : (s.seq < 1 || typeof s.prev !== "string" || !HEAD_RE.test(s.prev))) fail(M, "bad seq or prev");
  if (s.op === "genesis") { if (s.publisher !== null) fail(M, "a genesis event names no publisher; its hash is the name"); }
  else if (typeof s.publisher !== "string" || !PUBLISHER_RE.test(s.publisher)) fail(M, "bad publisher");
  if (s.op === "v0-to-hybrid-upgrade" && !s.publisher.startsWith("ed25519:")) fail(M, "only a v0 publisher can upgrade");
  if (!Array.isArray(s.keys) || s.keys.length !== KEY_ALGS.length) fail(M, "keys must be one Ed25519 and one ML-DSA-65 key");
  const keys = [];
  for (const [i, k] of s.keys.entries()) {
    exactKeys(k, ["alg", "key"], ["alg", "key"], "key");
    if (k.alg !== KEY_ALGS[i]) fail(M, "keys must be one Ed25519 and one ML-DSA-65 key, in that order");
    const raw = rawKey(k.alg, k.key, "public key");
    keys.push({ alg: k.alg, raw, kid: await keyIdV1(k.alg, raw) });
  }
  if (typeof s.recovery !== "string" || !KID_RE.test(s.recovery) || !s.recovery.startsWith(`${RECOVERY_ALG}:`)) fail(M, "bad recovery commitment");
  const ev = { s, bytes, keys, head: b64url(await sha(bytes)) };
  ev.name = s.op === "genesis" ? `pwx1:${ev.head}` : s.publisher;
  if (s.op === "v0-to-hybrid-upgrade") {
    exactKeys(s.v0, ["key"], ["key"], "v0");
    ev.v0 = { alg: "ed25519", raw: rawKey("ed25519", s.v0.key, "v0 key"), key: s.v0.key };
  }
  if (s.op === "recovery") {
    ev.recoveryKey = { alg: RECOVERY_ALG, raw: rawKey(RECOVERY_ALG, s.recoveryKey, "recovery key") };
    if (!Number.isSafeInteger(s.compromisedSince) || s.compromisedSince < 0) fail(M, "bad compromisedSince");
  }
  if (!Array.isArray(entry.sigs) || entry.sigs.length > LIMITS.signaturesPerStatement) fail(M, "bad signature list");
  ev.sigs = new Map();
  for (const g of entry.sigs) {
    exactKeys(g, ["alg", "kid", "sig"], ["alg", "kid", "sig"], "signature");
    if (typeof g.alg !== "string" || !Object.hasOwn(ALGS, g.alg)) fail(M, "unknown signature algorithm");
    if (typeof g.kid !== "string" || !KID_RE.test(g.kid) || !g.kid.startsWith(`${g.alg}:`)) fail(M, "bad key ID");
    if (ev.sigs.has(g.kid)) fail(M, "duplicate signature");
    const sig = b64dec(g.sig, "signature");
    if (sig.length !== ALGS[g.alg].signature) fail(M, "signature has the wrong length");
    ev.sigs.set(g.kid, { alg: g.alg, sig });
  }
  exactKeys(entry.signer, ["alg", "key"], ["alg", "key"], "signer");
  if (entry.signer.alg !== "ed25519") fail(M, "the log signer must be Ed25519");
  ev.signerRaw = rawKey("ed25519", entry.signer.key, "signer");
  ev.signerKid = await keyIdV1("ed25519", ev.signerRaw);
  if (!ev.sigs.has(ev.signerKid)) fail(M, "the log signer isn't one of the event's signers");
  return ev;
}

// Exactly these keys must sign (a key named twice signs once), nobody else.
// The whole set is compared before any signature is checked (cheap), then classical signatures
// before post-quantum ones, so junk costs as little as possible.
async function checkSigs(ev, required) {
  const need = new Map();
  for (const r of required) need.set(await keyIdV1(r.alg, r.raw), r);
  for (const kid of ev.sigs.keys()) if (!need.has(kid)) fail(M, "signed by a key that has no part in this event");
  for (const [kid, r] of need) {
    const g = ev.sigs.get(kid);
    if (!g || g.alg !== r.alg) fail(ALGS[r.alg].kind === "classical" ? PQX_ERR.CLASSICAL_SIG_INVALID : PQX_ERR.PQC_SIG_INVALID, `${r.alg} signature missing`);
  }
  const order = [...need].sort(([, a], [, b]) => (ALGS[a.alg].kind === "classical" ? 0 : 1) - (ALGS[b.alg].kind === "classical" ? 0 : 1));
  for (const [kid, r] of order) await provider.verify({ alg: r.alg, publicKey: r.raw, signature: ev.sigs.get(kid).sig, domain: DOMAIN, message: ev.bytes });
}

// When did key kid of event seq stop being trusted, as far as this history knows by now? At the
// first later event in effect that leaves it out, or a recovery's cut-off.
function keyEnd(st, kid, seq, now) {
  let end = Infinity;
  for (const f of st.chain) if (f.seq > seq && !f.cancelled && f.effectiveAt <= now && !f.keys.some((x) => x.kid === kid)) end = Math.min(end, f.effectiveAt);
  for (const c of st.cuts) if (c.seq > seq) end = Math.min(end, c.since);
  return end;
}

// ---------- the history ----------
// The event in effect at time t: the latest one that took effect by t and wasn't cancelled.
function activeAt(st, t) {
  let a = null;
  for (const e of st.chain) if (!e.cancelled && e.effectiveAt <= t && (!a || e.effectiveAt > a.effectiveAt || (e.effectiveAt === a.effectiveAt && e.seq > a.seq))) a = e;
  return a;
}

// Check ev against the history st at log time t, then record it. Throws (and changes nothing)
// if it doesn't fit.
async function applyEvent(st, ev, t, v0Events, now) {
  const s = ev.s, rec = { seq: s.seq, head: ev.head, op: s.op, keys: ev.keys, recovery: s.recovery, loggedAt: t, effectiveAt: t, cancelled: false };
  if (s.op === "genesis") {
    if (st.chain.length) fail(M, "the history already started");
    await checkSigs(ev, ev.keys);
  } else if (s.op === "v0-to-hybrid-upgrade") {
    if (st.chain.length) fail(M, "the history already started");
    if (ev.signerKid !== await keyIdV1("ed25519", ev.v0.raw)) fail(M, "an upgrade is logged by its v0 key");
    // Judged only by the v0 events logged before the upgrade takes effect: until then a v0
    // recovery can cancel it, or take it away by cutting the v0 key off from before it was logged
    // (a stolen key can't upgrade). After that the v0 history has no say any more, so an old v0
    // recovery key can't undo a finished upgrade (independent review, 2026-12-07).
    rec.effectiveAt = t + WAIT;
    const asOf = Math.min(now, rec.effectiveAt);
    const v0Seen = v0Events.filter((e) => isObj(e) && Number.isSafeInteger(e.loggedAt) && e.loggedAt < rec.effectiveAt && e.loggedAt <= now);
    const v = await keyVerdict(v0Seen, s.publisher, ev.v0.key, t, asOf);
    if (!v.ok) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the v0 key that signed the upgrade isn't trusted");
    await checkSigs(ev, [ev.v0, ...ev.keys]);
    const v0 = await keyState(v0Seen, s.publisher, asOf);
    if (v0.recovered.some((r) => r.at >= t && r.at < rec.effectiveAt)) Object.assign(rec, { cancelled: true, cancelledBy: "v0-recovery" });
  } else {
    const a = activeAt(st, t);
    if (!a) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "no keys in effect for this publisher yet");
    if (s.op === "hybrid-rotation") {
      if (s.recovery !== a.recovery) fail(M, "a rotation can't change the recovery key");
      if (ev.signerKid !== a.keys[0].kid) fail(M, "a rotation is logged by the Ed25519 key in effect");
      await checkSigs(ev, [...a.keys, ...ev.keys]);
      rec.effectiveAt = t + WAIT;
    } else {
      if (await keyIdV1(RECOVERY_ALG, ev.recoveryKey.raw) !== a.recovery) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "not the committed recovery key");
      await checkSigs(ev, [ev.recoveryKey, ...ev.keys]);
      rec.since = Math.min(s.compromisedSince, t);
      for (const e of st.chain) if (!e.cancelled && e.effectiveAt > t) Object.assign(e, { cancelled: true, cancelledBy: `recovery ${s.seq}` });
      st.cuts.push({ seq: s.seq, at: t, since: rec.since });
    }
  }
  st.chain.push(rec);
}

// Cheap first look at an entry, before any key decoding or signature work: whose history it's in,
// which op and seq, and whether its log signer is the one that op needs (where the history says).
async function peek(entry, publisher) {
  if (!isObj(entry) || entry.type !== ENTRY_TYPE || typeof entry.statement !== "string" || entry.statement.length > LIMITS.statementBytes) return null;
  let s;
  try { s = parseV1(entry.statement); } catch { return null; }
  if (!isObj(s) || !Number.isSafeInteger(s.seq)) return null;
  const name = s.op === "genesis" ? `pwx1:${b64url(await sha(te.encode(entry.statement)))}` : s.publisher;
  return name === publisher ? { op: s.op, seq: s.seq, v0Key: isObj(s.v0) ? s.v0.key : undefined, signer: isObj(entry.signer) ? entry.signer.key : undefined } : null;
}
const expectedSignerOk = (pk, st, t) => {
  if (pk.op === "v0-to-hybrid-upgrade") return pk.signer === pk.v0Key;
  if (pk.op === "hybrid-rotation") { const a = st && activeAt(st, t); return Boolean(a) && pk.signer === b64enc(a.keys[0].raw); }
  return true;
};

async function outerSigOk(entry, raw, sig) {
  try {
    if (typeof sig !== "string") return false;
    const k = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
    return (await crypto.subtle.verify({ name: "Ed25519" }, k, b64dec(sig, "entry signature"), te.encode(canonicalize(entry)))) === true;
  } catch { return false; }
}

// A second event for a seq that's taken is a fork only if it's properly authorised *and* its
// signers were still trusted when it was logged, as far as the history knows now: keys rotated
// out or cut off by a recovery can't break a history, nor can v0 keys once an upgrade is in
// effect, and an event the history would cancel anyway doesn't count (independent review, 2026-12-07).
async function isFork(st, snap, ev, t, v0Events, now) {
  if (!snap) return false;
  const trial = copyState(snap);
  try { await applyEvent(trial, ev, t, v0Events, now); } catch { return false; }
  const cand = trial.chain.at(-1), cur = st.chain[ev.s.seq];
  if (cand.cancelled) return false;
  if (ev.s.op === "v0-to-hybrid-upgrade") return !(cur && !cur.cancelled && t >= cur.effectiveAt);
  if (st.cuts.some((c) => c.at >= t && c.at < cand.effectiveAt)) return false;
  const a = activeAt(snap, t);
  if (!a) return false;
  if (ev.s.op === "hybrid-rotation") return a.keys.every((k) => keyEnd(st, k.kid, a.seq, now) > t);
  if (ev.s.op === "recovery") return activeAt(st, t)?.recovery === a.recovery;
  return false;
}

const emptyState = (publisher) => ({ publisher, chain: [], cuts: [], broken: false, dropped: 0, abandoned: [] });
const copyState = (st) => ({ ...st, chain: st.chain.map((e) => ({ ...e })), cuts: st.cuts.map((c) => ({ ...c })), abandoned: [...st.abandoned] });

// The history of one publisher from its key events, as of `now`.
//   events   : [{ entry, sig, loggedAt }] in log order (online: lib/pwx-status.mjs; offline: checkLineageBundle)
//   v0Events : the v0 key events (lib/pwx-keys.mjs) of an upgraded ed25519: publisher
// Returns { publisher, chain: [{ seq, head, op, keys, recovery, loggedAt, effectiveAt, cancelled }],
//           cuts, broken, dropped, abandoned }.
export function buildLineage({ publisher, events, v0Events = [], now } = {}) {
  return guarded(async () => {
    if (typeof publisher !== "string" || !PUBLISHER_RE.test(publisher)) fail(M, "bad publisher");
    if (!Array.isArray(events) || !Array.isArray(v0Events) || !Number.isSafeInteger(now)) fail(M, "bad history input");
    let st = emptyState(publisher), snaps = [], lastT = -Infinity;
    const candidates = [];   // possible forks, judged once the whole history is known
    for (const item of events) {
      if (!isObj(item) || !Number.isSafeInteger(item.loggedAt) || item.loggedAt < lastT || item.loggedAt > now) { st.dropped++; continue; }
      lastT = item.loggedAt;
      const t = item.loggedAt;
      const pk = await peek(item.entry, publisher);
      if (!pk) continue;                                            // another publisher's, or not a key event at all
      // The wrong log signer for this op: dropped before any key decoding or signature work.
      if (!expectedSignerOk(pk, pk.seq < st.chain.length ? snaps[pk.seq] : st, t)) { st.dropped++; continue; }
      let ev;
      try { ev = await parseKeyEvent(item.entry); } catch { st.dropped++; continue; }
      if (ev.name !== publisher) continue;
      // The log's own entry signature, by the event's log signer.
      if (!(await outerSigOk(item.entry, ev.signerRaw, item.sig))) { st.dropped++; continue; }
      const seq = ev.s.seq;
      // An upgrade that never took effect: the history may start again.
      if (seq === 0 && st.chain.length && st.chain.every((e) => e.cancelled)) {
        const fresh = emptyState(publisher);
        try { await applyEvent(fresh, ev, t, v0Events, now); } catch { st.dropped++; continue; }
        st = { ...fresh, dropped: st.dropped, abandoned: [...st.abandoned, ...st.chain] }; snaps = [emptyState(publisher)];
        continue;
      }
      if (seq < st.chain.length) {
        if (st.chain[seq].head === ev.head) continue;               // the same event logged again
        // A recovery outranks events at its seq that are still waiting (a thief's rotation the
        // owner's recovery races): they're cancelled and the recovery takes their place. It must
        // still name the event before them.
        if (ev.s.op === "recovery" && ev.s.prev === st.chain[seq - 1]?.head && st.chain.slice(seq).every((e) => e.cancelled || e.effectiveAt > t)) {
          const cut = copyState(st), gone = cut.chain.splice(seq);
          cut.cuts = cut.cuts.filter((c) => c.seq < seq);
          const before = copyState(cut);
          try { await applyEvent(cut, ev, t, v0Events, now); } catch { st.dropped++; continue; }
          cut.abandoned = [...cut.abandoned, ...gone.map((e) => ({ ...e, cancelled: true, cancelledBy: `recovery ${seq}` }))];
          snaps = snaps.slice(0, seq); snaps[seq] = before; st = cut;
          continue;
        }
        candidates.push({ ev, t, snap: snaps[seq] && copyState(snaps[seq]) });
        continue;
      }
      if (seq !== st.chain.length || ev.s.prev !== (st.chain.at(-1)?.head ?? null)) { st.dropped++; continue; }
      const before = copyState(st);
      try { await applyEvent(st, ev, t, v0Events, now); snaps[seq] = before; }
      catch { st = before; st.dropped++; }
    }
    // Forks, judged against the final history: a later recovery that cut the signers off from
    // before the candidate was logged means it was a thief's, not a fork (independent review).
    for (const c of candidates) {
      if (c.ev.s.seq < st.chain.length && st.chain[c.ev.s.seq].head === c.ev.head) continue;
      if (await isFork(st, c.snap, c.ev, c.t, v0Events, now)) st.broken = true; else st.dropped++;
    }
    return st;
  });
}

// The policy this history sets at time t: v1-hybrid once a genesis or upgrade is in effect.
export function policyAt(st, t) {
  return st.chain.some((e) => !e.cancelled && e.effectiveAt <= t) ? "v1-hybrid" : "v0";
}
// A v0-to-hybrid upgrade logged and waiting, if any: { loggedAt, effectiveAt }.
export function pendingUpgrade(st, now) {
  const e = st.chain[0];
  return e && e.op === "v0-to-hybrid-upgrade" && !e.cancelled && e.effectiveAt > now ? { loggedAt: e.loggedAt, effectiveAt: e.effectiveAt } : null;
}

// The raw public key for a release bound to { seq, head } of this history, signed at time t (when
// it was logged, or now if it isn't), or a refusal. This is the resolveKey that
// lib/pqx/package.mjs verifyPackageV1 needs: resolverFor(st, t, now).
export function resolveFrom(st, q, t, now) {
  if (!isObj(q)) fail(M, "bad key query");
  const { kid, alg, publisher, seq, head } = q;
  if (publisher !== st.publisher) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "another publisher's history");
  if (st.broken) fail(PQX_ERR.LINEAGE_BROKEN, "two different key histories were logged for this publisher");
  if (!Number.isSafeInteger(seq) || seq < 0 || !Number.isSafeInteger(t) || !Number.isSafeInteger(now) || t > now) fail(M, "bad key query");
  if (st.abandoned.some((x) => x.seq === seq && x.head === head)) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the key event the release names was cancelled");
  if (seq >= st.chain.length) fail(PQX_ERR.OFFLINE_PROOF_MISSING, "this device hasn't seen the key event the release names");
  const e = st.chain[seq];
  if (e.head !== head) fail(PQX_ERR.LINEAGE_BROKEN, "the release names a key event this history doesn't have");
  if (e.cancelled) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the key event the release names was cancelled");
  if (e.effectiveAt > t) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the key event the release names wasn't in effect yet (the 7-day wait)");
  const k = e.keys.find((x) => x.kid === kid && x.alg === alg);
  if (!k) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the key isn't in the key event the release names");
  // When did this key stop? At the first later event in effect that left it out, or at a
  // recovery's cut-off. A release logged after that is refused (a retired key stolen later must
  // not publish).
  if (t >= keyEnd(st, kid, seq, now)) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the key was retired or cut off before this release was logged");
  return new Uint8Array(k.raw);
}
export const resolverFor = (st, t, now) => async (q) => resolveFrom(st, q, t, now);

// ---------- offline: key events a package carries (envelope.lineage) ----------
// bundle: [{ leaf: { entry, sig, loggedAt }, index, proof: [base64 hash], checkpoint }], in log order.
// Each leaf must be in a witnessed log state this loader trusts. Returns [{ entry, sig, loggedAt }]
// for buildLineage. An offline bundle proves what was logged, not that nothing came after: the
// package's author picks it, and can leave out a later rotation or recovery. So the loader (3c)
// must keep the highest seq/head it has seen per publisher, never go back below it, and say how
// fresh its view is (D9).
export function checkLineageBundle(bundle, trusts) {
  return guarded(async () => {
    if (!Array.isArray(bundle) || bundle.length > LIMITS.keyEventsPerPublisher) fail(M, "bad lineage bundle");
    const out = [];
    let origin = null, lastIndex = -1;
    for (const item of bundle) {
      exactKeys(item, ["leaf", "index", "proof", "checkpoint"], ["leaf", "index", "proof", "checkpoint"], "lineage item");
      exactKeys(item.leaf, ["entry", "sig", "loggedAt"], ["entry", "sig", "loggedAt"], "lineage leaf");
      if (!isObj(item.leaf.entry) || item.leaf.entry.type !== ENTRY_TYPE) fail(M, "not a key event");
      if (!Number.isSafeInteger(item.index) || item.index <= lastIndex || !Number.isSafeInteger(item.leaf.loggedAt)) fail(M, "lineage items out of order");
      if (!Array.isArray(item.proof) || item.proof.length > 64 || typeof item.checkpoint !== "string") fail(M, "bad inclusion proof");
      const o = item.checkpoint.slice(0, item.checkpoint.indexOf("\n"));
      if (origin !== null && o !== origin) fail(M, "lineage items from different logs");
      origin = o;
      const trust = [].concat(trusts).find((x) => x && x.origin === o);
      if (!trust) fail(PQX_ERR.OFFLINE_PROOF_MISSING, "key events from a log this loader doesn't know");
      let cp;
      try { cp = await verifyCheckpointNote(item.checkpoint, trust); } catch { fail(PQX_ERR.OFFLINE_PROOF_MISSING, "key event log state isn't witnessed"); }
      let ok = false;
      try { ok = await verifyInclusion(item.index, cp.size, await leafHash(te.encode(canonicalize(item.leaf))), item.proof.map((h) => b64dec(h, "proof hash")), b64dec(cp.root, "root")); }
      catch (e) { if (e instanceof PqxError) throw e; ok = false; }
      if (ok !== true) fail(PQX_ERR.OFFLINE_PROOF_MISSING, "key event isn't in the log");
      out.push({ entry: item.leaf.entry, sig: item.leaf.sig, loggedAt: item.leaf.loggedAt });
      lastIndex = item.index;
    }
    return out;
  });
}

// ---------- signing (publisher tools) ----------
// signers: [{ alg, key }] — Ed25519 as a WebCrypto key pair, ML-DSA-65 and SLH-DSA as seeds.
// submitter: the Ed25519 key pair that signs the log entry (one of the signers).
// Returns the log entry { entry, sig } for `pwx-log.mjs append`, and the event's head.
export function signKeyEvent({ statement, signers, submitter } = {}) {
  return guarded(async () => {
    const bytes = canonicalBytesV1(statement), text = td.decode(bytes);
    const sigs = [];
    for (const { alg, key } of signers ?? []) {
      const r = await provider.sign({ alg, key, domain: DOMAIN, message: bytes });
      const kid = await keyIdV1(alg, r.publicKey);
      if (!sigs.some((g) => g.kid === kid)) sigs.push({ alg, kid, sig: b64enc(r.signature) });   // a key named twice signs once
    }
    const subPub = new Uint8Array(await crypto.subtle.exportKey("raw", submitter.publicKey));
    const entry = { type: ENTRY_TYPE, signer: { alg: "ed25519", key: b64enc(subPub) }, statement: text, sigs };
    const ev = await parseKeyEvent(entry);   // the same checks a loader will make
    const sig = b64enc(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, submitter.privateKey, te.encode(canonicalize(entry)))));
    return { signed: { entry, sig }, head: ev.head, name: ev.name };
  });
}
