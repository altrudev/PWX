// Publisher key history in the loader (M4 section 4): which keys may publish for an author, worked
// out on the device from key events in the public log. The events reach the loader inside the
// release status list (lib/pwx-status.mjs), already checked: signed, and proven to be in a log
// state the witnesses co-signed. The same rules as the log spike's log/authors.mjs:
//   key-event create  : { author, keys: [pub], recovery: keyId(recovery pub) }   signed by the author key
//   key-event rotate  : { author, add: [pub], remove: [key] }  signed by an active key; takes effect
//                       WAIT after it's logged, unless a recovery cancels it first
//   key-event recover : { author, keys: [pub], recovery: keyId(new recovery pub), compromisedSince }
//                       signed by the committed recovery key; takes effect at once, cancels pending
//                       rotations, and cuts off every key from compromisedSince
// An author is "ed25519:<base64 key>": the key that created the history (the manifest's `author`,
// or its `publisher` when there's no `author`).
import { canonicalize, b64 } from "./pwx-verify.mjs";

export const WAIT = 7 * 24 * 3600 * 1000;   // decided by Altru, 2026-11-16
const te = new TextEncoder();
export const keyId = async (p) => b64.enc(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(canonicalize(p)))));
const keyOf = (author) => String(author ?? "").replace(/^ed25519:/, "");
const okPub = (p) => p && p.alg === "ed25519" && typeof p.key === "string" && /^[A-Za-z0-9+/]{43}=$/.test(p.key);

// events: [{ entry, loggedAt }] (checked ones), in log order. Returns the author's key history.
export async function keyState(events, author, now) {
  const me = keyOf(author);
  const st = { created: false, recovery: null, keys: new Map(), pending: [], recovered: [] };
  const applyPending = (t) => {
    for (const p of st.pending) if (!p.done && p.effectiveAt <= t) {
      for (const k of p.remove) { const r = st.keys.get(k); if (r && r.until > p.effectiveAt) Object.assign(r, { until: p.effectiveAt, cut: "rotated" }); }
      for (const k of p.add) if (!st.keys.has(k.key)) st.keys.set(k.key, { from: p.effectiveAt, until: Infinity });
      p.done = true;
    }
  };
  const active = (k, t) => { const r = st.keys.get(k); return Boolean(r && r.from <= t && t < r.until); };
  for (const { entry: e, loggedAt: t } of events) {
    if (!e || e.type !== "key-event" || e.author !== `ed25519:${me}` || !Number.isSafeInteger(t)) continue;
    applyPending(t);
    if (e.op === "create") {
      if (st.created || e.signer?.key !== me || e.keys?.[0]?.key !== me || !e.keys.every(okPub) || typeof e.recovery !== "string") continue;
      st.created = true; st.recovery = e.recovery;
      for (const k of e.keys) st.keys.set(k.key, { from: t, until: Infinity });
    } else if (!st.created) {
      continue;
    } else if (e.op === "rotate") {
      if (!active(e.signer?.key, t) || !(e.add ?? []).every(okPub)) continue;
      st.pending.push({ add: e.add ?? [], remove: (e.remove ?? []).filter((k) => typeof k === "string"), effectiveAt: t + WAIT, done: false, at: t });
    } else if (e.op === "recover") {
      if (!e.signer || await keyId(e.signer) !== st.recovery || !(e.keys ?? []).every(okPub) || !e.keys?.length) continue;
      const since = Math.min(Number.isSafeInteger(e.compromisedSince) ? e.compromisedSince : t, t);
      for (const p of st.pending) if (!p.done) p.done = "cancelled";
      for (const r of st.keys.values()) if (r.until > since) Object.assign(r, { until: since, cut: "recovered" });
      for (const k of e.keys) st.keys.set(k.key, { from: t, until: Infinity });
      st.recovery = e.recovery;
      st.recovered.push({ at: t, since });
    }
  }
  applyPending(now);
  return st;
}

// May `signingKey` publish for `author`? loggedAt: when the release was logged (from its receipt),
// or null for a release that isn't logged. Returns
//   { ok: true }                                  fine
//   { ok: false, reason, until? }                 refused
// A release logged after its key's end date is refused whatever ended the key: a key retired by an
// ordinary rotation that is stolen later must not publish either (independent review, 2026-12-02).
export async function keyVerdict(events, author, signingKey, loggedAt, now) {
  const me = keyOf(author), k = keyOf(signingKey);
  const st = await keyState(events, author, now);
  if (!st.created) return k === me ? { ok: true } : { ok: false, reason: "it's signed by a key this publisher has never published with" };
  const r = st.keys.get(k);
  const pending = st.pending.find((p) => !p.done && p.add.some((a) => a.key === k));
  if (!r) return pending
    ? { ok: false, reason: `it's signed by a new key that this publisher's history trusts only from ${new Date(pending.effectiveAt).toISOString().slice(0, 10)} (the 7-day wait)`, until: pending.effectiveAt }
    : { ok: false, reason: "it's signed by a key that isn't in this publisher's key history" };
  // When was it signed? A logged release: when it was logged. Unlogged: no proof it's older than now.
  const t = Number.isSafeInteger(loggedAt) ? loggedAt : now;
  if (t < r.from) return { ok: false, reason: "it was logged before its key was trusted" };
  if (t < r.until) return { ok: true };
  if (r.cut === "recovered") return { ok: false, reason: "it's signed by a key the publisher says was stolen; the publisher used their recovery key to cut it off" };
  return { ok: false, reason: "it's signed by a key the publisher had already retired" };
}
