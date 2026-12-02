// Publisher key history in the loader (lib/pwx-keys.mjs): the M4 rules, on checked key events.
import { test } from "node:test";
import assert from "node:assert/strict";
import { keyVerdict, keyState, keyId, WAIT } from "../lib/pwx-keys.mjs";
import { newKey, pub, signEntry } from "../log/log.mjs";

const DAY = 86400000, T0 = Date.UTC(2026, 11, 1);
const k1 = await newKey(), k2 = await newKey(), k3 = await newKey(), rec = await newKey(), rec2 = await newKey(), thief = await newKey();
const A = `ed25519:${k1.key}`;
const ev = async (key, body, at) => ({ entry: (await signEntry(key, { type: "key-event", author: A, ...body })).entry, loggedAt: at });
const create = (at = T0) => ev(k1, { op: "create", keys: [pub(k1)], recovery: null }, at).then(async (e) => { e.entry.recovery = await keyId(pub(rec)); return e; });
const rotate = (signer, add, remove, at) => ev(signer, { op: "rotate", add: add.map(pub), remove }, at);
const recover = (signer, keys, at, since) => ev(signer, { op: "recover", keys: keys.map(pub), recovery: "next", compromisedSince: since }, at);

test("no history: only the author key itself", async () => {
  assert.deepEqual(await keyVerdict([], A, k1.key, T0, T0), { ok: true });
  assert.equal((await keyVerdict([], A, k2.key, T0, T0)).ok, false);
});
test("history created: the author key works, others don't", async () => {
  const evs = [await create()];
  assert.equal((await keyVerdict(evs, A, k1.key, T0 + DAY, T0 + DAY)).ok, true);
  assert.match((await keyVerdict(evs, A, thief.key, T0 + DAY, T0 + DAY)).reason, /isn't in this publisher's key history/);
});
test("rotation: the new key waits 7 days; the old one works during the wait, not after", async () => {
  const evs = [await create(), await rotate(k1, [k2], [k1.key], T0 + DAY)];
  const during = T0 + DAY + 3 * DAY, after = T0 + DAY + WAIT + DAY;
  const v = await keyVerdict(evs, A, k2.key, during, during);
  assert.equal(v.ok, false); assert.match(v.reason, /7-day wait/);
  assert.equal((await keyVerdict(evs, A, k1.key, during, during)).ok, true);
  assert.deepEqual(await keyVerdict(evs, A, k2.key, after, after), { ok: true });
  // A release by the retired key, logged after the rotation took effect: refused (a retired key
  // stolen later mustn't publish).
  const old = await keyVerdict(evs, A, k1.key, after, after);
  assert.equal(old.ok, false); assert.match(old.reason, /already retired/);
  // Logged while k1 was still current: fine, no warning.
  assert.deepEqual(await keyVerdict(evs, A, k1.key, T0 + 2 * DAY, after), { ok: true });
});
test("recovery: the stolen key is cut off from the theft on, earlier releases stay valid, the thief's rotation is cancelled", async () => {
  const stolenAt = T0 + 10 * DAY;
  const evs = [await create(), await rotate(k1, [thief], [k1.key], stolenAt + DAY), await recover(rec, [k3], stolenAt + 2 * DAY, stolenAt)];
  const later = stolenAt + 30 * DAY;
  assert.deepEqual(await keyVerdict(evs, A, k1.key, stolenAt - DAY, later), { ok: true }, "before the theft");
  const cut = await keyVerdict(evs, A, k1.key, stolenAt + DAY, later);
  assert.equal(cut.ok, false); assert.match(cut.reason, /stolen/);
  assert.equal((await keyVerdict(evs, A, thief.key, later, later)).ok, false, "the thief's rotation never took effect");
  assert.deepEqual(await keyVerdict(evs, A, k3.key, later, later), { ok: true }, "the new key works at once");
  assert.equal((await keyVerdict(evs, A, k1.key, null, later)).ok, false, "an unlogged release by the stolen key is refused");
});
test("only the committed recovery key can recover", async () => {
  const evs = [await create(), await recover(thief, [thief], T0 + DAY, T0)];
  assert.deepEqual(await keyVerdict(evs, A, k1.key, T0 + 2 * DAY, T0 + 2 * DAY), { ok: true });
  assert.equal((await keyVerdict(evs, A, thief.key, T0 + 2 * DAY, T0 + 2 * DAY)).ok, false);
});
test("a create signed by another key, or for another author, is ignored", async () => {
  const bad = await ev(thief, { op: "create", keys: [pub(thief)], recovery: "x" }, T0);
  assert.equal((await keyState([bad], A, T0)).created, false);
  const other = await ev(k1, { op: "create", keys: [pub(k1)], recovery: "x" }, T0); other.entry.author = `ed25519:${k2.key}`;
  assert.equal((await keyState([other], A, T0)).created, false);
});

// Revocations follow the key history (independent review, 2026-12-02).
import { statusFor } from "../lib/pwx-status.mjs";
test("a revoke by the current key or the recovery key applies to a release signed by an older key", async () => {
  const evs = [await create(), await rotate(k1, [k2], [k1.key], T0 + DAY)];
  const later = T0 + DAY + WAIT + DAY;
  const record = { id: "org.example.notes", publisher: A, author: A, manifestHash: "sha256-x" };
  const rev = (key, at) => ({ app: record.id, manifest: "sha256-x", key: key.key, author: A, reason: "revoked", loggedAt: at });
  assert.equal((await statusFor([rev(k2, later)], record, evs, later))?.reason, "revoked", "current key");
  assert.equal((await statusFor([rev(rec, later)], record, evs, later))?.reason, "revoked", "recovery key");
  assert.equal(await statusFor([rev(thief, later)], record, evs, later), null, "a stranger's revoke is ignored");
  assert.equal(await statusFor([rev(k1, later)], record, evs, later), null, "the retired key can't revoke any more");
  assert.equal(await statusFor([{ ...rev(k2, later), author: `ed25519:${thief.key}` }], record, evs, later), null, "another author's revoke is ignored");
});
