// PQX-03 slice 3b: publisher key history (lib/pqx/lineage.mjs). Scenarios for every op, the 7-day
// waits, cancellation, cut-offs, forks, the v0 upgrade, releases bound to a point in the history,
// and offline bundles with inclusion proofs. Vectors: tests/vectors/pqx/key-events.json.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { buildLineage, parseKeyEvent, signKeyEvent, resolveFrom, resolverFor, policyAt, pendingUpgrade, checkLineageBundle, WAIT, RECOVERY_ALG, ENTRY_TYPE } from "../lib/pqx/lineage.mjs";
import { signPackage, verifyPackageV1 } from "../lib/pqx/package.mjs";
import { keyIdV1 } from "../lib/pqx/registry.mjs";
import { publicKeyFromSeed } from "../lib/pqx/provider.mjs";
import { PqxError } from "../lib/pqx/errors.mjs";
import { keyId as v0KeyId } from "../lib/pwx-keys.mjs";
import { Log, Witness, newKey, pub, signEntry, receipt, addCosigs } from "../log/log.mjs";

const spike = new URL("..", import.meta.url).pathname;
const DAY = 86400000, T0 = Date.UTC(2026, 11, 1);
const b64 = (u) => Buffer.from(u).toString("base64");
async function code(fn) {
  try { const r = await fn(); assert.fail(`expected a refusal, got ${typeof r}`); }
  catch (e) { if (!(e instanceof PqxError)) throw e; return e.code; }
}

// A hybrid key set: Ed25519 key pair + ML-DSA-65 seed; a recovery key: SLH-DSA seed.
async function keySet() {
  const ed = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey)), mlRaw = publicKeyFromSeed("ml-dsa-65", seed);
  return { ed, seed, edRaw, mlRaw, keys: [{ alg: "ed25519", key: b64(edRaw) }, { alg: "ml-dsa-65", key: b64(mlRaw) }],
    kids: { ed25519: await keyIdV1("ed25519", edRaw), "ml-dsa-65": await keyIdV1("ml-dsa-65", mlRaw) },
    signers: () => [{ alg: "ed25519", key: ed }, { alg: "ml-dsa-65", key: seed.slice() }] };
}
async function recoveryKey() {
  const seed = crypto.getRandomValues(new Uint8Array(48)), raw = publicKeyFromSeed(RECOVERY_ALG, seed);
  return { seed, raw, kid: await keyIdV1(RECOVERY_ALG, raw), signer: () => ({ alg: RECOVERY_ALG, key: seed.slice() }) };
}
const base = (o) => ({ v: 1, type: "publisher-key-event", policy: "v1-hybrid", ...o });
async function genesis(k, rec) {
  const r = await signKeyEvent({ statement: base({ publisher: null, seq: 0, prev: null, op: "genesis", keys: k.keys, recovery: rec.kid }), signers: k.signers(), submitter: k.ed });
  return r;
}
async function rotation(name, seq, prev, from, to, rec, extra = {}) {
  return signKeyEvent({ statement: base({ publisher: name, seq, prev, op: "hybrid-rotation", keys: to.keys, recovery: rec.kid, ...extra }),
    signers: [...from.signers(), ...to.signers()], submitter: from.ed });
}
async function recovery(name, seq, prev, rec, to, nextRec, since) {
  return signKeyEvent({ statement: base({ publisher: name, seq, prev, op: "recovery", keys: to.keys, recovery: nextRec.kid, recoveryKey: b64(rec.raw), compromisedSince: since }),
    signers: [rec.signer(), ...to.signers()], submitter: to.ed });
}
const at = (r, loggedAt) => ({ entry: r.signed.entry, sig: r.signed.sig, loggedAt });
const q = (st, k, seq, alg = "ed25519") => ({ kid: k.kids[alg], alg, publisher: st.publisher, seq, head: st.chain[seq]?.head ?? "A".repeat(43) });

// Shared fixture: one publisher's keys.
const K1 = await keySet(), K2 = await keySet(), K3 = await keySet(), THIEF = await keySet();
const R1 = await recoveryKey(), R2 = await recoveryKey(), RX = await recoveryKey();
const G = await genesis(K1, R1), NAME = G.name;

test("lineage: genesis names the publisher by its hash and is in effect when logged", async () => {
  assert.match(NAME, /^pwx1:[A-Za-z0-9_-]{43}$/);
  assert.equal(NAME, `pwx1:${G.head}`);
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0)], now: T0 + DAY });
  assert.equal(st.chain.length, 1); assert.equal(policyAt(st, T0), "v1-hybrid"); assert.equal(policyAt(st, T0 - 1), "v0");
  assert.equal(Buffer.from(resolveFrom(st, q(st, K1, 0), T0, T0 + DAY)).toString("hex"), Buffer.from(K1.edRaw).toString("hex"));
  assert.ok(resolveFrom(st, q(st, K1, 0, "ml-dsa-65"), T0 + 1, T0 + DAY) instanceof Uint8Array);
  assert.equal(await code(async () => resolveFrom(st, q(st, THIEF, 0), T0, T0 + DAY)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 1), T0, T0 + DAY)), "PQX_ERR_OFFLINE_PROOF_MISSING");
  assert.equal(await code(async () => resolveFrom(st, { ...q(st, K1, 0), head: "A".repeat(43) }, T0, T0 + DAY)), "PQX_ERR_LINEAGE_BROKEN");
  assert.equal(await code(async () => resolveFrom(st, { ...q(st, K1, 0), publisher: "pwx1:" + "A".repeat(43) }, T0, T0 + DAY)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
});

test("lineage: a genesis signed by only one of its keys, or by a stranger too, is dropped", async () => {
  const st0 = base({ publisher: null, seq: 0, prev: null, op: "genesis", keys: K1.keys, recovery: R1.kid });
  // Ed25519 only; ML-DSA-65 only (the log signer is a stranger's key that signs too); an extra signer.
  for (const [signers, submitter] of [[[K1.signers()[0]], K1.ed], [[K1.signers()[1], { alg: "ed25519", key: THIEF.ed }], THIEF.ed], [[...K1.signers(), THIEF.signers()[1]], K1.ed]]) {
    const r = await signKeyEvent({ statement: st0, signers, submitter });
    const st = await buildLineage({ publisher: r.name, events: [at(r, T0)], now: T0 });
    assert.equal(st.chain.length, 0); assert.equal(st.dropped, 1);
  }
});

test("lineage: rotation waits 7 days; the old pair works until then; the reviewer's case: a key retired at a later event", async () => {
  const R = await rotation(NAME, 1, G.head, K1, K2, R1);
  const events = [at(G, T0), at(R, T0 + DAY)];
  const during = T0 + 3 * DAY, after = T0 + DAY + WAIT + DAY;
  let st = await buildLineage({ publisher: NAME, events, now: during });
  assert.equal(st.chain[1].effectiveAt, T0 + DAY + WAIT);
  assert.equal(await code(async () => resolveFrom(st, q(st, K2, 1), during, during)), "PQX_ERR_REVOKED_OR_UNTRUSTED", "new keys wait");
  assert.ok(resolveFrom(st, q(st, K1, 0), during, during), "old pair works during the wait");
  st = await buildLineage({ publisher: NAME, events, now: after });
  assert.ok(resolveFrom(st, q(st, K2, 1), after, after), "new keys after the wait");
  // Retired at seq 1: a release bound to seq 1 can't use K1 (not in that event)...
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 1), after, after)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  // ...and a release bound to seq 0 by K1, logged after seq 1 took effect, is refused (retired key);
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 0), after, after)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  // logged before that, it stays valid.
  assert.ok(resolveFrom(st, q(st, K1, 0), during, after));
});

test("lineage: a rotation must be signed by the pair in effect, and can't change the recovery key", async () => {
  const byThief = await rotation(NAME, 1, G.head, THIEF, THIEF, R1);
  let st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(byThief, T0 + DAY)], now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1); assert.equal(st.dropped, 1);
  const newRec = await rotation(NAME, 1, G.head, K1, K2, RX);
  st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(newRec, T0 + DAY)], now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1, "rotation that swaps the recovery commitment is dropped");
  const halfSigned = await signKeyEvent({ statement: base({ publisher: NAME, seq: 1, prev: G.head, op: "hybrid-rotation", keys: K2.keys, recovery: R1.kid }),
    signers: [K1.signers()[0], ...K2.signers()], submitter: K1.ed });
  st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(halfSigned, T0 + DAY)], now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1, "Ed25519 alone (no ML-DSA-65 from the old pair) can't rotate");
});

test("lineage: recovery cancels a thief's rotation, cuts keys from the theft, works at once", async () => {
  const stolen = T0 + 10 * DAY;
  const R = await rotation(NAME, 1, G.head, K1, THIEF, R1);               // the thief has K1
  const C = await recovery(NAME, 2, R.head, R1, K3, R2, stolen);
  const later = stolen + 30 * DAY;
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, stolen + DAY), at(C, stolen + 2 * DAY)], now: later });
  assert.equal(st.chain[1].cancelled, true);
  assert.ok(resolveFrom(st, q(st, K3, 2), stolen + 2 * DAY, later), "new keys at once");
  assert.equal(await code(async () => resolveFrom(st, q(st, THIEF, 1), later, later)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  assert.ok(resolveFrom(st, q(st, K1, 0), stolen - DAY, later), "releases before the theft stay valid");
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 0), stolen + DAY, later)), "PQX_ERR_REVOKED_OR_UNTRUSTED", "after it, cut off");
  // Only the committed recovery key recovers; the next recovery needs the new commitment (R2).
  const again = await recovery(NAME, 3, C.head, R1, THIEF, RX, later);
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, stolen + DAY), at(C, stolen + 2 * DAY), at(again, later)], now: later });
  assert.equal(st2.chain.length, 3, "an old recovery key can't recover again");
});

test("lineage: a recovery after a rotation already took effect still cuts the thief's keys", async () => {
  const stolen = T0 + 10 * DAY;
  const R = await rotation(NAME, 1, G.head, K1, THIEF, R1);
  const late = stolen + DAY + WAIT + 5 * DAY;
  const C = await recovery(NAME, 2, R.head, R1, K3, R2, stolen);
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, stolen + DAY), at(C, late)], now: late + DAY });
  assert.equal(st.chain[1].cancelled, false, "it had taken effect");
  assert.equal(await code(async () => resolveFrom(st, q(st, THIEF, 1), stolen + DAY + WAIT + DAY, late + DAY)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
});

test("lineage: two authorised events for one seq is a fork: the history is refused", async () => {
  const A = await rotation(NAME, 1, G.head, K1, K2, R1), B = await rotation(NAME, 1, G.head, K1, K3, R1);
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(A, T0 + DAY), at(B, T0 + 2 * DAY)], now: T0 + 30 * DAY });
  assert.equal(st.broken, true);
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 0), T0, T0 + 30 * DAY)), "PQX_ERR_LINEAGE_BROKEN");
  assert.equal(policyAt(st, T0 + 30 * DAY), "v1-hybrid", "a broken history never lowers the policy");
  // A stranger's event for the same seq is just dropped, not a fork.
  const junk = await rotation(NAME, 1, G.head, THIEF, THIEF, R1);
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0), at(A, T0 + DAY), at(junk, T0 + 2 * DAY)], now: T0 + 30 * DAY });
  assert.equal(st2.broken, false);
  // The same event logged twice is fine.
  const st3 = await buildLineage({ publisher: NAME, events: [at(G, T0), at(A, T0 + DAY), at(A, T0 + 2 * DAY)], now: T0 + 30 * DAY });
  assert.equal(st3.broken, false); assert.equal(st3.chain.length, 2);
});

test("lineage: wrong seq or prev is dropped; events out of time order or from the future are dropped", async () => {
  const gap = await rotation(NAME, 2, G.head, K1, K2, R1), badPrev = await rotation(NAME, 1, "Q".repeat(43), K1, K2, R1);
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(gap, T0 + DAY), at(badPrev, T0 + DAY)], now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1); assert.equal(st.dropped, 2);
  const R = await rotation(NAME, 1, G.head, K1, K2, R1);
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0 + DAY), at(R, T0)], now: T0 + 30 * DAY });
  assert.equal(st2.chain.length, 1, "time going backwards");
  const st3 = await buildLineage({ publisher: NAME, events: [at(G, T0 + 40 * DAY)], now: T0 + 30 * DAY });
  assert.equal(st3.chain.length, 0, "logged after now");
});

test("lineage: event parsing refuses malformed statements with exact codes", async () => {
  const e = G.signed.entry;
  const re = (f) => { const x = JSON.parse(JSON.stringify(e)); f(x); return x; };
  const st = (f) => re((x) => { const s = JSON.parse(x.statement); f(s); x.statement = JSON.stringify(Object.fromEntries(Object.entries(s).sort(([a], [b]) => a < b ? -1 : 1))); });
  const cases = [
    [re((x) => { x.type = "key-event"; }), "PQX_ERR_DOMAIN_MISMATCH"],
    [re((x) => { x.extra = 1; }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [re((x) => { x.statement = JSON.stringify(JSON.parse(x.statement), null, 1); }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [st((s) => { s.op = "merge"; }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [st((s) => { s.policy = "v1-pqc"; }), "PQX_ERR_PQC_UNSUPPORTED"],
    [st((s) => { s.publisher = NAME; }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [st((s) => { s.seq = 1; }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [st((s) => { s.keys.reverse(); }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [st((s) => { s.keys[0].key = "A".repeat(43) + "="; }), "PQX_ERR_MALFORMED_PAYLOAD"],   // small-order / non-canonical key
    [st((s) => { s.recovery = s.recovery.replace(RECOVERY_ALG, "ml-dsa-65"); }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [st((s) => { s.type = "package-release"; }), "PQX_ERR_DOMAIN_MISMATCH"],
    [re((x) => { x.sigs.push(x.sigs[0]); }), "PQX_ERR_MALFORMED_PAYLOAD"],
    [re((x) => { x.signer = { alg: "ed25519", key: b64(THIEF.edRaw) }; }), "PQX_ERR_MALFORMED_PAYLOAD"],
  ];
  for (const [entry, want] of cases) assert.equal(await code(() => parseKeyEvent(entry)), want, JSON.stringify(entry).slice(0, 60));
});

test("lineage: a release bound to the history verifies end to end; a retired key's release doesn't", async () => {
  const P = JSON.parse(JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/package.json"), "utf8")).valid.statementText);
  const files = Object.fromEntries(Object.entries(JSON.parse(JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/package.json"), "utf8")).valid.envelope).files).map(([p, b]) => [p, new Uint8Array(Buffer.from(b, "base64"))]));
  const R = await rotation(NAME, 1, G.head, K1, K2, R1);
  const now = T0 + 20 * DAY, st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, T0 + DAY)], now });
  const rel = (k, seq) => signPackage({ statement: { ...P, publisher: NAME, lineage: { seq, head: st.chain[seq].head }, keys: [{ alg: "ed25519", kid: k.kids.ed25519 }, { alg: "ml-dsa-65", kid: k.kids["ml-dsa-65"] }] },
    files, keys: { ed25519: k.ed, "ml-dsa-65": k.seed.slice() } });
  assert.equal((await verifyPackageV1(await rel(K2, 1), { resolveKey: resolverFor(st, now, now) })).publisher, NAME);
  assert.equal(await code(async () => verifyPackageV1(await rel(K1, 0), { resolveKey: resolverFor(st, now, now) })), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  assert.equal((await verifyPackageV1(await rel(K1, 0), { resolveKey: resolverFor(st, T0 + 2 * DAY, now) })).publisher, NAME, "logged while K1 was current");
});

// ---------- v0 → hybrid ----------
const v0k = await newKey(), v0rec = await newKey(), v0thief = await newKey(), v0new = await newKey();
const V0A = `ed25519:${v0k.key}`;
const v0ev = async (key, body, t) => ({ entry: (await signEntry(key, { type: "key-event", author: V0A, ...body })).entry, loggedAt: t });
const v0create = async () => { const e = await v0ev(v0k, { op: "create", keys: [pub(v0k)], recovery: null }, T0 - 30 * DAY); e.entry.recovery = await v0KeyId(pub(v0rec)); return e; };
const v0Pair = async (k) => { const raw = Buffer.from(k.key, "base64"); const jwkPub = { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") };
  return { privateKey: k.priv, publicKey: await crypto.subtle.importKey("jwk", jwkPub, { name: "Ed25519" }, true, ["verify"]) }; };
async function upgrade(v0key, to, rec) {
  return signKeyEvent({ statement: base({ publisher: V0A, seq: 0, prev: null, op: "v0-to-hybrid-upgrade", keys: to.keys, recovery: rec.kid, v0: { key: v0key.key } }),
    signers: [{ alg: "ed25519", key: await v0Pair(v0key) }, ...to.signers()], submitter: await v0Pair(v0key) });
}

test("lineage: v0 → hybrid upgrade takes effect after 7 days; then the policy is hybrid", async () => {
  const v0 = [await v0create()], U = await upgrade(v0k, K1, R1);
  const during = T0 + 3 * DAY, after = T0 + WAIT + DAY;
  let st = await buildLineage({ publisher: V0A, events: [at(U, T0)], v0Events: v0, now: during });
  assert.equal(policyAt(st, during), "v0"); assert.deepEqual(pendingUpgrade(st, during), { loggedAt: T0, effectiveAt: T0 + WAIT });
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 0), during, during)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  st = await buildLineage({ publisher: V0A, events: [at(U, T0)], v0Events: v0, now: after });
  assert.equal(policyAt(st, after), "v1-hybrid"); assert.equal(pendingUpgrade(st, after), null);
  assert.ok(resolveFrom(st, q(st, K1, 0), after, after));
});

test("lineage: the v0 recovery key cancels an upgrade during the wait; a fresh upgrade can follow", async () => {
  const v0 = [await v0create()];
  const U = await upgrade(v0k, THIEF, RX);                                   // a thief with the v0 key
  v0.push(await v0ev(v0rec, { op: "recover", keys: [pub(v0new)], recovery: "next", compromisedSince: T0 }, T0 + 2 * DAY));
  // The recovery cut the v0 key from T0, so the thief's upgrade isn't even authorised now.
  let st = await buildLineage({ publisher: V0A, events: [at(U, T0 + DAY)], v0Events: v0, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 0); assert.equal(policyAt(st, T0 + 30 * DAY), "v0");
  // An upgrade by a key the v0 recovery didn't cut, cancelled by a recovery during its wait.
  const v1 = [await v0create(), await v0ev(v0rec, { op: "recover", keys: [pub(v0new)], recovery: "next", compromisedSince: T0 + 2 * DAY }, T0 + 2 * DAY)];
  const U2 = await upgrade(v0k, K1, R1);
  st = await buildLineage({ publisher: V0A, events: [at(U2, T0 + DAY)], v0Events: v1, now: T0 + 30 * DAY });
  assert.equal(st.chain[0].cancelled, true); assert.equal(policyAt(st, T0 + 30 * DAY), "v0");
  // A new upgrade after that starts the history again.
  const U3 = await upgrade(v0new, K2, R2);                          // by the key the v0 recovery set
  st = await buildLineage({ publisher: V0A, events: [at(U2, T0 + DAY), at(U3, T0 + 3 * DAY)], v0Events: v1, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1); assert.equal(st.chain[0].head, U3.head); assert.equal(st.abandoned.length, 1);
  assert.equal(policyAt(st, T0 + 30 * DAY), "v1-hybrid");
});

test("lineage: a key the v0 history never trusted, or retired, can't upgrade; nor without proof of possession", async () => {
  const v0 = [await v0create()];
  let st = await buildLineage({ publisher: V0A, events: [at(await upgrade(v0thief, K1, R1), T0)], v0Events: v0, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 0);
  // Without the new ML-DSA-65 key's signature (no proof of possession): dropped.
  const noPop = await signKeyEvent({ statement: base({ publisher: V0A, seq: 0, prev: null, op: "v0-to-hybrid-upgrade", keys: K1.keys, recovery: R1.kid, v0: { key: v0k.key } }),
    signers: [{ alg: "ed25519", key: await v0Pair(v0k) }, K1.signers()[0]], submitter: await v0Pair(v0k) });
  st = await buildLineage({ publisher: V0A, events: [at(noPop, T0)], v0Events: v0, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 0); assert.equal(st.dropped, 1);
  // A v0 key retired by a v0 rotation (in effect) can't upgrade.
  const v0r = [await v0create(), await v0ev(v0k, { op: "rotate", add: [pub(v0new)], remove: [v0k.key] }, T0 - 20 * DAY)];
  st = await buildLineage({ publisher: V0A, events: [at(await upgrade(v0k, K1, R1), T0)], v0Events: v0r, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 0, "retired v0 key");
  st = await buildLineage({ publisher: V0A, events: [at(await upgrade(v0new, K1, R1), T0)], v0Events: v0r, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1, "the key the v0 rotation brought in can");
});

// ---------- offline bundles ----------
test("lineage: an offline bundle with inclusion proofs gives the same history; a bad proof is refused", async () => {
  const logKey = await newKey(), w = await newKey();
  let clock = T0;
  const log = new Log("log.pwx.example/test", logKey, () => clock);
  const R = await rotation(NAME, 1, G.head, K1, K2, R1);
  await log.append(G.signed); clock = T0 + DAY; await log.append(R.signed);
  const witness = new Witness("witness.example/w1", w, log.vkey, "log.pwx.example/test", () => clock);
  const cp = await log.checkpoint(); const note = addCosigs(cp, [await witness.cosign(cp, [])]);
  const trust = { origin: "log.pwx.example/test", log: { name: "log.pwx.example/test", key: logKey.key }, witnesses: [{ name: "witness.example/w1", key: w.key }], quorum: 1 };
  const bundle = [];
  for (let i = 0; i < 2; i++) { const r = await receipt(log, i, note); bundle.push({ leaf: r.leaf, index: r.index, proof: r.proof, checkpoint: r.checkpoint }); }
  const events = await checkLineageBundle(bundle, [trust]);
  const st = await buildLineage({ publisher: NAME, events, now: T0 + 20 * DAY });
  assert.equal(st.chain.length, 2);
  const bad = JSON.parse(JSON.stringify(bundle)); bad[1].leaf.loggedAt += 1;
  assert.equal(await code(() => checkLineageBundle(bad, [trust])), "PQX_ERR_OFFLINE_PROOF_MISSING", "moved in time");
  assert.equal(await code(() => checkLineageBundle(bundle, [{ ...trust, origin: "other" }])), "PQX_ERR_OFFLINE_PROOF_MISSING", "unknown log");
  assert.equal(await code(() => checkLineageBundle([bundle[1], bundle[0]], [trust])), "PQX_ERR_MALFORMED_PAYLOAD", "out of order");
  const mixed = JSON.parse(JSON.stringify(bundle)); mixed[1].checkpoint = mixed[1].checkpoint.replace("log.pwx.example/test", "log.other.example/x");
  assert.equal(await code(() => checkLineageBundle(mixed, [trust])), "PQX_ERR_MALFORMED_PAYLOAD", "items from two logs");
  // Leaving out a later event is possible offline (the author picks the bundle): 3c keeps the
  // highest seq/head seen and never goes below it.
  assert.equal((await buildLineage({ publisher: NAME, events: [events[0]], now: T0 + 20 * DAY })).chain.length, 1);
});


test("lineage: the publisher tools (keygen-recovery, genesis, rotate, recover) make events a loader accepts, and pack-v1 binds to them", async () => {
  const { mkdtempSync, rmSync, readFileSync: rf } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(join(tmpdir(), "pqx-lin-"));
  const run = (tool, ...a) => execFileSync(process.execPath, [join(spike, "tools", tool), ...a], { cwd: spike, stdio: "pipe" }).toString();
  try {
    run("pack.mjs", "keygen-v1", join(dir, "k1")); run("pack.mjs", "keygen-v1", join(dir, "k2")); run("pack.mjs", "keygen-v1", join(dir, "k3"));
    run("pqx-lineage.mjs", "keygen-recovery", join(dir, "r1")); run("pqx-lineage.mjs", "keygen-recovery", join(dir, "r2"));
    assert.throws(() => run("pqx-lineage.mjs", "keygen-recovery", join(dir, "r1")), /never overwritten/);
    run("pqx-lineage.mjs", "genesis", join(dir, "k1"), join(dir, "r1"), join(dir, "e0.json"));
    assert.throws(() => run("pqx-lineage.mjs", "rotate", join(dir, "k1"), join(dir, "k2"), join(dir, "e1.json")), /identity\.json/, "not confirmed yet");
    run("pqx-lineage.mjs", "confirm", join(dir, "k1"));
    run("pqx-lineage.mjs", "rotate", join(dir, "k1"), join(dir, "k2"), join(dir, "e1.json"));
    run("pqx-lineage.mjs", "confirm", join(dir, "k2"));
    run("pqx-lineage.mjs", "recover", join(dir, "k2/identity.json"), join(dir, "r1"), join(dir, "k3"), join(dir, "r2"), join(dir, "e2.json"), "--since", new Date(T0 + 5 * DAY).toISOString());
    run("pqx-lineage.mjs", "confirm", join(dir, "k3"));
    const id = JSON.parse(rf(join(dir, "k3/identity.json"), "utf8"));
    const e = (n, t) => { const x = JSON.parse(rf(join(dir, `e${n}.json`), "utf8")); return { entry: x.entry, sig: x.sig, loggedAt: t }; };
    const now = T0 + 20 * DAY;
    const st = await buildLineage({ publisher: id.publisher, events: [e(0, T0), e(1, T0 + DAY), e(2, T0 + 6 * DAY)], now });
    assert.equal(st.chain.length, 3); assert.equal(st.chain[1].cancelled, true, "the rotation was still waiting: cancelled");
    assert.deepEqual(id.lineage, { seq: 2, head: st.chain[2].head });
    run("pack.mjs", "pack-v1", join(spike, "apps/notes"), join(spike, "apps/notes/manifest.template.json"), join(dir, "k3"), join(dir, "notes.json"));
    const r = await verifyPackageV1(rf(join(dir, "notes.json"), "utf8"), { resolveKey: resolverFor(st, now, now) });
    assert.equal(r.publisher, id.publisher);
    // A package from the first keys, bound to seq 0 and logged now, is refused: cut off since T0 + 5 days.
    run("pack.mjs", "pack-v1", join(spike, "apps/notes"), join(spike, "apps/notes/manifest.template.json"), join(dir, "k1"), join(dir, "old.json"));
    assert.equal(await code(() => verifyPackageV1(rf(join(dir, "old.json"), "utf8"), { resolveKey: resolverFor(st, now, now) })), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("lineage: key-event vectors (fixed keys, deterministic signatures) give the expected history and answers", async () => {
  const V = JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/key-events.json"), "utf8"));
  const evs = V.events.map((e) => ({ entry: e.entry, sig: e.sig, loggedAt: e.loggedAt }));
  for (const [i, e] of V.events.entries()) {
    const p = await parseKeyEvent(e.entry);
    assert.equal(Buffer.from(p.bytes).toString("hex"), e.canonicalHex, `event ${i} bytes`); assert.equal(p.head, e.head, `event ${i} head`);
  }
  const st = await buildLineage({ publisher: V.publisher, events: evs, now: V.now });
  for (const l of V.lookups) {
    let got; try { resolveFrom(st, l.query, l.t, V.now); got = "ok"; } catch (e) { if (!(e instanceof PqxError)) throw e; got = e.code; }
    assert.equal(got, l.expect, l.name);
  }
  for (const r of V.reject) assert.equal(await code(() => parseKeyEvent(r.entry)), r.error, r.name);
  for (const h of V.histories) {
    const s = await buildLineage({ publisher: V.publisher, events: h.events.map((x) => typeof x === "number" ? evs[x] : x), now: h.now });
    assert.deepEqual({ length: s.chain.length, cancelled: s.chain.map((c) => c.cancelled), broken: s.broken, dropped: s.dropped, policyAtNow: policyAt(s, h.now) }, h.expect, h.name);
  }
  assert.ok(V.lookups.length >= 10 && V.reject.length >= 7 && V.histories.length >= 4, "too few vectors");
});

test("lineage: the key-event vector file is what the generator makes", () => {
  execFileSync(process.execPath, [join(spike, "tools/pqx-lineage-vectors.mjs"), "--check"], { stdio: "pipe" });
});

// ---------- independent review, 2026-12-07 ----------
test("review 1: an old v0 recovery key can't undo a finished upgrade", async () => {
  const v0 = [await v0create()], U = await upgrade(v0k, K1, R1);
  const late = T0 + 200 * DAY;
  // Months later, someone with the v0 recovery key "recovers" the v0 history from before the upgrade...
  v0.push(await v0ev(v0rec, { op: "recover", keys: [pub(v0thief)], recovery: "next", compromisedSince: T0 - DAY }, late));
  const evil = await upgrade(v0thief, THIEF, RX);
  const st = await buildLineage({ publisher: V0A, events: [at(U, T0), at(evil, late + DAY)], v0Events: v0, now: late + 30 * DAY });
  // ...the owner's upgrade stands, the attacker's is ignored, the owner's keys still work.
  assert.equal(st.chain.length, 1); assert.equal(st.chain[0].head, U.head); assert.equal(st.broken, false);
  assert.ok(resolveFrom(st, q(st, K1, 0), late + 2 * DAY, late + 30 * DAY));
  assert.equal(await code(async () => resolveFrom(st, { ...q(st, THIEF, 0), head: evil.head }, late + 2 * DAY, late + 30 * DAY)), "PQX_ERR_LINEAGE_BROKEN");
  // A v0 recovery during the wait still cancels it (D6).
  const v1 = [await v0create(), await v0ev(v0rec, { op: "recover", keys: [pub(v0new)], recovery: "next", compromisedSince: T0 + 3 * DAY }, T0 + 3 * DAY)];
  const st2 = await buildLineage({ publisher: V0A, events: [at(U, T0)], v0Events: v1, now: T0 + 30 * DAY });
  assert.equal(st2.chain[0].cancelled, true);
  // v0 events from the future are ignored.
  const v2 = [await v0create(), await v0ev(v0rec, { op: "recover", keys: [pub(v0new)], recovery: "next", compromisedSince: T0 }, T0 + 3 * DAY)];
  const st3 = await buildLineage({ publisher: V0A, events: [at(U, T0)], v0Events: v2, now: T0 + 2 * DAY });
  assert.equal(st3.chain.length, 1); assert.equal(st3.chain[0].cancelled, false);
});

test("review 2: retired or cut-off keys, or old v0 keys, can't break a history with a fork", async () => {
  const now = T0 + 400 * DAY;
  // (c) a key rotated out long ago signs a second event for seq 1.
  const R = await rotation(NAME, 1, G.head, K1, K2, R1), late = await rotation(NAME, 1, G.head, K1, K3, R1);
  let st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, T0 + DAY), at(late, T0 + 300 * DAY)], now });
  assert.equal(st.broken, false); assert.equal(st.chain.length, 2);
  // (b) keys cut off by a recovery fork the seq after it.
  const C = await recovery(NAME, 1, G.head, R1, K3, R2, T0 + 2 * DAY);
  const cutFork = await rotation(NAME, 1, G.head, K1, THIEF, R1);
  st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(C, T0 + 5 * DAY), at(cutFork, T0 + 6 * DAY)], now });
  assert.equal(st.broken, false); assert.equal(st.chain[1].head, C.head);
  // (a) the v0 author key forges a second upgrade after the first took effect.
  const v0 = [], U = await upgrade(v0k, K1, R1), U2 = await upgrade(v0k, THIEF, RX);
  st = await buildLineage({ publisher: V0A, events: [at(U, T0), at(U2, T0 + 300 * DAY)], v0Events: v0, now });
  assert.equal(st.broken, false); assert.equal(st.chain[0].head, U.head);
  // Still a fork: two upgrades by a trusted v0 key during the wait, and two rotations by the pair in effect.
  st = await buildLineage({ publisher: V0A, events: [at(U, T0), at(U2, T0 + DAY)], v0Events: v0, now });
  assert.equal(st.broken, true);
  st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, T0 + DAY), at(late, T0 + 2 * DAY)], now });
  assert.equal(st.broken, true);
});

test("review 3: the owner's recovery at the seq a thief's waiting rotation took wins, no fork", async () => {
  const R = await rotation(NAME, 1, G.head, K1, THIEF, R1);              // thief, logged first
  const C = await recovery(NAME, 1, G.head, R1, K3, R2, T0 + DAY);       // owner, from their own identity (seq 1)
  const now = T0 + 30 * DAY;
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, T0 + 2 * DAY), at(C, T0 + 3 * DAY)], now });
  assert.equal(st.broken, false); assert.equal(st.chain.length, 2); assert.equal(st.chain[1].head, C.head);
  assert.equal(st.abandoned.length, 1);
  assert.ok(resolveFrom(st, q(st, K3, 1), T0 + 3 * DAY, now));
  assert.equal(await code(async () => resolveFrom(st, { ...q(st, THIEF, 1), head: R.head }, now, now)), "PQX_ERR_REVOKED_OR_UNTRUSTED", "the thief's event was cancelled");
  // Once the thief's rotation took effect, the owner chains after it (tool: --seq/--prev).
  const C2 = await recovery(NAME, 2, R.head, R1, K3, R2, T0 + DAY), lateT = T0 + 2 * DAY + WAIT + DAY;
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, T0 + 2 * DAY), at(C2, lateT)], now: lateT + DAY });
  assert.equal(st2.broken, false); assert.equal(st2.chain.length, 3);
  assert.equal(await code(async () => resolveFrom(st2, q(st2, THIEF, 1), lateT, lateT + DAY)), "PQX_ERR_REVOKED_OR_UNTRUSTED", "cut off from the theft");
});

test("review 4: a stranger's junk events naming a publisher can't break or slow its history", async () => {
  const events = [at(G, T0)];
  const junk = await rotation(NAME, 1, G.head, THIEF, THIEF, R1);
  for (let i = 0; i < 300; i++) events.push({ ...at(junk, T0 + 1 + i) });
  const t = Date.now();
  const st = await buildLineage({ publisher: NAME, events, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1); assert.equal(st.broken, false); assert.equal(st.dropped, 300);
  assert.ok(Date.now() - t < 5000, "cheap to drop");
  // An entry whose log signature doesn't match is dropped before anything else.
  const R = await rotation(NAME, 1, G.head, K1, K2, R1);
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0), { ...at(R, T0 + DAY), sig: G.signed.sig }], now: T0 + 30 * DAY });
  assert.equal(st2.chain.length, 1);
});

test("lineage: equal times and compromisedSince after the recovery is logged", async () => {
  // A rotation logged at the same time as the genesis is in effect 7 days later, exactly.
  const R = await rotation(NAME, 1, G.head, K1, K2, R1);
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(R, T0)], now: T0 + WAIT });
  assert.ok(resolveFrom(st, q(st, K2, 1), T0 + WAIT, T0 + WAIT), "in effect at exactly the end of the wait");
  assert.equal(await code(async () => resolveFrom(st, q(st, K1, 0), T0 + WAIT, T0 + WAIT)), "PQX_ERR_REVOKED_OR_UNTRUSTED", "and K1 ends at that same moment");
  // compromisedSince in the future is treated as the recovery's own log time.
  const C = await recovery(NAME, 1, G.head, R1, K3, R2, T0 + 100 * DAY);
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0), at(C, T0 + 5 * DAY)], now: T0 + 10 * DAY });
  assert.equal(st2.cuts[0].since, T0 + 5 * DAY);
  assert.equal(await code(async () => resolveFrom(st2, q(st2, K1, 0), T0 + 5 * DAY, T0 + 10 * DAY)), "PQX_ERR_REVOKED_OR_UNTRUSTED");
});


test("re-review N1: a thief's own fork is healed by the owner's recovery that cuts the thief off", async () => {
  const TH2 = await keySet();
  const a = await rotation(NAME, 1, G.head, K1, THIEF, R1), b = await rotation(NAME, 1, G.head, K1, TH2, R1);   // thief has K1
  const C = await recovery(NAME, 1, G.head, R1, K3, R2, T0 + DAY);
  const now = T0 + 30 * DAY;
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(a, T0 + 2 * DAY), at(b, T0 + 3 * DAY), at(C, T0 + 4 * DAY)], now });
  assert.equal(st.broken, false); assert.equal(st.chain[1].head, C.head);
  assert.ok(resolveFrom(st, q(st, K3, 1), T0 + 4 * DAY, now));
  // Without the recovery, it is a fork (the pair in effect signed two different rotations).
  const st2 = await buildLineage({ publisher: NAME, events: [at(G, T0), at(a, T0 + 2 * DAY), at(b, T0 + 3 * DAY)], now });
  assert.equal(st2.broken, true);
});

test("re-review N2: a recovery outranking waiting events must still name the event before them", async () => {
  const a = await rotation(NAME, 1, G.head, K1, THIEF, R1);
  const bogus = await recovery(NAME, 1, "Q".repeat(43), R1, K3, R2, T0 + DAY);
  const st = await buildLineage({ publisher: NAME, events: [at(G, T0), at(a, T0 + 2 * DAY), at(bogus, T0 + 3 * DAY)], now: T0 + 30 * DAY });
  assert.equal(st.chain[1].head, a.head); assert.equal(st.abandoned.length, 0);
});

test("re-review: 2,000 junk events naming a publisher are cheap to drop", async () => {
  const junk = await rotation(NAME, 1, G.head, THIEF, THIEF, R1), events = [at(G, T0)];
  for (let i = 0; i < 2000; i++) events.push(at(junk, T0 + 1 + i));
  const t = Date.now();
  const st = await buildLineage({ publisher: NAME, events, now: T0 + 30 * DAY });
  assert.equal(st.chain.length, 1); assert.equal(st.broken, false);
  assert.ok(Date.now() - t < 3000, `took ${Date.now() - t} ms`);
});
