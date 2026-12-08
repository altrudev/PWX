// PQX-03 slice 3c: the loader's v1 rules (lib/pqx/load.mjs): key history from the status list and
// the package's bundle, the per-publisher pin (highest policy and key event seen, never lower), v0
// refused after hybrid, the release time an installed package keeps, D8's first-install case.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkV1, checkV0Policy, mergePin, packageFormat, manifestView } from "../lib/pqx/load.mjs";
import { signKeyEvent, WAIT, RECOVERY_ALG } from "../lib/pqx/lineage.mjs";
import { signPackage } from "../lib/pqx/package.mjs";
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
async function keySet() {
  const ed = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey)), mlRaw = publicKeyFromSeed("ml-dsa-65", seed);
  return { ed, seed, keys: [{ alg: "ed25519", key: b64(edRaw) }, { alg: "ml-dsa-65", key: b64(mlRaw) }],
    kids: { ed25519: await keyIdV1("ed25519", edRaw), "ml-dsa-65": await keyIdV1("ml-dsa-65", mlRaw) },
    signers: () => [{ alg: "ed25519", key: ed }, { alg: "ml-dsa-65", key: seed.slice() }] };
}
async function recoveryKey() { const seed = crypto.getRandomValues(new Uint8Array(48)), raw = publicKeyFromSeed(RECOVERY_ALG, seed); return { seed, raw, kid: await keyIdV1(RECOVERY_ALG, raw) }; }
const base = (o) => ({ v: 1, type: "publisher-key-event", policy: "v1-hybrid", ...o });
const ev = (r, loggedAt) => ({ entry: r.signed.entry, sig: r.signed.sig, loggedAt });

const K1 = await keySet(), K2 = await keySet(), K3 = await keySet(), THIEF = await keySet(), R1 = await recoveryKey(), R2 = await recoveryKey();
const G = await signKeyEvent({ statement: base({ publisher: null, seq: 0, prev: null, op: "genesis", keys: K1.keys, recovery: R1.kid }), signers: K1.signers(), submitter: K1.ed });
const NAME = G.name;
const ROT = await signKeyEvent({ statement: base({ publisher: NAME, seq: 1, prev: G.head, op: "hybrid-rotation", keys: K2.keys, recovery: R1.kid }), signers: [...K1.signers(), ...K2.signers()], submitter: K1.ed });
const THIEFROT = await signKeyEvent({ statement: base({ publisher: NAME, seq: 1, prev: G.head, op: "hybrid-rotation", keys: THIEF.keys, recovery: R1.kid }), signers: [...K1.signers(), ...THIEF.signers()], submitter: K1.ed });
const REC = (since) => signKeyEvent({ statement: base({ publisher: NAME, seq: 1, prev: G.head, op: "recovery", keys: K3.keys, recovery: R2.kid, recoveryKey: b64(R1.raw), compromisedSince: since }),
  signers: [{ alg: RECOVERY_ALG, key: R1.seed.slice() }, ...K3.signers()], submitter: K3.ed });

const PV = JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/package.json"), "utf8"));
const APP = JSON.parse(PV.valid.statementText).app;
const FILES = Object.fromEntries(Object.entries(JSON.parse(PV.valid.envelope).files).map(([p, b]) => [p, new Uint8Array(Buffer.from(b, "base64"))]));
const HASHES = JSON.parse(PV.valid.statementText).files;
async function pkg(k, seq, head, { publisher = NAME, version = APP.version, lineage } = {}) {
  return signPackage({ statement: { v: 1, type: "package-release", policy: "v1-hybrid", publisher, lineage: { seq, head },
    keys: [{ alg: "ed25519", kid: k.kids.ed25519 }, { alg: "ml-dsa-65", kid: k.kids["ml-dsa-65"] }], app: { ...APP, version }, files: HASHES },
  files: FILES, keys: { ed25519: k.ed, "ml-dsa-65": k.seed.slice() }, lineage });
}
const status = (...events) => ({ pqxKeyEvents: events, keyEvents: [] });

// An offline bundle: the events logged in a small witnessed test log, with inclusion proofs.
async function bundleOf(items) {
  const logKey = await newKey(), w = await newKey();
  let clock = 0; const log = new Log("log.pwx.example/test", logKey, () => clock);
  for (const [r, t] of items) { clock = t; await log.append(r.signed); }
  const witness = new Witness("witness.example/w1", w, log.vkey, "log.pwx.example/test", () => clock);
  const cp = await log.checkpoint(), note = addCosigs(cp, [await witness.cosign(cp, [])]);
  const trust = { origin: "log.pwx.example/test", log: { name: "log.pwx.example/test", key: logKey.key }, witnesses: [{ name: "witness.example/w1", key: w.key }], quorum: 1 };
  const bundle = [];
  for (let i = 0; i < items.length; i++) { const r = await receipt(log, i, note); bundle.push({ leaf: r.leaf, index: r.index, proof: r.proof, checkpoint: r.checkpoint }); }
  return { bundle, trusts: [trust] };
}

test("load: packageFormat and manifestView", async () => {
  assert.equal(packageFormat(PV.valid.envelope), "v1");
  assert.equal(packageFormat('{"manifest":"{}","sig":{},"files":{}}'), "v0");
  assert.equal(packageFormat("not json"), "v0");
  const m = manifestView(JSON.parse(PV.valid.statementText));
  assert.equal(m.id, APP.id); assert.equal(m.publisher, m.author); assert.equal(m.pwx, "1");
});

test("load: first install checked online pins the publisher; the keys go to the app origin", async () => {
  const now = T0 + DAY, r = await checkV1({ text: await pkg(K1, 0, G.head), status: status(ev(G, T0)), now });
  assert.equal(r.publisher, NAME); assert.equal(r.checkedOnline, true);
  assert.deepEqual(r.pin, { policy: "v1-hybrid", seq: 0, head: G.head });
  assert.deepEqual(r.keys.map((k) => [k.alg, k.kid]), [["ed25519", K1.kids.ed25519], ["ml-dsa-65", K1.kids["ml-dsa-65"]]]);
  assert.equal(r.keys[0].key, K1.keys[0].key);
});

test("load: first install offline from the package's own bundle (D8): accepted, not checked against the log", async () => {
  const { bundle, trusts } = await bundleOf([[G, T0]]);
  const r = await checkV1({ text: await pkg(K1, 0, G.head, { lineage: bundle }), status: null, trusts, now: T0 + DAY });
  assert.equal(r.checkedOnline, false); assert.equal(r.pin.seq, 0);
  // No status list and no bundle: nothing to check the keys against.
  assert.equal(await code(() => checkV1({ text: PV.valid.envelope, status: null, now: T0 + DAY })), "PQX_ERR_OFFLINE_PROOF_MISSING");
});

test("load: a bundle that stops before what this device has seen is refused until it can check online", async () => {
  const { bundle, trusts } = await bundleOf([[G, T0]]);
  const pins = { [NAME]: { policy: "v1-hybrid", seq: 1, head: ROT.head } };
  assert.equal(await code(async () => checkV1({ text: await pkg(K1, 0, G.head, { lineage: bundle }), status: null, pins, trusts, now: T0 + 20 * DAY })), "PQX_ERR_OFFLINE_PROOF_MISSING");
  // With the status list it's decided properly: K1 was retired by the rotation, so a new install is refused.
  assert.equal(await code(async () => checkV1({ text: await pkg(K1, 0, G.head), status: status(ev(G, T0), ev(ROT, T0 + DAY)), pins, now: T0 + 20 * DAY })), "PQX_ERR_REVOKED_OR_UNTRUSTED");
});

test("load: a pinned head the history doesn't have is refused; one a recovery replaced is fine", async () => {
  const st = status(ev(G, T0), ev(ROT, T0 + DAY));
  assert.equal(await code(async () => checkV1({ text: await pkg(K1, 0, G.head), status: st, pins: { [NAME]: { policy: "v1-hybrid", seq: 1, head: "A".repeat(43) } }, now: T0 + 2 * DAY })), "PQX_ERR_LINEAGE_BROKEN");
  // The device saw the thief's waiting rotation; the owner's recovery took its place.
  const C = await REC(T0 + DAY);
  const r = await checkV1({ text: await pkg(K3, 1, C.head), status: status(ev(G, T0), ev(THIEFROT, T0 + 2 * DAY), ev(C, T0 + 3 * DAY)),
    pins: { [NAME]: { policy: "v1-hybrid", seq: 1, head: THIEFROT.head } }, now: T0 + 4 * DAY });
  assert.deepEqual(r.pin, { policy: "v1-hybrid", seq: 1, head: C.head });
});

test("load: an installed release keeps its install time: still opens after a rotation, but not after a recovery cut it off", async () => {
  const text = await pkg(K1, 0, G.head), later = T0 + 30 * DAY;
  const after = status(ev(G, T0), ev(ROT, T0 + DAY));
  assert.equal((await checkV1({ text, status: after, now: later, t: T0 + 2 * DAY })).publisher, NAME, "verified on day 2, K1 current then");
  assert.equal(await code(() => checkV1({ text, status: after, now: later })), "PQX_ERR_REVOKED_OR_UNTRUSTED", "a new install now: K1 retired");
  const C = await REC(T0 + DAY);
  const cut = status(ev(G, T0), ev(C, T0 + 5 * DAY));
  assert.equal(await code(() => checkV1({ text, status: cut, now: later, t: T0 + 2 * DAY })), "PQX_ERR_REVOKED_OR_UNTRUSTED", "installed after the theft");
  assert.equal((await checkV1({ text, status: cut, now: later, t: T0 + DAY / 2 })).publisher, NAME, "installed before the theft");
  assert.equal(await code(() => checkV1({ text, status: after, now: T0, t: T0 + DAY })), "PQX_ERR_MALFORMED_PAYLOAD", "t after now");
});

test("load: the installed app's publisher must not change", async () => {
  assert.equal(await code(async () => checkV1({ text: await pkg(K1, 0, G.head), status: status(ev(G, T0)), existing: { author: "pwx1:" + "A".repeat(43), publisher: "x" }, now: T0 + DAY })), "PQX_ERR_REVOKED_OR_UNTRUSTED");
});

// ---------- v0 publishers that moved to hybrid ----------
const v0k = await newKey(), v0rec = await newKey();
const V0A = `ed25519:${v0k.key}`;
const v0create = async () => { const e = { entry: (await signEntry(v0k, { type: "key-event", author: V0A, op: "create", keys: [pub(v0k)], recovery: null })).entry, loggedAt: T0 - 30 * DAY }; e.entry.recovery = await v0KeyId(pub(v0rec)); return e; };
const v0Pair = async () => ({ privateKey: v0k.priv, publicKey: await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: Buffer.from(v0k.key, "base64").toString("base64url") }, { name: "Ed25519" }, true, ["verify"]) });
const UP = await signKeyEvent({ statement: base({ publisher: V0A, seq: 0, prev: null, op: "v0-to-hybrid-upgrade", keys: K1.keys, recovery: R1.kid, v0: { key: v0k.key } }),
  signers: [{ alg: "ed25519", key: await v0Pair() }, ...K1.signers()], submitter: await v0Pair() });

test("load: v0 packages are refused once the publisher's upgrade is in effect, and the pin keeps it so offline", async () => {
  const st = { pqxKeyEvents: [ev(UP, T0)], keyEvents: [await v0create()] }, manifest = { publisher: V0A };
  const during = await checkV0Policy({ manifest, status: st, now: T0 + 3 * DAY });
  assert.equal(during.refusal, null, "during the 7-day wait v0 still installs");
  assert.deepEqual(during.pendingUpgrade, { loggedAt: T0, effectiveAt: T0 + WAIT });
  const after = await checkV0Policy({ manifest, status: st, now: T0 + WAIT + DAY });
  assert.equal(after.refusal?.code, "PQX_ERR_DOWNGRADE_FORBIDDEN"); assert.equal(after.pin.policy, "v1-hybrid");
  const offline = await checkV0Policy({ manifest, status: null, pins: { [V0A]: after.pin }, now: T0 + WAIT + 2 * DAY });
  assert.equal(offline.refusal?.code, "PQX_ERR_DOWNGRADE_FORBIDDEN");
  assert.equal((await checkV0Policy({ manifest: { publisher: "ed25519:" + "A".repeat(43) + "=" }, status: st, now: T0 + WAIT + DAY })).refusal, null, "other publishers unaffected");
  assert.equal((await checkV0Policy({ manifest: { publisher: "ed25519:" + "B".repeat(43) + "=" }, status: st, now: T0 + WAIT + DAY })).refusal, null, "a v0-only spelling: no v1 history");
  // The upgraded publisher's v1 package, same publisher name.
  const r = await checkV1({ text: await pkg(K1, 0, UP.head, { publisher: V0A }), status: st, existing: { publisher: V0A }, now: T0 + WAIT + DAY });
  assert.equal(r.publisher, V0A);
});

test("load: mergePin never lowers the policy or the seq", () => {
  let p = mergePin({}, NAME, { policy: "v1-hybrid", seq: 2, head: "h2" });
  p = mergePin(p, NAME, { policy: "v0", seq: 1, head: "h1" });
  assert.deepEqual(p[NAME], { policy: "v1-hybrid", seq: 2, head: "h2" });
  p = mergePin(p, NAME, { policy: "v1-hybrid", seq: 3, head: "h3" });
  assert.deepEqual(p[NAME], { policy: "v1-hybrid", seq: 3, head: "h3" });
});

test("load (3c review 1): a pin a recovery replaced is replaced, not kept by max(seq)", async () => {
  const TH2 = await keySet();
  const R2b = await signKeyEvent({ statement: base({ publisher: NAME, seq: 2, prev: THIEFROT.head, op: "hybrid-rotation", keys: TH2.keys, recovery: R1.kid }), signers: [...THIEF.signers(), ...TH2.signers()], submitter: THIEF.ed });
  const C = await REC(T0 + DAY), now = T0 + 5 * DAY;
  const thiefPin = { [NAME]: { policy: "v1-hybrid", seq: 2, head: R2b.head } };
  // (The thief's second rotation is signed by keys that aren't in effect yet, so it's dropped; the pin
  // still names it, as a device could have pinned from a bundle.) The owner's recovery at seq 1:
  const r = await checkV1({ text: await pkg(K3, 1, C.head), status: status(ev(G, T0), ev(THIEFROT, T0 + 2 * DAY), ev(C, T0 + 3 * DAY)),
    pins: { [NAME]: { policy: "v1-hybrid", seq: 1, head: THIEFROT.head } }, now });
  assert.equal(r.pinReplaced, true);
  const merged = mergePin(thiefPin, NAME, r.pin, { replace: r.pinReplaced });
  assert.deepEqual(merged[NAME], { policy: "v1-hybrid", seq: 1, head: C.head });
  assert.equal(mergePin({ [NAME]: { policy: "v1-hybrid", seq: 0, head: "x" } }, NAME, { policy: "v0", seq: 0, head: "y" }, { replace: true })[NAME].policy, "v1-hybrid", "never lowers the policy");
});

test("load (3c review 8): a status list that disagrees with the pin doesn't replace it", async () => {
  const st = { pqxKeyEvents: [ev(UP, T0)], keyEvents: [await v0create()] };
  const pins = { [V0A]: { policy: "v1-hybrid", seq: 0, head: "A".repeat(43) } };
  const r = await checkV0Policy({ manifest: { publisher: V0A }, status: st, pins, now: T0 + WAIT + DAY });
  assert.deepEqual(r.pin, pins[V0A]); assert.equal(r.refusal?.code, "PQX_ERR_DOWNGRADE_FORBIDDEN");
});

