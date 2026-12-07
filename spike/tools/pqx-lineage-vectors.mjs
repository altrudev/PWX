#!/usr/bin/env node
// PQX-03 slice 3b: key-event vectors (tests/vectors/pqx/key-events.json).
// Usage: node tools/pqx-lineage-vectors.mjs           write the file
//        node tools/pqx-lineage-vectors.mjs --check   fail if the file differs
//
// A fixed history from fixed keys (pairs A and B, recovery keys R1 and R2), every signature
// deterministic (Ed25519 by design; ML-DSA-65 and SLH-DSA-SHA2-128s with noble's deterministic
// variants, cross-checked against OpenSSL's `deterministic:1`), so every engine must agree byte
// for byte:
//   seq 0 genesis (A, R1) · seq 1 rotation A → B · seq 2 recovery by R1 to A, next recovery R2.
// Then: the expected history at given times, key lookups with their answers, and malformed or
// unauthorised events with their exact codes.
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { ml_dsa65 } from "../lib/vendor/noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "../lib/vendor/noble/post-quantum/slh-dsa.js";
import { canonicalize } from "../lib/pwx-verify.mjs";
import { canonicalBytesV1 } from "../lib/pqx/canonical.mjs";
import { classicalMessage, keyIdV1 } from "../lib/pqx/registry.mjs";
import { DOMAIN, ENTRY_TYPE, WAIT } from "../lib/pqx/lineage.mjs";

const here = new URL(".", import.meta.url).pathname, spike = join(here, "..");
const OUT = join(spike, "tests/vectors/pqx/key-events.json");
const P = JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/primitives.json"), "utf8"));
const H = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (u) => Buffer.from(u).toString("hex"), b64 = (u) => Buffer.from(u).toString("base64");
const te = new TextEncoder(), td = new TextDecoder();
const sha = async (u) => new Uint8Array(await crypto.subtle.digest("SHA-256", u));
const label = (s) => te.encode(`pwx:pqx:v1:test-vector:${s}`);

// ---------- fixed keys ----------
async function edFromSeed(seed) {
  const priv = await crypto.subtle.importKey("pkcs8", Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), { name: "Ed25519" }, true, ["sign"]);
  const raw = new Uint8Array(Buffer.from((await crypto.subtle.exportKey("jwk", priv)).x, "base64url"));
  return { seed, priv, raw };
}
async function pair(name, edSeed, mlSeed) {
  const ed = await edFromSeed(edSeed), ml = ml_dsa65.keygen(mlSeed.slice());
  return { name, ed, ml: { seed: mlSeed, ...ml }, kids: { ed25519: await keyIdV1("ed25519", ed.raw), "ml-dsa-65": await keyIdV1("ml-dsa-65", ml.publicKey) },
    keys: [{ alg: "ed25519", key: b64(ed.raw) }, { alg: "ml-dsa-65", key: b64(ml.publicKey) }] };
}
const A = await pair("A", H(P.keys.ed25519.seed.hex), H(P.keys["ml-dsa-65"].seed.hex));
const B = await pair("B", Buffer.from(await sha(label("lineage:B:ed25519"))), await sha(label("lineage:B:ml-dsa-65")));
const slh = async (seed) => { const k = slh_dsa_sha2_128s.keygen(seed.slice()); return { seed, ...k, kid: await keyIdV1("slh-dsa-sha2-128s", k.publicKey) }; };
const R1 = await slh(H(P.keys["slh-dsa-sha2-128s"].seed.hex));
// R2's seed: the first 48 bytes of SHA-512(label), as for the primitive SLH-DSA key.
const R2fixed = await slh(new Uint8Array(await crypto.subtle.digest("SHA-512", label("lineage:R2"))).subarray(0, 48));

// ---------- deterministic signing ----------
const signEd = async (k, bytes) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, k.priv, classicalMessage(DOMAIN, bytes)));
const signMl = (k, bytes) => ml_dsa65.sign(bytes, k.secretKey, { context: te.encode(DOMAIN), extraEntropy: false });
const signSlh = (k, bytes) => slh_dsa_sha2_128s.sign(bytes, k.secretKey, { context: te.encode(DOMAIN), extraEntropy: false });
const tmp = mkdtempSync(join(tmpdir(), "pqx-lin-vec-"));
function openssl(alg, seed, bytes) {
  const ossl = (...a) => execFileSync("openssl", a, { stdio: ["ignore", "pipe", "pipe"] });
  const sk = join(tmp, "k.pem"), m = join(tmp, "m"), s = join(tmp, "s");
  ossl("genpkey", "-algorithm", alg, "-pkeyopt", `hexseed:${hex(seed)}`, "-out", sk);
  writeFileSync(m, bytes);
  ossl("pkeyutl", "-sign", "-rawin", "-inkey", sk, "-in", m, "-out", s, "-pkeyopt", "deterministic:1", "-pkeyopt", `hexcontext-string:${hex(te.encode(DOMAIN))}`);
  return hex(readFileSync(s));
}
// signers: list of [alg, key]; submitter: an Ed25519 key among them.
async function event(statement, signers, submitter) {
  const bytes = canonicalBytesV1(statement), sigs = [];
  for (const [alg, k] of signers) {
    const sig = alg === "ed25519" ? await signEd(k, bytes) : alg === "ml-dsa-65" ? signMl(k, bytes) : signSlh(k, bytes);
    const raw = alg === "ed25519" ? k.raw : k.publicKey, kid = await keyIdV1(alg, raw);
    if (!sigs.some((g) => g.kid === kid)) sigs.push({ alg, kid, sig: b64(sig) });
  }
  const entry = { type: ENTRY_TYPE, signer: { alg: "ed25519", key: b64(submitter.raw) }, statement: td.decode(bytes), sigs };
  const sig = b64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, submitter.priv, te.encode(canonicalize(entry)))));
  return { entry, sig, canonicalHex: hex(bytes), head: Buffer.from(await sha(bytes)).toString("base64url") };
}
const base = (o) => ({ v: 1, type: "publisher-key-event", policy: "v1-hybrid", ...o });
const both = (p) => [["ed25519", p.ed], ["ml-dsa-65", p.ml]];

const E0 = await event(base({ publisher: null, seq: 0, prev: null, op: "genesis", keys: A.keys, recovery: R1.kid }), both(A), A.ed);
const NAME = `pwx1:${E0.head}`;
const E1 = await event(base({ publisher: NAME, seq: 1, prev: E0.head, op: "hybrid-rotation", keys: B.keys, recovery: R1.kid }), [...both(A), ...both(B)], A.ed);   // a rotation is logged by the Ed25519 key in effect
const DAY = 86400000, T0 = Date.UTC(2026, 11, 1);
const E2 = await event(base({ publisher: NAME, seq: 2, prev: E1.head, op: "recovery", keys: A.keys, recovery: R2fixed.kid,
  recoveryKey: b64(R1.publicKey), compromisedSince: T0 + 20 * DAY }), [["slh-dsa-sha2-128s", R1], ...both(A)], A.ed);

// OpenSSL agrees on the deterministic PQ signatures.
const sigOf = (e, alg) => hex(Buffer.from(e.entry.sigs.find((g) => g.alg === alg).sig, "base64"));
if (openssl("ML-DSA-65", A.ml.seed, H(E0.canonicalHex)) !== sigOf(E0, "ml-dsa-65")) throw new Error("ML-DSA-65: noble and OpenSSL disagree");
if (openssl("SLH-DSA-SHA2-128s", R1.seed, H(E2.canonicalHex)) !== sigOf(E2, "slh-dsa-sha2-128s")) throw new Error("SLH-DSA: noble and OpenSSL disagree");
rmSync(tmp, { recursive: true, force: true });

// ---------- timeline and expected answers ----------
const t0 = T0, t1 = T0 + DAY, t2 = T0 + 30 * DAY, now = T0 + 40 * DAY;   // rotation in effect at t1 + 7 days; recovery at t2 cuts from T0 + 20 days
const events = [{ ...E0, loggedAt: t0 }, { ...E1, loggedAt: t1 }, { ...E2, loggedAt: t2 }];
const head = (i) => events[i].head;
const ask = (name, who, alg, seq, t, expect) => ({ name, query: { kid: who.kids[alg], alg, publisher: NAME, seq, head: head(seq) }, t, expect });
const lookups = [
  ask("A at seq 0, logged before the rotation took effect", A, "ed25519", 0, t1 + DAY, "ok"),
  ask("A at seq 0 (ML-DSA-65), same time", A, "ml-dsa-65", 0, t1 + DAY, "ok"),
  ask("B at seq 1, during its 7-day wait", B, "ed25519", 1, t1 + 3 * DAY, "PQX_ERR_REVOKED_OR_UNTRUSTED"),
  ask("B at seq 1, after the wait, before the theft", B, "ed25519", 1, t1 + WAIT + DAY, "ok"),
  ask("A at seq 0, after the rotation took effect (retired)", A, "ed25519", 0, t1 + WAIT + DAY, "PQX_ERR_REVOKED_OR_UNTRUSTED"),
  ask("A at seq 1 (not in that event)", A, "ed25519", 1, t1 + WAIT + DAY, "PQX_ERR_REVOKED_OR_UNTRUSTED"),
  ask("B at seq 1, after compromisedSince (cut off)", B, "ml-dsa-65", 1, T0 + 21 * DAY, "PQX_ERR_REVOKED_OR_UNTRUSTED"),
  ask("A at seq 2, after the recovery", A, "ed25519", 2, t2 + DAY, "ok"),
];
lookups.push({ name: "seq 3: not seen on this device", query: { kid: A.kids.ed25519, alg: "ed25519", publisher: NAME, seq: 3, head: head(0) }, t: t2 + DAY, expect: "PQX_ERR_OFFLINE_PROOF_MISSING" });
lookups.push({ name: "seq 1 with another head", query: { kid: B.kids.ed25519, alg: "ed25519", publisher: NAME, seq: 1, head: head(0) }, t: t1 + WAIT + DAY, expect: "PQX_ERR_LINEAGE_BROKEN" });

// ---------- events that must be dropped or refused ----------
const clone = (o) => JSON.parse(JSON.stringify(o));
const reject = [];
const parseReject = (name, entry, error) => reject.push({ name, entry, error });
parseReject("statement not canonical", { ...E0.entry, statement: JSON.stringify(JSON.parse(E0.entry.statement), null, 1) }, "PQX_ERR_MALFORMED_PAYLOAD");
parseReject("unknown op", (() => { const x = clone(E0.entry); x.statement = x.statement.replace('"op":"genesis"', '"op":"merge"'); return x; })(), "PQX_ERR_MALFORMED_PAYLOAD");
parseReject("v1-pqc policy", (() => { const x = clone(E0.entry); x.statement = x.statement.replace('"policy":"v1-hybrid"', '"policy":"v1-pqc"'); return x; })(), "PQX_ERR_PQC_UNSUPPORTED");
parseReject("v0 key-event type", { ...clone(E0.entry), type: "key-event" }, "PQX_ERR_DOMAIN_MISMATCH");
parseReject("duplicate signature", (() => { const x = clone(E0.entry); x.sigs.push(x.sigs[0]); return x; })(), "PQX_ERR_MALFORMED_PAYLOAD");
parseReject("truncated SLH-DSA signature", (() => { const x = clone(E2.entry); const g = x.sigs.find((s) => s.alg === "slh-dsa-sha2-128s"); g.sig = Buffer.from(g.sig, "base64").subarray(1).toString("base64"); return x; })(), "PQX_ERR_MALFORMED_PAYLOAD");
parseReject("log signer not among the event's signers", { ...clone(E2.entry), signer: { alg: "ed25519", key: b64(B.ed.raw) } }, "PQX_ERR_MALFORMED_PAYLOAD");
// Histories that must come out a certain way.
const histories = [
  { name: "the full history", events: [0, 1, 2], now, expect: { length: 3, cancelled: [false, false, false], broken: false, dropped: 0, policyAtNow: "v1-hybrid" } },
  { name: "rotation without genesis is dropped", events: [1], now, expect: { length: 0, cancelled: [], broken: false, dropped: 1, policyAtNow: "v0" } },
  { name: "recovery out of order (before the rotation) is dropped", events: [0, 2], now, expect: { length: 1, cancelled: [false], broken: false, dropped: 1, policyAtNow: "v1-hybrid" } },
];
const tampered = clone(E1.entry); { const g = tampered.sigs.find((s) => s.alg === "ml-dsa-65" && s.kid === A.kids["ml-dsa-65"]); const u = Buffer.from(g.sig, "base64"); u[100] ^= 1; g.sig = u.toString("base64"); }
histories.push({ name: "rotation with the old pair's ML-DSA-65 signature broken is dropped", events: [0, { entry: tampered, loggedAt: t1 }], now, expect: { length: 1, cancelled: [false], broken: false, dropped: 1, policyAtNow: "v1-hybrid" } });

const out = {
  description: "PQX-03 slice 3b key-event vectors, made by tools/pqx-lineage-vectors.mjs. Build the history with buildLineage({ publisher, events: [{ entry, loggedAt }], now }); each lookup runs resolveFrom(state, query, t, now) for the full history; each reject is parseKeyEvent(entry) with its code; each history lists event indexes (or inline events) and the expected shape.",
  domain: DOMAIN, publisher: NAME, wait: WAIT, now,
  keys: { A: { kids: A.kids, publicKeysHex: { ed25519: hex(A.ed.raw), "ml-dsa-65": hex(A.ml.publicKey) } }, B: { kids: B.kids, publicKeysHex: { ed25519: hex(B.ed.raw), "ml-dsa-65": hex(B.ml.publicKey) } },
    R1: { kid: R1.kid, publicKeyHex: hex(R1.publicKey) }, R2: { kid: R2fixed.kid, publicKeyHex: hex(R2fixed.publicKey) } },
  events: events.map((e) => ({ entry: e.entry, sig: e.sig, loggedAt: e.loggedAt, canonicalHex: e.canonicalHex, head: e.head })),
  crossCheck: "ML-DSA-65 (event 0) and SLH-DSA-SHA2-128s (event 2) signatures equal OpenSSL deterministic:1",
  lookups, reject, histories,
};
const text = JSON.stringify(out, null, 1) + "\n";
if (process.argv[2] === "--check") {
  let cur = ""; try { cur = readFileSync(OUT, "utf8"); } catch {}
  if (cur !== text) { console.error("key-events.json differs from a fresh generation"); process.exit(1); }
  console.log(`key-event vectors match (${lookups.length} lookups, ${reject.length} rejections, ${histories.length} histories)`);
} else { writeFileSync(OUT, text); console.log(`wrote ${relative(process.cwd(), OUT)}: 3 events, ${lookups.length} lookups, ${reject.length} rejections, ${histories.length} histories`); }
