// lib/pqx (PQX-02): the provider against the primitive vectors with exact error codes, the v1
// canonical rules, malformed input, random mutations, signing, the native/portable cross-check and
// the vendored files' integrity. Runs in Node; tests/pqx_browser_test.py runs the same provider in
// Chromium, Firefox and WebKit.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as P from "../lib/pqx/provider.mjs";
import { parseV1, canonicalBytesV1 } from "../lib/pqx/canonical.mjs";
import { keyIdV1, keyIdMatches, ALGS, DOMAINS, LIMITS } from "../lib/pqx/registry.mjs";
import { PqxError } from "../lib/pqx/errors.mjs";
import { ml_dsa65 } from "../lib/vendor/noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "../lib/vendor/noble/post-quantum/slh-dsa.js";
import { sha256 as nsha256, sha512 as nsha512 } from "../lib/vendor/noble/hashes/sha2.js";

const V = JSON.parse(readFileSync(new URL("./vectors/pqx/primitives.json", import.meta.url), "utf8"));
const H = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (u) => Buffer.from(u).toString("hex");
const te = new TextEncoder();
const pk = (alg) => H(V.keys[alg].publicKeyHex);
const S0 = V.statements[0];

// Run fn; return the PqxError code it threw. Fails the test if it returned or threw something else.
async function code(fn) {
  try { const r = await fn(); assert.fail(`expected a refusal, got ${r}`); }
  catch (e) { if (!(e instanceof PqxError)) throw e; return e.code; }
}

test("pqx provider: all 24 vector signatures verify", async () => {
  for (const s of V.statements) for (const [alg, sig] of Object.entries(s.signatures))
    assert.equal(await P.verify({ alg, publicKey: pk(alg), signature: H(sig), domain: s.domain, message: H(s.canonicalHex) }), true, `${s.domain} ${alg}`);
});

test("pqx provider: every vector rejection gives its exact provider error code", async () => {
  for (const r of V.signatureReject) {
    const msg = H(V.statements.find((s) => s.domain === r.statementOf).canonicalHex);
    assert.equal(await code(() => P.verify({ alg: r.alg, publicKey: pk(r.alg), signature: H(r.signature), domain: r.domain, message: msg })), r.providerError, r.name);
  }
});

test("pqx provider: public keys and key IDs from the published seeds", async () => {
  for (const alg of ["ml-dsa-65", "slh-dsa-sha2-128s"]) {
    const seed = H(V.keys[alg].seed.hex), copy = seed.slice();
    assert.equal(hex(P.publicKeyFromSeed(alg, seed)), V.keys[alg].publicKeyHex, alg);
    assert.deepEqual(seed, copy, `${alg}: seed unchanged`);
  }
  for (const [alg, k] of Object.entries(V.keys)) {
    assert.equal(await keyIdV1(alg, H(k.publicKeyHex)), k.keyIdV1, alg);
    assert.equal(await keyIdMatches(k.keyIdV1, alg, H(k.publicKeyHex)), true);
  }
  for (const r of V.keyIdReject) assert.equal(await keyIdMatches(r.keyId, "ed25519", pk("ed25519")), false, r.name);
});

test("pqx canonical v1: accepts the canonical vectors, rejects every malformed one (lone surrogates included)", () => {
  for (const c of V.canonical) assert.equal(hex(canonicalBytesV1(parseV1(c.input))), c.canonicalHex, c.name);
  for (const s of V.statements) assert.equal(hex(canonicalBytesV1(s.statement)), s.canonicalHex);
  for (const c of V.canonicalReject) assert.throws(() => parseV1(c.input), (e) => e.code === c.error, c.name);
  // Well-formed surrogate pairs are fine.
  assert.equal(new TextDecoder().decode(canonicalBytesV1({ e: "😀" })), '{"e":"😀"}');
});

test("pqx canonical v1: only JSON values; anything else is refused, never stringified", () => {
  class Thing { constructor() { this.a = 1; } }
  const sparse = [1]; sparse[2] = 3;
  for (const [name, v] of [["undefined", { a: undefined }], ["BigInt", { a: 1n }], ["function", { a() {} }], ["typed array", { a: new Uint8Array(2) }],
    ["date", { a: new Date(0) }], ["class instance", { a: new Thing() }], ["sparse array", sparse], ["fraction", { a: 1.5 }], ["NaN", { a: NaN }],
    ["Infinity", { a: Infinity }], ["unsafe integer", { a: 2 ** 53 }], ["lone surrogate value", { a: "\ud800" }], ["lone surrogate key", { "\udc00": 1 }],
    ["symbol", { a: Symbol("x") }], ["nested too deep", JSON.parse("[".repeat(70) + "]".repeat(70))]])
    assert.throws(() => canonicalBytesV1(v), (e) => e.code === "PQX_ERR_MALFORMED_PAYLOAD", name);
  assert.equal(new TextDecoder().decode(canonicalBytesV1({ z: -0, a: [true, null] })), '{"a":[true,null],"z":0}');
  assert.equal(new TextDecoder().decode(canonicalBytesV1(Object.assign(Object.create(null), { b: 1 }))), '{"b":1}');
  // A getter (or Proxy) is read exactly once: what was checked is what gets canonicalized.
  let reads = 0; const sneaky = { get a() { return reads++ ? "\ud800" : "ok"; } };
  assert.equal(new TextDecoder().decode(canonicalBytesV1(sneaky)), '{"a":"ok"}');
  assert.equal(reads, 1);
});

test("pqx provider: malformed calls are refused with the right code, before any signature work", async () => {
  const good = { alg: "ml-dsa-65", publicKey: pk("ml-dsa-65"), signature: H(S0.signatures["ml-dsa-65"]), domain: S0.domain, message: H(S0.canonicalHex) };
  assert.equal(await P.verify(good), true);
  const cases = [
    ["unknown algorithm", { alg: "ml-dsa-44" }, "PQX_ERR_PQC_UNSUPPORTED"],
    ["algorithm name with different case", { alg: "ML-DSA-65" }, "PQX_ERR_PQC_UNSUPPORTED"],
    ["inherited property as algorithm", { alg: "toString" }, "PQX_ERR_PQC_UNSUPPORTED"],
    ["unknown domain", { domain: "pwx:pqx:v1:other" }, "PQX_ERR_DOMAIN_MISMATCH"],
    ["empty domain", { domain: "" }, "PQX_ERR_DOMAIN_MISMATCH"],
    ["public key as array", { publicKey: Array.from(good.publicKey) }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["public key as ArrayBuffer", { publicKey: good.publicKey.buffer }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["public key one byte short", { publicKey: good.publicKey.subarray(1) }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["signature as hex string", { signature: S0.signatures["ml-dsa-65"] }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["signature missing", { signature: undefined }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["message as string", { message: "hello" }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["message over the size limit", { message: new Uint8Array(LIMITS.statementBytes + 1) }, "PQX_ERR_MALFORMED_PAYLOAD"],
    ["all-zero public key", { publicKey: new Uint8Array(1952) }, "PQX_ERR_PQC_SIG_INVALID"],
    ["different message", { message: te.encode("{}") }, "PQX_ERR_PQC_SIG_INVALID"],
  ];
  for (const [name, change, want] of cases) assert.equal(await code(() => P.verify({ ...good, ...change })), want, name);
  for (const bad of [undefined, null, 1, "x"]) {
    assert.equal(await code(() => P.verify(bad)), "PQX_ERR_MALFORMED_PAYLOAD", `verify(${bad})`);
    assert.equal(await code(() => P.sign(bad)), "PQX_ERR_MALFORMED_PAYLOAD", `sign(${bad})`);
  }
});

test("pqx provider: 600 random mutations of valid signatures never verify", async () => {
  for (const alg of ["ed25519", "ml-dsa-65", "slh-dsa-sha2-128s"]) {
    const base = H(S0.signatures[alg]), msg = H(S0.canonicalHex);
    for (let i = 0; i < 200; i++) {
      const s = base.slice(), n = 1 + (i % 4);
      for (let j = 0; j < n; j++) s[crypto.getRandomValues(new Uint32Array(1))[0] % s.length] ^= 1 << (i + j) % 8;
      if (hex(s) === hex(base)) continue;
      const c = await code(() => P.verify({ alg, publicKey: pk(alg), signature: s, domain: S0.domain, message: msg }));
      assert.ok(c === "PQX_ERR_CLASSICAL_SIG_INVALID" || c === "PQX_ERR_PQC_SIG_INVALID" || c === "PQX_ERR_MALFORMED_PAYLOAD", `${alg} mutation ${i}: ${c}`);
    }
  }
});

test("pqx provider: signing, for all four algorithms, with domain, self-check and hedging", async () => {
  const msg = te.encode('{"hello":"pwx"}'), domain = DOMAINS[4];
  // ML-DSA-65 and SLH-DSA from seeds; signatures differ each time (hedged) and verify.
  for (const alg of ["ml-dsa-65", "slh-dsa-sha2-128s"]) {
    const seed = crypto.getRandomValues(new Uint8Array(ALGS[alg].seed)), copy = seed.slice();
    const a = await P.sign({ alg, key: seed, domain, message: msg });
    assert.deepEqual(seed, copy, `${alg}: seed unchanged`);
    assert.equal(hex(a.publicKey), hex(P.publicKeyFromSeed(alg, seed)));
    assert.equal(await P.verify({ alg, publicKey: a.publicKey, signature: a.signature, domain, message: msg }), true);
    assert.equal(await code(() => P.verify({ alg, publicKey: a.publicKey, signature: a.signature, domain: DOMAINS[0], message: msg })), "PQX_ERR_PQC_SIG_INVALID", `${alg}: other domain`);
    const b = await P.sign({ alg, key: seed, domain, message: msg });
    assert.notEqual(hex(a.signature), hex(b.signature), `${alg}: hedged`);
    assert.equal(await code(() => P.sign({ alg, key: seed.subarray(1), domain, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", `${alg}: short seed`);
  }
  // Ed25519 and P-256 with WebCrypto key pairs; the private key never needs to be extractable.
  for (const [alg, params] of [["ed25519", { name: "Ed25519" }], ["ecdsa-p256", { name: "ECDSA", namedCurve: "P-256" }]]) {
    const kp = await crypto.subtle.generateKey(params, false, ["sign", "verify"]);
    const r = await P.sign({ alg, key: kp, domain, message: msg });
    assert.equal(r.publicKey.length, ALGS[alg].publicKey);
    assert.equal(hex(r.publicKey), hex(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))));
    assert.equal(await P.verify({ alg, publicKey: r.publicKey, signature: r.signature, domain, message: msg }), true);
    assert.equal(await code(() => P.sign({ alg, key: kp.privateKey, domain, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", `${alg}: a bare private key isn't enough`);
    assert.equal(await code(() => P.sign({ alg, key: { privateKey: kp.publicKey, publicKey: kp.publicKey }, domain, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", `${alg}: public key can't sign`);
    const other = await crypto.subtle.generateKey(params, false, ["sign", "verify"]);
    assert.equal(await code(() => P.sign({ alg, key: { privateKey: kp.privateKey, publicKey: other.publicKey }, domain, message: msg })), alg === "ed25519" ? "PQX_ERR_CLASSICAL_SIG_INVALID" : "PQX_ERR_CLASSICAL_SIG_INVALID", `${alg}: mismatched pair fails its own check`);
  }
  assert.equal(await code(() => P.sign({ alg: "ml-dsa-65", key: new Uint8Array(32), domain: "x", message: msg })), "PQX_ERR_DOMAIN_MISMATCH");
});

test("pqx provider: native ML-DSA-65 and the portable code agree (when native exists)", async () => {
  const caps = await P.capabilities();
  assert.equal(caps["ml-dsa-65"].verify, true);
  const SC = globalThis.SubtleCrypto;
  const nativeClaimed = typeof SC?.supports === "function" && SC.supports("sign", { name: "ML-DSA-65", context: new Uint8Array(1) });
  // If the platform says it has native ML-DSA-65, the self-check must accept it: a silent fall back
  // to portable signing would hide a native regression.
  assert.equal(caps["ml-dsa-65"].nativeSigning, !!nativeClaimed, "native ML-DSA-65 availability");
  if (!nativeClaimed) return;
  for (let i = 0; i < 20; i++) {
    const seed = crypto.getRandomValues(new Uint8Array(32)), msg = crypto.getRandomValues(new Uint8Array(1 + i * 7)), domain = DOMAINS[i % 6];
    const { signature, publicKey } = await P.sign({ alg: "ml-dsa-65", key: seed, domain, message: msg });   // native path
    assert.equal(ml_dsa65.verify(signature, msg, publicKey, { context: te.encode(domain) }), true);
    const key = await crypto.subtle.importKey("raw-public", publicKey, { name: "ML-DSA-65" }, false, ["verify"]);
    const { secretKey } = ml_dsa65.keygen(seed.slice());
    const psig = ml_dsa65.sign(msg, secretKey, { context: te.encode(domain) });
    assert.equal(await crypto.subtle.verify({ name: "ML-DSA-65", context: te.encode(domain) }, key, psig, msg), true);
  }
});

test("pqx provider: error messages never carry key, signature or message bytes", async () => {
  const sig = H(S0.signatures["ml-dsa-65"]); sig[50] ^= 1;
  for (const call of [
    () => P.verify({ alg: "ml-dsa-65", publicKey: pk("ml-dsa-65"), signature: sig, domain: S0.domain, message: H(S0.canonicalHex) }),
    () => P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: H(S0.signatures["ml-dsa-65"]), domain: S0.domain, message: H(S0.canonicalHex) }),
    () => P.sign({ alg: "slh-dsa-sha2-128s", key: new Uint8Array(47), domain: S0.domain, message: new Uint8Array(1) }),
  ]) {
    try { await call(); assert.fail("expected a refusal"); }
    catch (e) { assert.ok(e instanceof PqxError); assert.ok(e.message.length < 120 && !/[0-9a-f]{16}/i.test(e.message), e.message); }
  }
});

test("pqx vendor: undoing the recorded import rewrites gives back the audited, published files", () => {
  // The audit's published SHA-256 of each file (docs/evidence/noble-audit-2026-12-05/results/provenance.txt),
  // kept here rather than read from PROVENANCE.json, so editing a file and PROVENANCE.json together still fails.
  const PUBLISHED = {
    "post-quantum/ml-dsa.js": "7c64e733930b115b72bd0585731d8202f1caa819e081cc1e682a19d1fcbcfbda",
    "post-quantum/slh-dsa.js": "95c9292df4c2b371f6547d63ebe933d50c058f8068543285c665f4b54e14abe5",
    "post-quantum/_crystals.js": "f8a50221e4d2e7e849e8e4f7443ecff2f722581aef592c907ed57a5480c72885",
    "post-quantum/utils.js": "01e9046ea3e45fe7569d3ae2881515d0a9446882d602255ab7627915aa0fd2af",
    "hashes/sha3.js": "9a81e1edb24eae27b335533220167609cfb58008c5690e140ce478acdc669f32",
    "hashes/sha2.js": "471746bba6ec4c6238ca41358d1d3b40b6ff31cf3363f0b4d550c649c1a8e83b",
    "hashes/hmac.js": "fec9f8f3aeda785ea2de91cc4c059d54ef98196261c026c43f48341007ae52c9",
    "hashes/_md.js": "60cf3010fda89e3e4d3f0e7ff1ce249e9c467f34b4fd41b6fd6101d9f69be763",
    "hashes/_u64.js": "b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102",
    "hashes/utils.js": "037ad49adb78168b6b699598fd33f85f7877456b1d28b4d032e2a1a16807947c",
    "curves/utils.js": "be9ff86aef76419376e4d66cf01a134f3117f1f8dd62d81f1b79100145503367",
    "curves/abstract/fft.js": "a4b2ff7ca33f4acc85d61f0e83ec3303c3f6b38ecc19b20d0f6462d820e518cf",
    "curves/abstract/modular.js": "9ced3aa10598277a735e54f7b61d88e929d565da884ba5385f9006ebb3b6aab2",
  };
  const prov = JSON.parse(readFileSync(new URL("../lib/vendor/noble/PROVENANCE.json", import.meta.url), "utf8"));
  assert.deepEqual(Object.keys(prov.files).sort(), Object.keys(PUBLISHED).sort());
  let rewrites = 0;
  for (const [rel, want] of Object.entries(PUBLISHED)) {
    let text = readFileSync(new URL(`../lib/vendor/noble/${rel}`, import.meta.url), "utf8");
    // Undo each recorded rewrite, last first, checking the vendored text has exactly the recorded path there.
    for (const e of [...prov.files[rel].rewrites].sort((x, y) => y.at - x.at)) {
      assert.equal(text.slice(e.at, e.at + e.to.length), e.to, `${rel}: rewrite at ${e.at}`);
      assert.match(e.from, /^@noble\/(post-quantum|hashes|curves)\/[\w./-]+\.js$/);
      text = text.slice(0, e.at) + e.from + text.slice(e.at + e.to.length);
      rewrites++;
    }
    assert.equal(createHash("sha256").update(text).digest("hex"), want, `${rel}: only the recorded import paths differ from the published file`);
  }
  assert.equal(rewrites, 11);
  assert.equal(prov.packages["@noble/post-quantum"].version, "0.7.1");
});

test("pqx provider: canonical key and signature encodings, the same answer everywhere", async () => {
  const msg = H(S0.canonicalHex), d = S0.domain;
  // P-256: only the uncompressed 0x04 form; 0x06/0x07 (hybrid) would give one key two key IDs.
  const p = pk("ecdsa-p256"), sig = H(S0.signatures["ecdsa-p256"]);
  for (const prefix of [0x06, 0x07, 0x02, 0x03, 0x00]) {
    const q = p.slice(); q[0] = prefix;
    assert.equal(await code(() => P.verify({ alg: "ecdsa-p256", publicKey: q, signature: sig, domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", `P-256 prefix ${prefix}`);
    assert.equal(await keyIdMatches(V.keys["ecdsa-p256"].keyIdV1, "ecdsa-p256", q), false);
  }
  // Ed25519: small-order and non-canonical public keys, non-canonical or small-order R, S >= L.
  const small = ["0100000000000000000000000000000000000000000000000000000000000000", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0100000000000000000000000000000000000000000000000000000000000080"];
  const noncanonical = ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"];
  const esig = H(S0.signatures.ed25519);
  for (const k of [...small, ...noncanonical])
    assert.equal(await code(() => P.verify({ alg: "ed25519", publicKey: H(k), signature: esig, domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", `Ed25519 key ${k.slice(0, 8)}`);
  for (const r of [...small, ...noncanonical]) {
    const s2 = esig.slice(); s2.set(H(r), 0);
    assert.equal(await code(() => P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: s2, domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", `Ed25519 R ${r.slice(0, 8)}`);
  }
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const le = (u) => { let n = 0n; for (let i = u.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(u[i]); return n; };
  const toLe = (n) => { const u = new Uint8Array(32); for (let i = 0; i < 32; i++) { u[i] = Number(n & 255n); n >>= 8n; } return u; };
  const sPlusL = esig.slice(); sPlusL.set(toLe(le(esig.subarray(32)) + L), 32);
  assert.equal(await code(() => P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: sPlusL, domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD", "S + L");
});

test("pqx provider: inputs are copied at entry; tricks with views, Proxies and options don't help", async () => {
  const msg = H(S0.canonicalHex), d = S0.domain, good = H(S0.signatures.ed25519);
  // Change the caller's buffer from bad to good while verify() is awaiting: the copy taken at entry wins.
  const sig = good.slice(); sig[0] ^= 1;
  const pending = P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: sig, domain: d, message: msg });
  sig.set(good);
  assert.equal(await code(() => pending), "PQX_ERR_CLASSICAL_SIG_INVALID");
  // A Proxy or a lying subclass isn't bytes, or is judged by its real length.
  assert.equal(await code(() => P.verify({ alg: "ed25519", publicKey: new Proxy(pk("ed25519"), {}), signature: good, domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD");
  class Liar extends Uint8Array { get length() { return 64; } }
  const liar = new Liar(65); liar.set(good);
  assert.equal(await code(() => P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: liar, domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD");
  assert.equal(await code(() => P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: new DataView(good.buffer), domain: d, message: msg })), "PQX_ERR_MALFORMED_PAYLOAD");
  // A Uint8Array over a SharedArrayBuffer is copied, then verified like any other.
  const shared = new Uint8Array(new SharedArrayBuffer(64)); shared.set(good);
  assert.equal(await P.verify({ alg: "ed25519", publicKey: pk("ed25519"), signature: shared, domain: d, message: msg }), true);
  // Only the options object's own properties count; a throwing getter is a refusal, not a crash.
  const opts = { alg: "ed25519", publicKey: pk("ed25519"), signature: good, domain: d, message: msg };
  assert.equal(await code(() => P.verify(Object.create(opts))), "PQX_ERR_PQC_UNSUPPORTED");
  assert.equal(await code(() => P.verify({ ...opts, get signature() { throw new Error("boom"); } })), "PQX_ERR_MALFORMED_PAYLOAD");
});

test("pqx provider: signatures made without a context, with an empty one, or in pre-hash mode are refused", async () => {
  const msg = te.encode('{"no":"context"}'), d = DOMAINS[0];
  const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  const slh = slh_dsa_sha2_128s.keygen(crypto.getRandomValues(new Uint8Array(48)));
  const cases = [
    ["ML-DSA-65, no context", "ml-dsa-65", ml.publicKey, ml_dsa65.sign(msg, ml.secretKey)],
    ["ML-DSA-65, empty context", "ml-dsa-65", ml.publicKey, ml_dsa65.sign(msg, ml.secretKey, { context: new Uint8Array(0) })],
    ["ML-DSA-65, pre-hash with the right context", "ml-dsa-65", ml.publicKey, ml_dsa65.prehash(nsha512).sign(msg, ml.secretKey, { context: te.encode(d) })],
    ["SLH-DSA, no context", "slh-dsa-sha2-128s", slh.publicKey, slh_dsa_sha2_128s.sign(msg, slh.secretKey)],
    ["SLH-DSA, empty context", "slh-dsa-sha2-128s", slh.publicKey, slh_dsa_sha2_128s.sign(msg, slh.secretKey, { context: new Uint8Array(0) })],
    ["SLH-DSA, pre-hash with the right context", "slh-dsa-sha2-128s", slh.publicKey, slh_dsa_sha2_128s.prehash(nsha256).sign(msg, slh.secretKey, { context: te.encode(d) })],
  ];
  for (const [name, alg, publicKey, signature] of cases)
    assert.equal(await code(() => P.verify({ alg, publicKey, signature, domain: d, message: msg })), "PQX_ERR_PQC_SIG_INVALID", name);
  // Control: the same keys with the right context verify.
  assert.equal(await P.verify({ alg: "ml-dsa-65", publicKey: ml.publicKey, signature: ml_dsa65.sign(msg, ml.secretKey, { context: te.encode(d) }), domain: d, message: msg }), true);
});

test("pqx canonical v1: statement size limit applies to text and bytes", () => {
  assert.throws(() => parseV1(JSON.stringify({ a: "x".repeat(LIMITS.statementBytes) })), (e) => e.code === "PQX_ERR_MALFORMED_PAYLOAD");
  assert.throws(() => canonicalBytesV1({ a: "é".repeat(LIMITS.statementBytes / 2) }), (e) => e.code === "PQX_ERR_MALFORMED_PAYLOAD");
});
