// Checks tests/vectors/pqx/primitives.json (made by tools/pqx-vectors.mjs) against PWX's own
// canonicalizer and key-ID code, Node's WebCrypto (Ed25519, P-256, ML-DSA-65 key from seed) and
// node:crypto (ML-DSA-65, SLH-DSA verification through OpenSSL).
// Independent cross-checks (noble, a second canonicalizer) are described in the vectors' README.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, verify as nodeVerify } from "node:crypto";
import { strictParse, canonicalize } from "../lib/pwx-verify.mjs";
import { keyId as keyIdV0 } from "../lib/pwx-keys.mjs";

const V = JSON.parse(readFileSync(new URL("./vectors/pqx/primitives.json", import.meta.url), "utf8"));
const te = new TextEncoder();
const H = (h) => Buffer.from(h, "hex");
const hex = (u) => Buffer.from(u).toString("hex");
const sha256 = (b) => createHash("sha256").update(b).digest();
const keyIdV1 = (alg, raw) => `${alg}:${sha256(Buffer.concat([te.encode(alg), Buffer.of(0), raw])).toString("base64url")}`;
const classical = (tag, bytes) => { const t = te.encode(tag); return Buffer.concat([Buffer.of(t.length), t, bytes]); };

// SPKI wrappers (RFC 5280 SubjectPublicKeyInfo) so node:crypto can load raw PQ public keys.
const derLen = (n) => n < 128 ? Buffer.of(n) : n < 256 ? Buffer.of(0x81, n) : Buffer.of(0x82, n >> 8, n & 255);
const der = (tag, body) => Buffer.concat([Buffer.of(tag), derLen(body.length), body]);
const OID = { "ml-dsa-65": "608648016503040312", "slh-dsa-sha2-128s": "608648016503040314" };   // 2.16.840.1.101.3.4.3.18 / .20
const spki = (alg, raw) => der(0x30, Buffer.concat([der(0x30, der(0x06, H(OID[alg]))), der(0x03, Buffer.concat([Buffer.of(0), raw]))]));
const pqKey = (alg, raw) => createPublicKey({ key: spki(alg, raw), format: "der", type: "spki" });

// Verify one signature the PQX way: exact sizes first (D10), then the algorithm with its domain.
async function verifyPqx(alg, domain, canonicalBytes, sigHex) {
  const [pkLen, sigLen] = V.rules.sizes[alg];
  const raw = H(V.keys[alg].publicKeyHex), sig = H(sigHex);
  if (raw.length !== pkLen || sig.length !== sigLen) return "PQX_ERR_MALFORMED_PAYLOAD";
  let ok;
  if (alg === "ed25519") {
    const k = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "Ed25519" }, k, sig, classical(domain, canonicalBytes));
  } else if (alg === "ecdsa-p256") {
    const k = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, sig, classical(domain, canonicalBytes));
  } else {
    ok = nodeVerify(null, canonicalBytes, { key: pqKey(alg, raw), context: Buffer.from(te.encode(domain)) }, sig);
  }
  return ok === true ? true : alg === "ed25519" || alg === "ecdsa-p256" ? "PQX_ERR_CLASSICAL_SIG_INVALID" : "PQX_ERR_PQC_SIG_INVALID";
}

test("pqx vectors: canonical bytes match PWX's canonicalizer", () => {
  for (const c of V.canonical) {
    const text = canonicalize(strictParse(c.input));
    assert.equal(text, c.canonical, c.name);
    assert.equal(hex(te.encode(text)), c.canonicalHex, c.name);
    assert.equal(hex(sha256(te.encode(text))), c.sha256, c.name);
  }
});

test("pqx vectors: malformed JSON is rejected (lone surrogates: known v0 gap, v1 must reject)", () => {
  for (const c of V.canonicalReject) {
    if (c.v0Accepts) {
      // Documents today's behavior so the gap can't be forgotten: when v1 parsing lands, it must
      // throw here, and this branch flips to assert.throws.
      assert.doesNotThrow(() => strictParse(c.input), `${c.name}: v0 behavior changed, update the vector test`);
      assert.equal(c.error, "PQX_ERR_MALFORMED_PAYLOAD");
    } else {
      assert.throws(() => strictParse(c.input), undefined, c.name);
    }
  }
});

test("pqx vectors: key IDs (v1 for every algorithm, v0 unchanged for Ed25519)", async () => {
  for (const [alg, k] of Object.entries(V.keys)) assert.equal(keyIdV1(alg, H(k.publicKeyHex)), k.keyIdV1, alg);
  const ed = V.keys.ed25519;
  assert.equal(await keyIdV0(JSON.parse(ed.keyIdV0Input)), ed.keyIdV0);
  assert.equal(canonicalize({ alg: "ed25519", key: H(ed.publicKeyHex).toString("base64") }), ed.keyIdV0Input);
  // A key ID is valid only if it equals the recomputed ID exactly (string comparison).
  const valid = (id) => Object.entries(V.keys).some(([alg, k]) => id === keyIdV1(alg, H(k.publicKeyHex)));
  for (const r of V.keyIdReject) assert.equal(valid(r.keyId), false, r.name);
  // Why string comparison matters: a lenient decoder maps the "spare bits set" ID to the same digest.
  const spare = V.keyIdReject.find((r) => r.name.startsWith("non-canonical last character"));
  assert.equal(hex(Buffer.from(spare.keyId.split(":")[1], "base64url")), hex(Buffer.from(ed.keyIdV1.split(":")[1], "base64url")));
});

test("pqx vectors: public keys follow from the published seeds", async () => {
  const ed = V.keys.ed25519;
  const edPriv = await crypto.subtle.importKey("pkcs8", Buffer.concat([H("302e020100300506032b657004220420"), H(ed.seed.hex)]), { name: "Ed25519" }, true, ["sign"]);
  assert.equal(Buffer.from((await crypto.subtle.exportKey("jwk", edPriv)).x, "base64url").toString("hex"), ed.publicKeyHex);
  const ml = V.keys["ml-dsa-65"];
  const mlPriv = await crypto.subtle.importKey("raw-seed", H(ml.seed.hex), { name: "ML-DSA-65" }, true, ["sign"]);
  const mlPub = await crypto.subtle.getPublicKey(mlPriv, ["verify"]);
  assert.equal(hex(new Uint8Array(await crypto.subtle.exportKey("raw-public", mlPub))), ml.publicKeyHex);
  // SLH-DSA from seed and P-256 from d are cross-checked with noble (see README).
});

test("pqx vectors: every statement's bytes, domain message and four signatures verify", async () => {
  for (const s of V.statements) {
    const bytes = te.encode(canonicalize(s.statement));
    assert.equal(hex(bytes), s.canonicalHex, s.domain);
    assert.equal(hex(classical(s.domain, bytes)), s.classicalMessageHex, s.domain);
    assert.equal(s.statement.type, s.domain);
    assert.deepEqual(s.statement.kids, s.statement.algs.map((a) => V.keys[a].keyIdV1));
    for (const [alg, sig] of Object.entries(s.signatures)) assert.equal(await verifyPqx(alg, s.domain, bytes, sig), true, `${s.domain} ${alg}`);
  }
});

test("pqx vectors: every signature rejection is rejected with its expected error", async () => {
  for (const r of V.signatureReject) {
    const bytes = H(V.statements.find((s) => s.domain === r.statementOf).canonicalHex);
    const got = await verifyPqx(r.alg, r.domain, bytes, r.signature);
    assert.notEqual(got, true, r.name);
    // Size failures must be caught as malformed before any signature work; the rest are signature
    // failures, which the protocol layer maps to DOMAIN_MISMATCH when the signature is valid under
    // another domain. Here we check that the primitive verdict is consistent with the expected code.
    if (r.error === "PQX_ERR_MALFORMED_PAYLOAD") assert.equal(got, "PQX_ERR_MALFORMED_PAYLOAD", r.name);
    else assert.ok(got === "PQX_ERR_CLASSICAL_SIG_INVALID" || got === "PQX_ERR_PQC_SIG_INVALID", r.name);
    if (r.error === "PQX_ERR_DOMAIN_MISMATCH" && r.domain) {
      // ...and the same signature does verify under the domain it was really made for.
      const real = await verifyPqx(r.alg, r.statementOf, bytes, r.signature);
      assert.equal(real === true, !r.note?.includes("bare canonical bytes"), `${r.name}: control`);
    }
  }
});
