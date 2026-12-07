// PQX primitive test vectors (PQX-DECISIONS.md D1-D4, D10, test-vector plan).
//
// Writes tests/vectors/pqx/primitives.json: canonical bytes, domain-separated messages, key IDs
// and signatures for every PQX domain, plus inputs that must be rejected, each with its error code.
//
//   node tools/pqx-vectors.mjs           regenerate (keeps the existing P-256 signatures; see below)
//   node tools/pqx-vectors.mjs --check   regenerate in memory and fail if anything differs
//
// Determinism: keys come from fixed, published seeds; Ed25519 is deterministic by design;
// ML-DSA-65 and SLH-DSA use the standards' deterministic variants (OpenSSL `deterministic:1`).
// P-256 (WebCrypto ECDSA) signatures are random, so they're verify-only vectors and are kept
// from the existing file when they still verify.
//
// Signing here uses Node's WebCrypto (Ed25519) and the OpenSSL 3.5+ command line (ML-DSA-65,
// SLH-DSA). The vectors are checked independently (noble, a second canonicalizer); see
// tests/vectors/pqx/README.md.
import { createHash, createECDH, createPrivateKey, sign as nodeSign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, strictParse } from "../lib/pwx-verify.mjs";
import { keyId as keyIdV0 } from "../lib/pwx-keys.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "../tests/vectors/pqx/primitives.json");
const te = new TextEncoder();
const hex = (u) => Buffer.from(u).toString("hex");
const sha256 = (b) => createHash("sha256").update(b).digest();
const sha512 = (b) => createHash("sha512").update(b).digest();
const b64url = (u) => Buffer.from(u).toString("base64url");           // RFC 4648 section 5, no padding
const b64std = (u) => Buffer.from(u).toString("base64");

// ---------- D2: domains and message construction ----------
export const DOMAINS = [
  "pwx:pqx:v1:package-release",
  "pwx:pqx:v1:publisher-key-event",
  "pwx:pqx:v1:device-approval",
  "pwx:pqx:v1:log-checkpoint",
  "pwx:pqx:v1:witness-receipt",
  "pwx:pqx:v1:loader-release",
];
// Classical algorithms have no context parameter: message = len(tag) as one byte || tag || bytes.
export const classicalMessage = (tag, bytes) => {
  const t = te.encode(tag);
  if (t.length < 1 || t.length > 255) throw new Error("tag length");
  return Buffer.concat([Buffer.of(t.length), t, bytes]);
};

// ---------- D3: v1 key IDs ----------
// <algId>:<base64url(SHA-256(utf8(algId) || 0x00 || rawPublicKey))>, no padding.
export const keyIdV1 = (algId, raw) => `${algId}:${b64url(sha256(Buffer.concat([te.encode(algId), Buffer.of(0), raw])))}`;

// ---------- keys from fixed seeds ----------
const label = (s) => te.encode(`pwx:pqx:v1:test-vector:${s}`);
const tmp = mkdtempSync(join(tmpdir(), "pqx-vec-"));
const ossl = (...a) => execFileSync("openssl", a, { stdio: ["ignore", "pipe", "pipe"] });
const opensslVersion = ossl("version").toString().trim();

function opensslKey(alg, seed) {
  const sk = join(tmp, `${alg}.pem`);
  ossl("genpkey", "-algorithm", alg, "-pkeyopt", `hexseed:${hex(seed)}`, "-out", sk);
  const der = ossl("pkey", "-in", sk, "-pubout", "-outform", "DER");
  const n = alg === "ML-DSA-65" ? 1952 : 32;
  return { sk, raw: der.subarray(der.length - n) };
}
function opensslSign(sk, msg, ctx) {
  const m = join(tmp, "m"), s = join(tmp, "s");
  writeFileSync(m, msg);
  ossl("pkeyutl", "-sign", "-rawin", "-inkey", sk, "-in", m, "-out", s,
       "-pkeyopt", "deterministic:1", "-pkeyopt", `hexcontext-string:${hex(te.encode(ctx))}`);
  return readFileSync(s);
}

// Ed25519: RFC 8032 section 7.1, test 1.
const ED_SEED = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
const edPriv = await crypto.subtle.importKey("pkcs8",
  Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), ED_SEED]), { name: "Ed25519" }, true, ["sign"]);
const edRaw = Buffer.from(Buffer.from((await crypto.subtle.exportKey("jwk", edPriv)).x, "base64url"));
const edSign = async (m) => Buffer.from(await crypto.subtle.sign({ name: "Ed25519" }, edPriv, m));

const ML_SEED = sha256(label("ml-dsa-65"));                    // 32 bytes
const SLH_SEED = sha512(label("slh-dsa-sha2-128s")).subarray(0, 48);   // SK.seed || SK.prf || PK.seed
const ml = opensslKey("ML-DSA-65", ML_SEED);
const slh = opensslKey("SLH-DSA-SHA2-128s", SLH_SEED);

// P-256 (hardware/WebAuthn tier): private scalar d = SHA-256(label); signatures are random.
const P256_D = sha256(label("ecdsa-p256"));
const ecdh = createECDH("prime256v1"); ecdh.setPrivateKey(P256_D);
const p256Raw = ecdh.getPublicKey();                            // 65 bytes, 0x04 || X || Y
const p256Key = createPrivateKey({ format: "jwk", key: { kty: "EC", crv: "P-256",
  d: b64url(P256_D), x: b64url(p256Raw.subarray(1, 33)), y: b64url(p256Raw.subarray(33)) } });
const p256Sign = (m) => nodeSign("sha256", m, { key: p256Key, dsaEncoding: "ieee-p1363" });

const KEYS = {
  ed25519: { raw: edRaw, seed: { hex: hex(ED_SEED), source: "RFC 8032 section 7.1, TEST 1" } },
  "ml-dsa-65": { raw: ml.raw, seed: { hex: hex(ML_SEED), source: 'SHA-256(utf8("pwx:pqx:v1:test-vector:ml-dsa-65"))' } },
  "slh-dsa-sha2-128s": { raw: slh.raw, seed: { hex: hex(SLH_SEED), source: 'first 48 bytes of SHA-512(utf8("pwx:pqx:v1:test-vector:slh-dsa-sha2-128s")), = SK.seed || SK.prf || PK.seed' } },
  "ecdsa-p256": { raw: p256Raw, seed: { hex: hex(P256_D), source: 'private scalar d = SHA-256(utf8("pwx:pqx:v1:test-vector:ecdsa-p256")); public key uncompressed (0x04 || X || Y)' } },
};
const SIZES = { ed25519: [32, 64], "ml-dsa-65": [1952, 3309], "slh-dsa-sha2-128s": [32, 7856], "ecdsa-p256": [65, 64] };

const keys = Object.fromEntries(Object.entries(KEYS).map(([alg, k]) => [alg, {
  publicKeyHex: hex(k.raw), seed: k.seed, keyIdV1: keyIdV1(alg, k.raw),
  ...(alg === "ed25519" ? { keyIdV0: null } : {}),
}]));
keys.ed25519.keyIdV0 = await keyIdV0({ alg: "ed25519", key: b64std(edRaw) });
keys.ed25519.keyIdV0Input = canonicalize({ alg: "ed25519", key: b64std(edRaw) });

// ---------- D1: canonical bytes ----------
const CANON_ACCEPT = [
  ["empty object", "{}"],
  ["empty array", "[]"],
  ["literals", '{"t":true,"f":false,"n":null}'],
  ["whitespace is not significant", ' { "b" : 1 ,\n "a" : [ 1 , 2 ] } '],
  ["keys sorted recursively", '{"z":{"b":2,"a":1},"a":[{"d":4,"c":3}]}'],
  ["array order is kept", '{"a":[3,1,2]}'],
  ["largest safe integer", '{"n":9007199254740991}'],
  ["smallest safe integer", '{"n":-9007199254740991}'],
  ["negative zero becomes 0", '{"n":-0}'],
  ["escapes decoded, then re-encoded the JSON.stringify way", '{"s":"\\u00e9\\t\\n\\"\\\\\\/"}'],
  ["control characters escaped as \\u00XX", '{"s":"\\u0007\\u001f"}'],
  ["U+2028 and U+2029 kept as raw characters", '{"s":"\\u2028\\u2029"}'],
  ["keys sorted by UTF-16 code units, not code points", '{"\\uff61":1,"\\ud83d\\ude00":2}'],
  ["non-ASCII written raw", '{"k":"Привіт, ALTRU 😀"}'],
];
const CANON_REJECT = [
  ["duplicate key", '{"a":1,"a":2}', "PQX_ERR_MALFORMED_PAYLOAD"],
  ["fraction", '{"n":1.5}', "PQX_ERR_MALFORMED_PAYLOAD"],
  ["exponent form, even for an integer value", '{"n":1e3}', "PQX_ERR_MALFORMED_PAYLOAD"],
  ["integer above 2^53 - 1", '{"n":9007199254740992}', "PQX_ERR_MALFORMED_PAYLOAD"],
  ["integer below -(2^53 - 1)", '{"n":-9007199254740992}', "PQX_ERR_MALFORMED_PAYLOAD"],
  ["trailing comma", '{"a":1,}', "PQX_ERR_MALFORMED_PAYLOAD"],
  ["single quotes", "{'a':1}", "PQX_ERR_MALFORMED_PAYLOAD"],
  ["trailing content", '{"a":1} {}', "PQX_ERR_MALFORMED_PAYLOAD"],
  // UTF-8 can't encode a lone surrogate: TextEncoder turns it into U+FFFD, so "\ud800" and
  // "�" would sign the same bytes. v1 must reject it. v0's strictParse accepts it today.
  ["lone high surrogate", '{"s":"\\ud800"}', "PQX_ERR_MALFORMED_PAYLOAD", { v0Accepts: true }],
  ["lone low surrogate", '{"s":"\\udc00"}', "PQX_ERR_MALFORMED_PAYLOAD", { v0Accepts: true }],
  ["lone surrogate in a key", '{"\\ud800":1}', "PQX_ERR_MALFORMED_PAYLOAD", { v0Accepts: true }],
];
const canonical = CANON_ACCEPT.map(([name, input]) => {
  const text = canonicalize(strictParse(input)), bytes = te.encode(text);
  return { name, input, canonical: text, canonicalHex: hex(bytes), sha256: hex(sha256(bytes)) };
});
const canonicalReject = CANON_REJECT.map(([name, input, error, extra]) => ({ name, input, error, ...(extra ?? {}) }));

// ---------- D2/D4: one illustrative statement per domain, signed by every algorithm ----------
// The statement names its own policy, algorithms and key IDs (D4), so neither signature can be
// removed and the list can't be changed. `body` is illustrative only; each object type's schema
// is fixed in PQX-03 to PQX-05.
const BODY = {
  "pwx:pqx:v1:package-release": { app: "org.example.notes", version: "1.2.0", manifest: "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" },
  "pwx:pqx:v1:publisher-key-event": { event: "v0-to-hybrid-upgrade", seq: 1, prev: "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" },
  "pwx:pqx:v1:device-approval": { device: "laptop-1", event: "rotate", seq: 4, expires: 1764979200 },
  "pwx:pqx:v1:log-checkpoint": { origin: "pwx.altru.dev/log", size: 42, root: "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" },
  "pwx:pqx:v1:witness-receipt": { witness: "witness-1.altru.dev", size: 42, time: 1764979200 },
  "pwx:pqx:v1:loader-release": { release: "0.6.0", kernel: 1, files: 37 },
};
const ALGS = ["ed25519", "ml-dsa-65", "slh-dsa-sha2-128s"];
const previous = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : null;
const statements = [];
for (const domain of DOMAINS) {
  const statement = { type: domain, policy: "v1-hybrid", algs: ALGS, kids: ALGS.map((a) => keys[a].keyIdV1), body: BODY[domain] };
  const text = canonicalize(statement), bytes = Buffer.from(te.encode(text));
  const cmsg = classicalMessage(domain, bytes);
  const sigs = {
    ed25519: hex(await edSign(cmsg)),
    "ml-dsa-65": hex(opensslSign(ml.sk, bytes, domain)),
    "slh-dsa-sha2-128s": hex(opensslSign(slh.sk, bytes, domain)),
  };
  // P-256 is random: keep the stored signature when it still verifies over the same message.
  const old = previous?.statements?.find((s) => s.domain === domain);
  let p256 = old?.signatures?.["ecdsa-p256"];
  if (!p256 || old.classicalMessageHex !== hex(cmsg)) p256 = hex(p256Sign(cmsg));
  sigs["ecdsa-p256"] = p256;
  statements.push({ domain, statement, canonicalHex: hex(bytes), sha256: hex(sha256(bytes)),
    classicalMessageHex: hex(cmsg), mlDsaContext: domain, signatures: sigs });
}

// ---------- rejections at the primitive level ----------
const s0 = statements[0], s3 = statements[3];
const flip = (h, i = 0) => { const b = Buffer.from(h, "hex"); b[i] ^= 1; return hex(b); };
const signatureReject = [
  { name: "Ed25519 signature checked under another domain", alg: "ed25519", domain: s3.domain, statementOf: s0.domain, signature: s0.signatures.ed25519, error: "PQX_ERR_DOMAIN_MISMATCH" },
  { name: "ML-DSA-65 signature checked with another context", alg: "ml-dsa-65", domain: s3.domain, statementOf: s0.domain, signature: s0.signatures["ml-dsa-65"], error: "PQX_ERR_DOMAIN_MISMATCH" },
  { name: "SLH-DSA signature checked with another context", alg: "slh-dsa-sha2-128s", domain: s3.domain, statementOf: s0.domain, signature: s0.signatures["slh-dsa-sha2-128s"], error: "PQX_ERR_DOMAIN_MISMATCH" },
  { name: "ML-DSA-65 signature checked without a context", alg: "ml-dsa-65", domain: "", statementOf: s0.domain, signature: s0.signatures["ml-dsa-65"], error: "PQX_ERR_DOMAIN_MISMATCH" },
  { name: "Ed25519 signature over the statement without the domain prefix", alg: "ed25519", domain: s0.domain, statementOf: s0.domain, signature: hex(await edSign(Buffer.from(s0.canonicalHex, "hex"))), error: "PQX_ERR_DOMAIN_MISMATCH", note: "signed the bare canonical bytes" },
  { name: "Ed25519 signature with one bit flipped", alg: "ed25519", domain: s0.domain, statementOf: s0.domain, signature: flip(s0.signatures.ed25519), error: "PQX_ERR_CLASSICAL_SIG_INVALID" },
  { name: "ML-DSA-65 signature with one bit flipped", alg: "ml-dsa-65", domain: s0.domain, statementOf: s0.domain, signature: flip(s0.signatures["ml-dsa-65"], 100), error: "PQX_ERR_PQC_SIG_INVALID" },
  { name: "SLH-DSA signature with one bit flipped", alg: "slh-dsa-sha2-128s", domain: s0.domain, statementOf: s0.domain, signature: flip(s0.signatures["slh-dsa-sha2-128s"], 100), error: "PQX_ERR_PQC_SIG_INVALID" },
  { name: "ML-DSA-65 signature one byte short", alg: "ml-dsa-65", domain: s0.domain, statementOf: s0.domain, signature: s0.signatures["ml-dsa-65"].slice(0, -2), error: "PQX_ERR_MALFORMED_PAYLOAD", note: "fails the D10 size check before any signature work" },
  { name: "SLH-DSA signature one byte long", alg: "slh-dsa-sha2-128s", domain: s0.domain, statementOf: s0.domain, signature: s0.signatures["slh-dsa-sha2-128s"] + "00", error: "PQX_ERR_MALFORMED_PAYLOAD", note: "fails the D10 size check" },
  { name: "Ed25519 signature placed where ML-DSA-65 is required", alg: "ml-dsa-65", domain: s0.domain, statementOf: s0.domain, signature: s0.signatures.ed25519, error: "PQX_ERR_MALFORMED_PAYLOAD", note: "wrong size for ML-DSA-65" },
];
// providerError: what lib/pqx/provider.mjs's verify() reports. It sees one domain at a time, so a
// signature made for another domain is just an invalid signature there; telling "wrong domain" from
// "bad signature" (error) is the protocol layer's job (PQX-03), from the statement's own type.
for (const r of signatureReject) {
  const kind = r.alg === "ed25519" || r.alg === "ecdsa-p256" ? "PQX_ERR_CLASSICAL_SIG_INVALID" : "PQX_ERR_PQC_SIG_INVALID";
  r.providerError = r.error === "PQX_ERR_MALFORMED_PAYLOAD" ? r.error : r.domain === "" ? "PQX_ERR_DOMAIN_MISMATCH" : kind;
}
const kid = keys.ed25519.keyIdV1, kidBody = kid.split(":")[1];
const keyIdReject = [
  { name: "padding added", keyId: kid + "=", error: "PQX_ERR_MALFORMED_PAYLOAD" },
  { name: "standard base64 alphabet", keyId: "ed25519:" + Buffer.from(kidBody, "base64url").toString("base64").replace(/=+$/, ""), error: "PQX_ERR_MALFORMED_PAYLOAD", note: "only differs from the valid ID if the digest has + or / characters; see keyIdRejectNote" },
  { name: "upper-case algorithm prefix", keyId: "ED25519:" + kidBody, error: "PQX_ERR_MALFORMED_PAYLOAD" },
  { name: "algorithm prefix doesn't match the key's algorithm", keyId: "ml-dsa-65:" + kidBody, error: "PQX_ERR_MALFORMED_PAYLOAD" },
  { name: "digest one character short", keyId: kid.slice(0, -1), error: "PQX_ERR_MALFORMED_PAYLOAD" },
  { name: "non-canonical last character (spare bits set)", keyId: kid.slice(0, -1) + String.fromCharCode(kid.charCodeAt(kid.length - 1) + 1), error: "PQX_ERR_MALFORMED_PAYLOAD", note: "a 32-byte digest leaves 2 spare bits in the last base64url character; they must be zero" },
];
const keyIdRejectNote = "A v1 key ID is valid only if it equals keyIdV1(alg, rawPublicKey) exactly. Verifiers recompute it and compare strings; they never decode and re-encode.";

const vectors = {
  description: "PQX primitive test vectors: canonical bytes (D1), domain separation (D2), key IDs (D3), hybrid statements (D4), sizes (D10). Generated by spike/tools/pqx-vectors.mjs.",
  version: 1,
  rules: {
    canonical: "strictParse then canonicalize (lib/pwx-verify.mjs): RFC 8785 subset; strings, safe integers, booleans, null; keys sorted by UTF-16 code units; UTF-8 encoding. v1 additionally rejects lone surrogates.",
    classicalMessage: "len(utf8(tag)) as one byte || utf8(tag) || canonical bytes (Ed25519, ECDSA P-256 with SHA-256, IEEE P1363 signature encoding)",
    mlDsaAndSlhDsa: "message = canonical bytes; FIPS 204/205 context = utf8(tag); pure mode; deterministic variant for these vectors",
    keyIdV1: "<algId>:<base64url(SHA-256(utf8(algId) || 0x00 || rawPublicKey))> without padding; raw keys: Ed25519 32 bytes, ML-DSA-65 1,952, SLH-DSA-SHA2-128s 32, P-256 65 (uncompressed)",
    keyIdV0: "standard base64 of SHA-256(canonicalize({alg, key})) (lib/pwx-keys.mjs), Ed25519 only, unchanged",
    sizes: SIZES,
  },
  tools: { node: process.version, openssl: opensslVersion },
  keys, canonical, canonicalReject, statements, signatureReject, keyIdReject, keyIdRejectNote,
};
rmSync(tmp, { recursive: true, force: true });

const text = JSON.stringify(vectors, null, 1) + "\n";
if (process.argv.includes("--check")) {
  const strip = (s) => { const v = JSON.parse(s); delete v.tools; return JSON.stringify(v); };
  if (!previous || strip(text) !== strip(readFileSync(OUT, "utf8"))) { console.error("pqx vectors: regenerated output differs from the file"); process.exit(1); }
  console.log("pqx vectors: file matches a fresh generation");
} else {
  writeFileSync(OUT, text);
  console.log(`pqx vectors: wrote ${OUT} (${statements.length} statements, ${canonical.length} canonical, ${canonicalReject.length + signatureReject.length + keyIdReject.length} rejections)`);
}
