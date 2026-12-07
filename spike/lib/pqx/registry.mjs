// PQX fixed registries: algorithms with their exact sizes (D10), protocol domains (D2), limits (D10),
// key IDs (D3), the classical domain-separated message (D2), and canonical key-encoding checks.
import { PQX_ERR, fail } from "./errors.mjs";

const te = new TextEncoder();

// Exact sizes in bytes. Anything else is refused before any signature work (D10).
export const ALGS = Object.freeze({
  "ed25519": Object.freeze({ kind: "classical", publicKey: 32, signature: 64 }),
  "ecdsa-p256": Object.freeze({ kind: "classical", publicKey: 65, signature: 64 }),   // 0x04 || X || Y; IEEE P1363 r || s
  "ml-dsa-65": Object.freeze({ kind: "pqc", publicKey: 1952, signature: 3309, seed: 32 }),
  "slh-dsa-sha2-128s": Object.freeze({ kind: "pqc", publicKey: 32, signature: 7856, seed: 48 }),
});

export const DOMAINS = Object.freeze([
  "pwx:pqx:v1:package-release",
  "pwx:pqx:v1:publisher-key-event",
  "pwx:pqx:v1:device-approval",
  "pwx:pqx:v1:log-checkpoint",
  "pwx:pqx:v1:witness-receipt",
  "pwx:pqx:v1:loader-release",
]);

export const LIMITS = Object.freeze({
  signaturesPerStatement: 4,          // D10
  keyEventsPerPublisher: 256,         // D10
  proofBundleBytes: 256 * 1024,       // D10
  witnessCosignatures: 16,            // D10
  statementBytes: 1024 * 1024,        // statement text and bytes; proposed D10 amendment (docs/PQX-02.md)
});

export function algInfo(alg) {
  const a = typeof alg === "string" && Object.hasOwn(ALGS, alg) ? ALGS[alg] : null;
  if (!a) fail(PQX_ERR.PQC_UNSUPPORTED, "unknown algorithm");
  return a;
}

export function checkDomain(domain) {
  if (typeof domain !== "string" || !DOMAINS.includes(domain)) fail(PQX_ERR.DOMAIN_MISMATCH, "unknown domain");
  return domain;
}

// Byte inputs: a genuine Uint8Array, judged by its internal slots (not by getters a subclass or Proxy
// could override), copied once into a fresh, non-shared buffer. Callers use only the copy, so the
// bytes checked are the bytes used, even across awaits.
const TA_NAME = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag).get;
export function bytes(b, len, what) {
  let name;
  try { name = ArrayBuffer.isView(b) ? TA_NAME.call(b) : undefined; } catch { name = undefined; }
  if (name !== "Uint8Array") fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} must be bytes`);
  const copy = new Uint8Array(b);          // copies by the internal length, into a new ArrayBuffer
  if (len !== undefined && copy.length !== len) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} has the wrong length`);
  return copy;
}

// ---------- canonical key and signature encodings (same answer in every engine) ----------
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (u) => { let n = 0n; for (let i = u.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(u[i]); return n; };
// y-coordinates of the eight small-order Ed25519 points: identity (1), order 2 (p-1), order 4 (0), order 8 (two values).
const SMALL_Y = new Set([0n, 1n, P - 1n,
  0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n,
  0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n]);
function ed25519Point(enc, what) {
  const y = le(enc) & ((1n << 255n) - 1n);
  if (y >= P) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} is not a canonical Ed25519 encoding`);
  if (SMALL_Y.has(y)) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} is a small-order Ed25519 point`);
}
export function checkPublicKeyEncoding(alg, raw) {
  if (alg === "ed25519") ed25519Point(raw, "public key");
  if (alg === "ecdsa-p256" && raw[0] !== 0x04) fail(PQX_ERR.MALFORMED_PAYLOAD, "P-256 keys must be uncompressed (0x04)");
}
export function checkSignatureEncoding(alg, sig) {
  if (alg === "ed25519") {
    ed25519Point(sig.subarray(0, 32), "signature R");
    if (le(sig.subarray(32)) >= L) fail(PQX_ERR.MALFORMED_PAYLOAD, "signature S is not reduced");
  }
}

// Ed25519 and P-256 have no context parameter: they sign len(tag) || tag || bytes (D2).
export function classicalMessage(domain, msg) {
  checkDomain(domain);
  const t = te.encode(domain);
  const out = new Uint8Array(1 + t.length + msg.length);
  out[0] = t.length; out.set(t, 1); out.set(msg, 1 + t.length);
  return out;
}

// D3: <algId>:<base64url(SHA-256(utf8(algId) || 0x00 || rawPublicKey))>, no padding.
const b64url = (u) => { let s = ""; for (const x of u) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
export async function keyIdV1(alg, rawPublicKey) {
  const a = algInfo(alg);
  const raw = bytes(rawPublicKey, a.publicKey, "public key");
  checkPublicKeyEncoding(alg, raw);
  const a8 = te.encode(alg);
  const input = new Uint8Array(a8.length + 1 + raw.length);
  input.set(a8); input[a8.length] = 0; input.set(raw, a8.length + 1);
  return `${alg}:${b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", input)))}`;
}
// A key ID is valid only if it is exactly the recomputed one; never decode and re-encode it.
export async function keyIdMatches(keyId, alg, rawPublicKey) {
  if (typeof keyId !== "string") return false;
  try { return keyId === await keyIdV1(alg, rawPublicKey); } catch { return false; }
}
