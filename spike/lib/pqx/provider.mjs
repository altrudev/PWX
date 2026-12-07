// PQX crypto provider (PQX-MIGRATION.md sections 7-8; audit conditions in
// docs/audits/noble-post-quantum-0.7.1.md). Primitive operations and capability reporting only:
// the protocol layer above decides which algorithms a statement requires. This module never
// chooses a weaker algorithm and never treats an error as success.
//
// Every entry point: reads only the options object's own properties; copies every byte input once,
//   at entry, and uses only the copies; checks exact sizes and canonical encodings before any
//   signature work; refuses with a PqxError, and turns any other error into
//   PQX_ERR_MALFORMED_PAYLOAD.
// verify(): returns true or throws. Only a primitive's strict `true` counts. ML-DSA-65 and SLH-DSA
//   always verify with the audited portable code; Ed25519 encodings are checked here (canonical,
//   not small-order, S reduced) so every engine gives the same answer.
// sign(): Ed25519 and P-256 take a WebCrypto key pair { privateKey, publicKey }; the private key is
//   never exported. ML-DSA-65 and SLH-DSA take the 32- or 48-byte seed; derived keys and seed copies
//   are wiped. ML-DSA-65 signs natively only after a self-check shows the native code agrees with
//   the portable one in both directions. Signing is hedged, never deterministic. Every signature is
//   verified before it's returned, portably for ML-DSA-65 and SLH-DSA.
import { ml_dsa65 } from "../vendor/noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "../vendor/noble/post-quantum/slh-dsa.js";
import { PQX_ERR, PqxError, fail } from "./errors.mjs";
import { algInfo, checkDomain, bytes, classicalMessage, checkPublicKeyEncoding, checkSignatureEncoding, LIMITS } from "./registry.mjs";

const te = new TextEncoder();
const PORTABLE = { "ml-dsa-65": ml_dsa65, "slh-dsa-sha2-128s": slh_dsa_sha2_128s };
const subtle = () => globalThis.crypto?.subtle;
const ED = { name: "Ed25519" }, P256 = { name: "ECDSA", namedCurve: "P-256" }, P256SIG = { name: "ECDSA", hash: "SHA-256" };

// Run an entry point; any error that isn't a PqxError becomes PQX_ERR_MALFORMED_PAYLOAD.
async function guarded(fn) {
  try { return await fn(); }
  catch (e) { if (e instanceof PqxError) throw e; throw new PqxError(PQX_ERR.MALFORMED_PAYLOAD, "input rejected"); }
}
function readOpts(opts, keys) {
  if (opts === null || typeof opts !== "object") fail(PQX_ERR.MALFORMED_PAYLOAD, "expected an options object");
  const out = {};
  for (const k of keys) out[k] = Object.hasOwn(opts, k) ? opts[k] : undefined;   // own properties only, each read once
  return out;
}
const message = (m) => {
  const b = bytes(m, undefined, "message");
  if (b.length > LIMITS.statementBytes) fail(PQX_ERR.MALFORMED_PAYLOAD, "message too large");
  return b;
};

// ---------- native WebCrypto, classical ----------
async function classicalVerify(alg, publicKey, signature, msg) {
  const s = subtle(); if (!s) fail(PQX_ERR.PQC_UNSUPPORTED, "WebCrypto is not available");
  let key;
  try { key = await s.importKey("raw", publicKey, alg === "ed25519" ? ED : P256, false, ["verify"]); }
  catch (e) { if (e?.name === "NotSupportedError") fail(PQX_ERR.PQC_UNSUPPORTED, `${alg} is not supported here`); fail(PQX_ERR.MALFORMED_PAYLOAD, "public key rejected"); }
  let ok;
  try { ok = await s.verify(alg === "ed25519" ? ED : P256SIG, key, signature, msg); } catch { fail(PQX_ERR.MALFORMED_PAYLOAD, "signature rejected"); }
  return ok === true;
}

// ---------- native ML-DSA-65 self-check (cached per realm) ----------
let nativeMlDsa;
async function nativeMlDsaUsable() {
  if (nativeMlDsa !== undefined) return nativeMlDsa;
  nativeMlDsa = false;
  try {
    const s = subtle(), SC = globalThis.SubtleCrypto;
    if (!s || typeof SC?.supports !== "function" || !SC.supports("sign", { name: "ML-DSA-65", context: new Uint8Array(1) })) return false;
    const seed = crypto.getRandomValues(new Uint8Array(32)), msg = te.encode("pwx pqx self-check"), ctx = te.encode("pwx:pqx:v1:self-check");
    const priv = await s.importKey("raw-seed", seed, { name: "ML-DSA-65" }, false, ["sign"]);
    const pub = new Uint8Array(await s.exportKey("raw-public", await s.getPublicKey(priv, ["verify"])));
    const { publicKey, secretKey } = ml_dsa65.keygen(seed); seed.fill(0);
    const nsig = new Uint8Array(await s.sign({ name: "ML-DSA-65", context: ctx }, priv, msg));
    const psig = ml_dsa65.sign(msg, secretKey, { context: ctx }); secretKey.fill(0);
    const pubKey = await s.importKey("raw-public", publicKey, { name: "ML-DSA-65" }, false, ["verify"]);
    nativeMlDsa = pub.length === publicKey.length && pub.every((b, i) => b === publicKey[i])
      && ml_dsa65.verify(nsig, msg, publicKey, { context: ctx }) === true
      && (await s.verify({ name: "ML-DSA-65", context: ctx }, pubKey, psig, msg)) === true;
  } catch { nativeMlDsa = false; }
  return nativeMlDsa;
}

// What this realm can do. Reports only; it never changes what a statement requires.
// Without WebCrypto, classical algorithms are reported (and refused) as unsupported too.
export async function capabilities() {
  const s = subtle();
  const probe = async (algo, ed) => {
    if (!s) return false;
    try { await s.importKey("raw", ed ? new Uint8Array(32).fill(1) : new Uint8Array(65), algo, false, ["verify"]); return true; }
    catch (e) { return e?.name !== "NotSupportedError"; }
  };
  const ed = await probe(ED, true), p = await probe(P256, false);
  return {
    "ed25519": { verify: ed, sign: ed },
    "ecdsa-p256": { verify: p, sign: p },
    "ml-dsa-65": { verify: true, sign: true, nativeSigning: await nativeMlDsaUsable() },
    "slh-dsa-sha2-128s": { verify: true, sign: true, nativeSigning: false },
  };
}

// ---------- verify ----------
async function verifyChecked(alg, a, publicKey, signature, domain, msg) {
  checkPublicKeyEncoding(alg, publicKey);
  checkSignatureEncoding(alg, signature);
  let ok;
  if (a.kind === "classical") ok = await classicalVerify(alg, publicKey, signature, classicalMessage(domain, msg));
  else {
    try { ok = PORTABLE[alg].verify(signature, msg, publicKey, { context: te.encode(domain) }); }
    catch { fail(PQX_ERR.MALFORMED_PAYLOAD, "signature or key rejected"); }
  }
  if (ok !== true) fail(a.kind === "classical" ? PQX_ERR.CLASSICAL_SIG_INVALID : PQX_ERR.PQC_SIG_INVALID, `${alg} signature does not verify`);
  return true;
}
export function verify(opts) {
  return guarded(async () => {
    const o = readOpts(opts, ["alg", "publicKey", "signature", "domain", "message"]);
    const a = algInfo(o.alg);
    const domain = checkDomain(o.domain);
    const publicKey = bytes(o.publicKey, a.publicKey, "public key");
    const signature = bytes(o.signature, a.signature, "signature");
    const msg = message(o.message);
    return verifyChecked(o.alg, a, publicKey, signature, domain, msg);
  });
}

// ---------- keys ----------
// Public key for a PQ seed (the caller's seed is not modified; the internal copy is wiped).
export function publicKeyFromSeed(alg, seed) {
  const a = algInfo(alg);
  if (a.kind !== "pqc") fail(PQX_ERR.PQC_UNSUPPORTED, "seed keys are only for ML-DSA-65 and SLH-DSA");
  const s = bytes(seed, a.seed, "seed");
  try { const { publicKey, secretKey } = PORTABLE[alg].keygen(s); secretKey.fill(0); return publicKey; }
  finally { s.fill(0); }
}

// ---------- sign ----------
export function sign(opts) {
  return guarded(async () => {
    const o = readOpts(opts, ["alg", "key", "domain", "message"]);
    const a = algInfo(o.alg);
    const domain = checkDomain(o.domain);
    const msg = message(o.message);
    let sig, publicKey;
    if (a.kind === "classical") {
      const s = subtle(); if (!s) fail(PQX_ERR.PQC_UNSUPPORTED, "WebCrypto is not available");
      const pair = o.key;
      const priv = pair && typeof pair === "object" ? pair.privateKey : undefined, pub = pair && typeof pair === "object" ? pair.publicKey : undefined;
      if (!(priv?.type === "private" && pub?.type === "public")) fail(PQX_ERR.MALFORMED_PAYLOAD, "expected a WebCrypto key pair { privateKey, publicKey }");
      try { publicKey = new Uint8Array(await s.exportKey("raw", pub)); } catch { fail(PQX_ERR.MALFORMED_PAYLOAD, "public key can't be read"); }
      try { sig = new Uint8Array(await s.sign(o.alg === "ed25519" ? ED : P256SIG, priv, classicalMessage(domain, msg))); }
      catch { fail(PQX_ERR.MALFORMED_PAYLOAD, "key can't sign with this algorithm"); }
    } else {
      const seed = bytes(o.key, a.seed, "seed"), ctx = te.encode(domain);
      let secretKey;
      try {
        ({ publicKey, secretKey } = PORTABLE[o.alg].keygen(seed));
        if (o.alg === "ml-dsa-65" && await nativeMlDsaUsable()) {
          const native = await subtle().importKey("raw-seed", seed, { name: "ML-DSA-65" }, false, ["sign"]);
          sig = new Uint8Array(await subtle().sign({ name: "ML-DSA-65", context: ctx }, native, msg));
        } else {
          sig = PORTABLE[o.alg].sign(msg, secretKey, { context: ctx });   // hedged by default
        }
      } finally { seed.fill(0); secretKey?.fill(0); }
    }
    // Every signature is verified before it leaves: the native ML-DSA one by the portable code.
    await verifyChecked(o.alg, a, publicKey, sig, domain, msg);
    return { signature: sig, publicKey };
  });
}
