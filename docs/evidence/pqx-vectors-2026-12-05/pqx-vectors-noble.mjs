// Independent re-derivation of PWX's PQX primitive vectors with noble only (no OpenSSL, no Node
// crypto): keys from the published seeds, deterministic signatures byte for byte, key IDs, domain
// messages; P-256 (random signatures) verified. Reads /x/primitives.json.
import { readFileSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
const V = JSON.parse(readFileSync('/x/primitives.json', 'utf8'));
const te = new TextEncoder();
const H = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const b64url = (u) => btoa(String.fromCharCode(...u)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const keyIdV1 = (alg, raw) => `${alg}:${b64url(sha256(cat(te.encode(alg), Uint8Array.of(0), raw)))}`;
const classical = (tag, b) => { const t = te.encode(tag); return cat(Uint8Array.of(t.length), t, b); };
const results = []; let failures = 0;
const check = (name, ok) => { results.push(`${ok ? 'ok  ' : 'FAIL'} ${name}`); if (!ok) failures++; };

// Keys from seeds
const edPub = ed25519.getPublicKey(H(V.keys.ed25519.seed.hex));
check('ed25519 public key from RFC 8032 seed', hex(edPub) === V.keys.ed25519.publicKeyHex);
const ml = ml_dsa65.keygen(H(V.keys['ml-dsa-65'].seed.hex));
check('ml-dsa-65 public key from seed', hex(ml.publicKey) === V.keys['ml-dsa-65'].publicKeyHex);
const slh = slh_dsa_sha2_128s.keygen(H(V.keys['slh-dsa-sha2-128s'].seed.hex));
check('slh-dsa-sha2-128s public key from seed', hex(slh.publicKey) === V.keys['slh-dsa-sha2-128s'].publicKeyHex);
const pPub = p256.getPublicKey(H(V.keys['ecdsa-p256'].seed.hex), false);
check('ecdsa-p256 public key from d', hex(pPub) === V.keys['ecdsa-p256'].publicKeyHex);
for (const [alg, k] of Object.entries(V.keys)) check(`key ID v1 ${alg}`, keyIdV1(alg, H(k.publicKeyHex)) === k.keyIdV1);

// Statements: classical message, deterministic signatures re-made byte for byte, P-256 verified
for (const s of V.statements) {
  const bytes = H(s.canonicalHex), cm = classical(s.domain, bytes), ctx = te.encode(s.domain);
  check(`${s.domain}: classical message`, hex(cm) === s.classicalMessageHex);
  check(`${s.domain}: ed25519 signature re-made`, hex(ed25519.sign(cm, H(V.keys.ed25519.seed.hex))) === s.signatures.ed25519);
  check(`${s.domain}: ml-dsa-65 deterministic signature re-made`, hex(ml_dsa65.sign(bytes, ml.secretKey, { context: ctx, extraEntropy: false })) === s.signatures['ml-dsa-65']);
  check(`${s.domain}: slh-dsa deterministic signature re-made`, hex(slh_dsa_sha2_128s.sign(bytes, slh.secretKey, { context: ctx, extraEntropy: false })) === s.signatures['slh-dsa-sha2-128s']);
  check(`${s.domain}: ecdsa-p256 signature verifies`, p256.verify(H(s.signatures['ecdsa-p256']), cm, pPub, { prehash: true, lowS: false }));
}

// Rejections: none of them may verify under the stated domain
for (const r of V.signatureReject) {
  const bytes = H(V.statements.find((s) => s.domain === r.statementOf).canonicalHex), sig = H(r.signature);
  let ok = false;
  try {
    if (r.alg === 'ed25519') ok = ed25519.verify(sig, classical(r.domain, bytes), edPub);
    else if (r.alg === 'ml-dsa-65') ok = ml_dsa65.verify(sig, bytes, ml.publicKey, { context: te.encode(r.domain) });
    else ok = slh_dsa_sha2_128s.verify(sig, bytes, slh.publicKey, { context: te.encode(r.domain) });
  } catch { ok = false; }
  check(`reject: ${r.name}`, ok !== true);
}
console.log(results.join('\n'));
console.log(failures ? `FAILURES ${failures}` : `ALL ${results.length} CHECKS PASS`);
process.exit(failures ? 1 : 0);
