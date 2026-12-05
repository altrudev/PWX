// noble side of the OpenSSL cross-check. Reads /x/cases.json (written by ossl_cross.py with
// OpenSSL keys and signatures), writes /x/noble.json: noble's keygen-from-seed, its verdict on
// OpenSSL's signatures and on mutated copies, and fresh noble signatures for OpenSSL to verify.
import { readFileSync, writeFileSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js';
const ALG = { 'ML-DSA-65': ml_dsa65, 'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s,
  'SLH-DSA-SHA2-128f': slh_dsa_sha2_128f, 'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s };
const hex = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const toHex = (u) => Buffer.from(u).toString('hex');
const v = (alg, sig, msg, pk, ctx) => { try { return alg.verify(sig, msg, pk, { context: ctx }) === true; } catch { return false; } };
const cases = JSON.parse(readFileSync('/x/cases.json', 'utf8'));
const out = [];
for (const c of cases) {
  const alg = ALG[c.alg];
  const seed = hex(c.seed), msg = hex(c.msg), ctx = hex(c.ctx), pk = hex(c.pk), osig = hex(c.sig);
  const k = alg.keygen(seed);
  const r = { id: c.id, alg: c.alg, pkMatch: toHex(k.publicKey) === c.pk, nobleOnOssl: v(alg, osig, msg, pk, ctx) };
  // Deterministic OpenSSL signature must equal noble's deterministic signature byte for byte.
  if (c.detSig) r.detEqual = toHex(alg.sign(msg, k.secretKey, { context: ctx, extraEntropy: false })) === c.detSig;
  r.nobleSig = toHex(alg.sign(msg, k.secretKey, { context: ctx }));
  // noble's verdict on each mutated OpenSSL signature (mutations chosen by the Python side).
  r.mutVerdicts = c.mutations.map((m) => v(alg, hex(m), msg, pk, ctx));
  out.push(r);
}
writeFileSync('/x/noble.json', JSON.stringify(out));
console.log('noble side done:', out.length);
