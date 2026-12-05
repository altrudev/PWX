// Which pre-hash vectors fail, and why: wrong answer, or the library refusing the hash?
import { readFileSync } from 'node:fs';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128_32, shake256_64 } from '@noble/hashes/sha3.js';
const hex = (h) => Uint8Array.from((h || '').match(/../g) ?? [], (b) => parseInt(b, 16));
const H = { 'SHA2-224': sha224, 'SHA2-256': sha256, 'SHA2-384': sha384, 'SHA2-512': sha512,
  'SHA2-512/224': sha512_224, 'SHA2-512/256': sha512_256, 'SHA3-224': sha3_224, 'SHA3-256': sha3_256,
  'SHA3-384': sha3_384, 'SHA3-512': sha3_512, 'SHAKE-128': shake128_32, 'SHAKE-256': shake256_64 };
const M = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const out = {};
for (const file of ['ML-DSA-sigVer-FIPS204', 'ML-DSA-sigGen-FIPS204']) {
  const j = JSON.parse(readFileSync(`/vectors/acvp/gen-val/json-files/${file}/internalProjection.json`, 'utf8'));
  for (const g of j.testGroups) if (g.preHash === 'preHash') for (const t of g.tests) {
    const key = `${file.split('-')[2]} ${g.parameterSet} ${t.hashAlg}`;
    let r;
    try {
      const p = M[g.parameterSet].prehash(H[t.hashAlg]);
      if (file.includes('sigVer')) r = p.verify(hex(t.signature), hex(t.message), hex(t.pk), { context: hex(t.context) }) === t.testPassed ? 'ok' : 'WRONG';
      else r = Buffer.from(p.sign(hex(t.message), hex(t.sk), { context: hex(t.context), extraEntropy: g.deterministic ? false : hex(t.rnd) })).toString('hex') === t.signature.toLowerCase() ? 'ok' : 'WRONG';
    } catch (e) { r = 'refused: ' + e.message.slice(0, 60); }
    (out[key] ??= {})[r] = (out[key][r] ?? 0) + 1;
  }
}
for (const [k, v] of Object.entries(out).sort()) if (!(Object.keys(v).length === 1 && v.ok)) console.log(k, JSON.stringify(v));
console.log('done');
