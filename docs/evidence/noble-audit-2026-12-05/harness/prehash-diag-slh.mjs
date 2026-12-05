// SLH-DSA pre-hash sigVer: every non-matching case must be a refusal, never a wrong answer.
import { readFileSync } from 'node:fs';
import * as slh from '@noble/post-quantum/slh-dsa.js';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128_32, shake256_64 } from '@noble/hashes/sha3.js';
const hex = (h) => Uint8Array.from((h || '').match(/../g) ?? [], (b) => parseInt(b, 16));
const H = { 'SHA2-224': sha224, 'SHA2-256': sha256, 'SHA2-384': sha384, 'SHA2-512': sha512,
  'SHA2-512/224': sha512_224, 'SHA2-512/256': sha512_256, 'SHA3-224': sha3_224, 'SHA3-256': sha3_256,
  'SHA3-384': sha3_384, 'SHA3-512': sha3_512, 'SHAKE-128': shake128_32, 'SHAKE-256': shake256_64 };
const j = JSON.parse(readFileSync('/vectors/acvp/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json', 'utf8'));
const tally = { ok: 0, wrong: 0, refusedExpectedTrue: 0, refusedExpectedFalse: 0 };
for (const g of j.testGroups) if (g.preHash === 'preHash') for (const t of g.tests) {
  const alg = slh['slh_dsa_' + g.parameterSet.slice(8).toLowerCase().replace(/-/g, '_')];
  let got;
  try { got = alg.prehash(H[t.hashAlg]).verify(hex(t.signature), hex(t.message), hex(t.pk), { context: hex(t.context) }); }
  catch (e) { if (!/strength too low/.test(e.message)) { console.log('OTHER ERROR', e.message); tally.wrong++; continue; }
    tally[t.testPassed ? 'refusedExpectedTrue' : 'refusedExpectedFalse']++; continue; }
  tally[got === t.testPassed ? 'ok' : 'wrong']++;
}
console.log(JSON.stringify(tally));
