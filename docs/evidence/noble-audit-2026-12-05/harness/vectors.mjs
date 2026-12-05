// Independent test harness for @noble/post-quantum 0.7.1 (published npm files).
// Vectors: NIST ACVP-Server gen-val JSON (official) and C2SP Wycheproof, read from /vectors.
// Usage: node vectors.mjs [--slh-sign]   (SLH-DSA signing is slow; verify always runs)
import { readFileSync } from 'node:fs';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128_32, shake256_64 } from '@noble/hashes/sha3.js';

const hex = (h) => Uint8Array.from((h || '').match(/../g) ?? [], (b) => parseInt(b, 16));
const toHex = (u) => Buffer.from(u).toString('hex');
const eq = (a, b) => toHex(a) === toHex(b);
const J = (p) => JSON.parse(readFileSync(p, 'utf8'));
const ACVP = '/vectors/acvp/gen-val/json-files';
const WY = '/vectors/wy/testvectors_v1';
const HASHES = { 'SHA2-224': sha224, 'SHA2-256': sha256, 'SHA2-384': sha384, 'SHA2-512': sha512,
  'SHA2-512/224': sha512_224, 'SHA2-512/256': sha512_256, 'SHA3-224': sha3_224, 'SHA3-256': sha3_256,
  'SHA3-384': sha3_384, 'SHA3-512': sha3_512, 'SHAKE-128': shake128_32, 'SHAKE-256': shake256_64 };
const MLDSA = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const slhName = (p) => 'slh_dsa_' + p.slice(8).toLowerCase().replace(/-/g, '_');

const results = {};
const tally = (suite, ok, id, note = '') => {
  if (id.includes('/preHash')) suite += ' [pre-hash]';
  const r = (results[suite] ??= { pass: 0, fail: 0, failures: [] });
  if (ok) r.pass++; else { r.fail++; if (r.failures.length < 10) r.failures.push(`${id} ${note}`); }
};
// Run a check; a thrown error counts as "rejected" (false) for verify, as failure for sign.
const tryBool = (f) => { try { return f(); } catch { return false; } };

// Merge prompt-side fields (internalProjection carries everything we need).
function* cases(dir) {
  const j = J(`${ACVP}/${dir}/internalProjection.json`);
  for (const g of j.testGroups) for (const t of g.tests) yield [g, t];
}

// ---------- ML-DSA keyGen ----------
for (const [g, t] of cases('ML-DSA-keyGen-FIPS204')) {
  const k = MLDSA[g.parameterSet].keygen(hex(t.seed));
  tally('acvp ml-dsa keyGen', eq(k.publicKey, hex(t.pk)) && eq(k.secretKey, hex(t.sk)), `${g.parameterSet}#${t.tcId}`);
}

// ---------- ML-DSA sigGen ----------
function mldsaSign(g, t) {
  const alg = MLDSA[g.parameterSet];
  const rnd = g.deterministic ? false : hex(t.rnd);
  const msg = hex(t.message), sk = hex(t.sk);
  if (g.signatureInterface === 'internal') {
    return g.externalMu
      ? alg.internal.sign(hex(t.mu), sk, { extraEntropy: rnd, externalMu: true })
      : alg.internal.sign(msg, sk, { extraEntropy: rnd });
  }
  const ctx = hex(t.context);
  if (g.preHash === 'preHash') return alg.prehash(HASHES[t.hashAlg]).sign(msg, sk, { context: ctx, extraEntropy: rnd });
  return alg.sign(msg, sk, { context: ctx, extraEntropy: rnd });
}
for (const [g, t] of cases('ML-DSA-sigGen-FIPS204')) {
  const id = `${g.parameterSet}/${g.signatureInterface}/${g.preHash}/mu=${g.externalMu}/det=${g.deterministic}#${t.tcId}`;
  let ok = false, note = '';
  try { ok = eq(mldsaSign(g, t), hex(t.signature)); } catch (e) { note = e.message; }
  tally('acvp ml-dsa sigGen', ok, id, note);
}

// ---------- ML-DSA sigVer ----------
function mldsaVerify(g, t) {
  const alg = MLDSA[g.parameterSet];
  const sig = hex(t.signature), msg = hex(t.message), pk = hex(t.pk);
  if (g.signatureInterface === 'internal') {
    return g.externalMu
      ? alg.internal.verify(sig, hex(t.mu), pk, { externalMu: true })
      : alg.internal.verify(sig, msg, pk);
  }
  const ctx = hex(t.context);
  if (g.preHash === 'preHash') return alg.prehash(HASHES[t.hashAlg]).verify(sig, msg, pk, { context: ctx });
  return alg.verify(sig, msg, pk, { context: ctx });
}
for (const [g, t] of cases('ML-DSA-sigVer-FIPS204')) {
  const id = `${g.parameterSet}/${g.signatureInterface}/${g.preHash}#${t.tcId}`;
  const got = tryBool(() => mldsaVerify(g, t));
  tally('acvp ml-dsa sigVer', got === t.testPassed, id, `expected ${t.testPassed} (${t.reason ?? ''})`);
}

// ---------- Wycheproof ML-DSA ----------
for (const [name, alg] of [['44', ml_dsa44], ['65', ml_dsa65], ['87', ml_dsa87]]) {
  const v = J(`${WY}/mldsa_${name}_verify_test.json`);
  for (const g of v.testGroups) for (const t of g.tests) {
    const got = tryBool(() => alg.verify(hex(t.sig), hex(t.msg), hex(g.publicKey), t.ctx !== undefined ? { context: hex(t.ctx) } : {}));
    tally(`wycheproof ml-dsa-${name} verify`, got === (t.result === 'valid'), `#${t.tcId}`, `${t.result}: ${t.comment}`);
  }
  for (const kind of ['seed', 'noseed']) {
    const v2 = J(`${WY}/mldsa_${name}_sign_${kind}_test.json`);
    for (const g of v2.testGroups) {
      let sk;
      try { sk = kind === 'seed' ? alg.keygen(hex(g.privateSeed)).secretKey : hex(g.privateKey); } catch { sk = null; }
      if (sk && kind === 'seed') tally(`wycheproof ml-dsa-${name} seed→pk`, eq(alg.keygen(hex(g.privateSeed)).publicKey, hex(g.publicKey)), `group`);
      for (const t of g.tests) {
        let sig = null;
        try {
          const rnd = t.rnd !== undefined ? hex(t.rnd) : false;
          if (t.mu !== undefined && t.msg === undefined) sig = alg.internal.sign(hex(t.mu), sk, { externalMu: true, extraEntropy: rnd });
          else sig = alg.sign(hex(t.msg), sk, { ...(t.ctx !== undefined ? { context: hex(t.ctx) } : {}), extraEntropy: rnd });
        } catch { sig = null; }
        const ok = t.result === 'valid' ? sig !== null && eq(sig, hex(t.sig)) : sig === null;
        tally(`wycheproof ml-dsa-${name} sign-${kind}`, ok, `#${t.tcId}`, `${t.result}: ${t.comment}`);
      }
    }
  }
}

// ---------- SLH-DSA keyGen + sigVer (+ sigGen with --slh-sign) ----------
for (const [g, t] of cases('SLH-DSA-keyGen-FIPS205')) {
  const alg = slh[slhName(g.parameterSet)];
  const k = alg.keygen(new Uint8Array([...hex(t.skSeed), ...hex(t.skPrf), ...hex(t.pkSeed)]));
  tally('acvp slh-dsa keyGen', eq(k.publicKey, hex(t.pk)) && eq(k.secretKey, hex(t.sk)), `${g.parameterSet}#${t.tcId}`);
}
for (const [g, t] of cases('SLH-DSA-sigVer-FIPS205')) {
  const alg = slh[slhName(g.parameterSet)];
  const sig = hex(t.signature), msg = hex(t.message), pk = hex(t.pk);
  const got = tryBool(() => g.signatureInterface === 'internal' ? alg.internal.verify(sig, msg, pk)
    : g.preHash === 'preHash' ? alg.prehash(HASHES[t.hashAlg]).verify(sig, msg, pk, { context: hex(t.context) })
    : alg.verify(sig, msg, pk, { context: hex(t.context) }));
  tally('acvp slh-dsa sigVer', got === t.testPassed, `${g.parameterSet}/${g.signatureInterface}/${g.preHash}#${t.tcId}`, `expected ${t.testPassed} (${t.reason ?? ''})`);
}
if (process.argv.includes('--slh-sign')) {
  for (const [g, t] of cases('SLH-DSA-sigGen-FIPS205')) {
    const alg = slh[slhName(g.parameterSet)];
    const rnd = g.deterministic ? false : hex(t.additionalRandomness);
    let ok = false, note = '';
    try {
      const msg = hex(t.message), sk = hex(t.sk);
      const sig = g.signatureInterface === 'internal' ? alg.internal.sign(msg, sk, { extraEntropy: rnd })
        : g.preHash === 'preHash' ? alg.prehash(HASHES[t.hashAlg]).sign(msg, sk, { context: hex(t.context), extraEntropy: rnd })
        : alg.sign(msg, sk, { context: hex(t.context), extraEntropy: rnd });
      ok = eq(sig, hex(t.signature));
    } catch (e) { note = e.message; }
    tally('acvp slh-dsa sigGen', ok, `${g.parameterSet}/${g.signatureInterface}/${g.preHash}#${t.tcId}`, note);
  }
}

let fail = 0;
for (const [k, r] of Object.entries(results)) {
  fail += r.fail;
  console.log(`${r.fail ? 'FAIL' : 'ok  '} ${k}: ${r.pass}/${r.pass + r.fail}`);
  for (const f of r.failures) console.log('     ' + f);
}
console.log(fail ? `TOTAL FAILURES ${fail}` : 'ALL PASS');
process.exit(fail ? 1 : 0);
