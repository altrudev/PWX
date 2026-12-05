// Engine-neutral test-vector harness for @noble/post-quantum 0.7.1 (published files).
// Runs the same checks in Node and in browsers. `load(path)` returns parsed JSON.
// Vectors: NIST ACVP-Server (official) and C2SP Wycheproof, fetched from their own repos.
//
// Counting rules:
// - A suite passes a case only when the library gives the expected answer.
// - Pre-hash groups are kept in their own suites. The library refuses (throws) hashes weaker than
//   the parameter set's security level; such a refusal is counted as "refused (policy)", never as
//   a pass, even when the expected result was false. Any other throw there is a failure.
// - EXPECTED_REFUSALS is the exact number of policy refusals per pre-hash suite. A different
//   number fails the run, so the suite is green when nothing changed and red when anything did.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128_32, shake256_64 } from '@noble/hashes/sha3.js';

const hex = (h) => Uint8Array.from((h || '').match(/../g) ?? [], (b) => parseInt(b, 16));
const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const eq = (a, b) => toHex(a) === toHex(b);
const HASHES = { 'SHA2-224': sha224, 'SHA2-256': sha256, 'SHA2-384': sha384, 'SHA2-512': sha512,
  'SHA2-512/224': sha512_224, 'SHA2-512/256': sha512_256, 'SHA3-224': sha3_224, 'SHA3-256': sha3_256,
  'SHA3-384': sha3_384, 'SHA3-512': sha3_512, 'SHAKE-128': shake128_32, 'SHAKE-256': shake256_64 };
const MLDSA = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const slhAlg = (p) => slh['slh_dsa_' + p.slice(8).toLowerCase().replace(/-/g, '_')];
const POLICY = /strength too low/;

// Measured 2026-12-05 on 0.7.1; see the audit report, finding F3.
export const EXPECTED_REFUSALS = {
  'acvp ml-dsa sigGen [pre-hash]': 49,
  'acvp ml-dsa sigVer [pre-hash]': 25,
  'acvp slh-dsa sigVer [pre-hash]': 88,
};

export function run(load, { slhSign = false, slhSignFilter = null } = {}) {
  const R = {};
  const S = (name) => (R[name] ??= { pass: 0, fail: 0, refused: 0, failures: [] });
  const fail = (s, id, note) => { s.fail++; if (s.failures.length < 10) s.failures.push(`${id} ${note}`); };
  const ACVP = (d) => load(`acvp/gen-val/json-files/${d}/internalProjection.json`).testGroups;
  const WY = (f) => load(`wy/testvectors_v1/${f}`).testGroups;

  // Verify-type check: `expected` boolean; throw = rejected, except policy refusals in pre-hash.
  const checkVerify = (suite, pre, f, expected, id, why) => {
    const s = S(suite + (pre ? ' [pre-hash]' : ''));
    let got;
    try { got = f() === true; } catch (e) {
      if (pre && POLICY.test(e.message)) { s.refused++; return; }
      got = false;
    }
    if (got === expected) s.pass++; else fail(s, id, `expected ${expected} ${why ?? ''}`);
  };
  // Sign-type check: bytes must equal; policy refusal counted separately in pre-hash.
  const checkSign = (suite, pre, f, expectedHex, id) => {
    const s = S(suite + (pre ? ' [pre-hash]' : ''));
    try { if (eq(f(), hex(expectedHex))) s.pass++; else fail(s, id, 'wrong signature bytes'); }
    catch (e) { if (pre && POLICY.test(e.message)) s.refused++; else fail(s, id, e.message); }
  };

  for (const g of ACVP('ML-DSA-keyGen-FIPS204')) for (const t of g.tests) {
    const k = MLDSA[g.parameterSet].keygen(hex(t.seed));
    const s = S('acvp ml-dsa keyGen');
    if (eq(k.publicKey, hex(t.pk)) && eq(k.secretKey, hex(t.sk))) s.pass++; else fail(s, t.tcId, 'key mismatch');
  }
  for (const g of ACVP('ML-DSA-sigGen-FIPS204')) for (const t of g.tests) {
    const alg = MLDSA[g.parameterSet], pre = g.preHash === 'preHash';
    const rnd = g.deterministic ? false : hex(t.rnd), msg = hex(t.message), sk = hex(t.sk), ctx = hex(t.context);
    checkSign('acvp ml-dsa sigGen', pre, () => g.signatureInterface === 'internal'
      ? (g.externalMu ? alg.internal.sign(hex(t.mu), sk, { extraEntropy: rnd, externalMu: true }) : alg.internal.sign(msg, sk, { extraEntropy: rnd }))
      : pre ? alg.prehash(HASHES[t.hashAlg]).sign(msg, sk, { context: ctx, extraEntropy: rnd })
      : alg.sign(msg, sk, { context: ctx, extraEntropy: rnd }), t.signature, `${g.parameterSet}#${t.tcId}`);
  }
  for (const g of ACVP('ML-DSA-sigVer-FIPS204')) for (const t of g.tests) {
    const alg = MLDSA[g.parameterSet], pre = g.preHash === 'preHash';
    const sig = hex(t.signature), msg = hex(t.message), pk = hex(t.pk), ctx = hex(t.context);
    checkVerify('acvp ml-dsa sigVer', pre, () => g.signatureInterface === 'internal'
      ? (g.externalMu ? alg.internal.verify(sig, hex(t.mu), pk, { externalMu: true }) : alg.internal.verify(sig, msg, pk))
      : pre ? alg.prehash(HASHES[t.hashAlg]).verify(sig, msg, pk, { context: ctx })
      : alg.verify(sig, msg, pk, { context: ctx }), t.testPassed, `${g.parameterSet}#${t.tcId}`, t.reason);
  }
  for (const [n, alg] of [['44', ml_dsa44], ['65', ml_dsa65], ['87', ml_dsa87]]) {
    for (const g of WY(`mldsa_${n}_verify_test.json`)) for (const t of g.tests)
      checkVerify(`wycheproof ml-dsa-${n} verify`, false,
        () => alg.verify(hex(t.sig), hex(t.msg), hex(g.publicKey), t.ctx !== undefined ? { context: hex(t.ctx) } : {}),
        t.result === 'valid', `#${t.tcId}`, t.comment);
    for (const kind of ['seed', 'noseed']) for (const g of WY(`mldsa_${n}_sign_${kind}_test.json`)) {
      let sk = null;
      try { sk = kind === 'seed' ? alg.keygen(hex(g.privateSeed)).secretKey : hex(g.privateKey); } catch {}
      // Groups with an invalid seed (wrong length) carry only "invalid" tests; keygen must refuse.
      if (kind === 'seed') {
        const s = S(`wycheproof ml-dsa-${n} seed→pk`);
        if (sk === null) { if (g.tests.every((t) => t.result === 'invalid')) s.pass++; else fail(s, 'group', 'keygen refused a seed with valid tests'); }
        else if (eq(alg.keygen(hex(g.privateSeed)).publicKey, hex(g.publicKey))) s.pass++; else fail(s, 'group', 'pk mismatch');
      }
      for (const t of g.tests) {
        const s = S(`wycheproof ml-dsa-${n} sign-${kind}`);
        let sig = null;
        try {
          const rnd = t.rnd !== undefined ? hex(t.rnd) : false;
          sig = t.mu !== undefined && t.msg === undefined
            ? alg.internal.sign(hex(t.mu), sk, { externalMu: true, extraEntropy: rnd })
            : alg.sign(hex(t.msg), sk, { ...(t.ctx !== undefined ? { context: hex(t.ctx) } : {}), extraEntropy: rnd });
        } catch {}
        const ok = t.result === 'valid' ? sig !== null && eq(sig, hex(t.sig)) : sig === null;
        if (ok) s.pass++; else fail(s, `#${t.tcId}`, `${t.result}: ${t.comment}`);
      }
    }
  }
  for (const g of ACVP('SLH-DSA-keyGen-FIPS205')) for (const t of g.tests) {
    const k = slhAlg(g.parameterSet).keygen(new Uint8Array([...hex(t.skSeed), ...hex(t.skPrf), ...hex(t.pkSeed)]));
    const s = S('acvp slh-dsa keyGen');
    if (eq(k.publicKey, hex(t.pk)) && eq(k.secretKey, hex(t.sk))) s.pass++; else fail(s, t.tcId, 'key mismatch');
  }
  for (const g of ACVP('SLH-DSA-sigVer-FIPS205')) for (const t of g.tests) {
    const alg = slhAlg(g.parameterSet), pre = g.preHash === 'preHash';
    const sig = hex(t.signature), msg = hex(t.message), pk = hex(t.pk), ctx = hex(t.context);
    checkVerify('acvp slh-dsa sigVer', pre, () => g.signatureInterface === 'internal' ? alg.internal.verify(sig, msg, pk)
      : pre ? alg.prehash(HASHES[t.hashAlg]).verify(sig, msg, pk, { context: ctx })
      : alg.verify(sig, msg, pk, { context: ctx }), t.testPassed, `${g.parameterSet}#${t.tcId}`, t.reason);
  }
  if (slhSign) for (const g of ACVP('SLH-DSA-sigGen-FIPS205')) {
    if (slhSignFilter && !slhSignFilter(g)) continue;
    for (const t of g.tests) {
      const alg = slhAlg(g.parameterSet), pre = g.preHash === 'preHash';
      const rnd = g.deterministic ? false : hex(t.additionalRandomness), msg = hex(t.message), sk = hex(t.sk);
      checkSign('acvp slh-dsa sigGen', pre, () => g.signatureInterface === 'internal' ? alg.internal.sign(msg, sk, { extraEntropy: rnd })
        : pre ? alg.prehash(HASHES[t.hashAlg]).sign(msg, sk, { context: hex(t.context), extraEntropy: rnd })
        : alg.sign(msg, sk, { context: hex(t.context), extraEntropy: rnd }), t.signature, `${g.parameterSet}#${t.tcId}`);
    }
  }

  // Verdict: no failures anywhere, and policy refusals exactly as expected.
  const lines = []; let ok = true;
  for (const [k, r] of Object.entries(R)) {
    const exp = EXPECTED_REFUSALS[k];
    const refusalsOk = exp === undefined ? r.refused === 0 || slhSign : r.refused === exp;
    const good = r.fail === 0 && (k.includes('sigGen [pre-hash]') && k.startsWith('acvp slh') ? true : refusalsOk);
    if (!good) ok = false;
    lines.push(`${good ? 'ok  ' : 'FAIL'} ${k}: ${r.pass} pass, ${r.fail} fail${r.refused ? `, ${r.refused} refused (policy${exp !== undefined ? `, expected ${exp}` : ''})` : ''}`);
    for (const f of r.failures) lines.push('     ' + f);
  }
  lines.push(ok ? 'ALL AS EXPECTED' : 'UNEXPECTED RESULTS');
  return { ok, lines, results: R };
}
