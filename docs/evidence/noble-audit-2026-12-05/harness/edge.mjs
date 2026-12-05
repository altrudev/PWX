// Edge behavior PWX's wrapper must know about: what throws vs returns false, input aliasing,
// offset views, and big inputs.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const res = {};
const outcome = (f) => { try { return 'returned ' + f(); } catch (e) { return `threw ${e.constructor.name}: ${e.message.slice(0, 70)}`; } };

for (const [name, alg, ctxOk] of [['ml-dsa-65', ml_dsa65, true], ['slh-dsa-sha2-128s', slh_dsa_sha2_128s, true]]) {
  const { publicKey: pk, secretKey: sk } = alg.keygen(rnd(alg.lengths.seed ?? 48));
  const msg = rnd(100), ctx = rnd(10);
  const sig = alg.sign(msg, sk, { context: ctx });
  const r = (res[name] = {});
  // Inputs are not modified by verify.
  const copies = [sig, msg, pk, ctx].map((a) => a.slice());
  alg.verify(sig, msg, pk, { context: ctx });
  r.inputsUnchangedByVerify = [sig, msg, pk, ctx].every((a, i) => Buffer.compare(a, copies[i]) === 0);
  // Offset views (subarray of a bigger buffer) give the same answer.
  const big = new Uint8Array(sig.length + 7); big.set(sig, 3);
  r.offsetViewVerify = alg.verify(big.subarray(3, 3 + sig.length), msg, pk, { context: ctx });
  r.validSig = outcome(() => alg.verify(sig, msg, pk, { context: ctx }));
  r.wrongCtx = outcome(() => alg.verify(sig, msg, pk, { context: rnd(10) }));
  r.noCtxWhenSignedWithCtx = outcome(() => alg.verify(sig, msg, pk));
  r.sigTooShort = outcome(() => alg.verify(sig.subarray(1), msg, pk, { context: ctx }));
  r.sigTooLong = outcome(() => alg.verify(new Uint8Array([...sig, 0]), msg, pk, { context: ctx }));
  r.sigNotBytes = outcome(() => alg.verify(Array.from(sig), msg, pk, { context: ctx }));
  r.pkTooShort = outcome(() => alg.verify(sig, msg, pk.subarray(1), { context: ctx }));
  r.pkAllZero = outcome(() => alg.verify(sig, msg, new Uint8Array(pk.length), { context: ctx }));
  r.ctx256 = outcome(() => alg.verify(sig, msg, pk, { context: new Uint8Array(256) }));
  r.unknownOption = outcome(() => alg.verify(sig, msg, pk, { context: ctx, hedged: true }));
  r.emptyMessage = outcome(() => alg.verify(alg.sign(new Uint8Array(0), sk), new Uint8Array(0), pk));
  r.skWrongLength = outcome(() => alg.sign(msg, sk.subarray(1)));
  if (name === 'ml-dsa-65') {
    const m10 = new Uint8Array(10 * 1024 * 1024);
    const t = performance.now();
    const s10 = alg.sign(m10, sk);
    r.tenMiBMessage = `${alg.verify(s10, m10, pk)} in ${Math.round(performance.now() - t)} ms`;
    // Deterministic signing is reproducible; hedged (default) differs each time.
    r.deterministicRepeatable = Buffer.compare(alg.sign(msg, sk, { extraEntropy: false }), alg.sign(msg, sk, { extraEntropy: false })) === 0;
    r.hedgedDiffers = Buffer.compare(alg.sign(msg, sk), alg.sign(msg, sk)) !== 0;
    r.lengths = alg.lengths;
  }
}
console.log(JSON.stringify(res, null, 1));
