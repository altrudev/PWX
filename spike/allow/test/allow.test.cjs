/* node --test spike/allow/test/   (Node 20+, no packages)
   PWX_VECTORS=<folder with the receipt test vectors> also checks the shared receipt logs. */
const { test } = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
for (const f of ['pwx-allow.js', 'demo-phone.js']) (0, eval)(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'));

let n = 0;
const phone = (yes = true) => new DemoPhone(async () => yes).start();
const req = (o = {}) => JSON.stringify({ pwx: 'allow/0', id: 'r' + n++, origin: 'https://shop.example', agent: 'a', kind: 'spend', target: 'paper.example', amount: '12.50', currency: 'CAD', limits: { payees: ['paper.example'], total: '20', minutes: 60 }, ...o });
const go = async (p, text) => { const r = await PWX.permits(await p.handle(text), text, p.publicKey); return [r.ok, r.body.rule]; };

test('limits hold after one approval', async () => {
  const p = await phone(), first = req(), is = async (ok, rule, o) => assert.deepEqual(await go(p, typeof o === 'string' ? o : req(o)), [ok, rule]);
  await is(true, 'owner', first);
  await is(true, 'spend.total', { amount: '5.00' });
  await is(false, 'spend.total', { amount: '2.500001' });
  await is(false, 'not-listed', { target: 'x.example', amount: '1', limits: { payees: ['x.example'], total: '20', minutes: 60 } });
  await is(false, 'spend.total', { amount: '50', limits: { payees: ['paper.example'], total: '500', minutes: 60 } });
  await is(false, 'replay', first);
  await is(false, 'not-listed', { origin: 'https://other.example', amount: '1' });
  await is(false, 'not-listed', { agent: 'b', amount: '1' });
  await is(false, 'not-listed', { currency: 'USD', amount: '1' });
  await is(false, 'bad-amount', { amount: '0' });
  await is(true, 'spend.total', { amount: '2.5' });
  p.skew = 3600001; await is(false, 'expired', { amount: '1' });
  p.skew = 0; await p.revoke(); await is(false, 'revoked', { amount: '1' });
  const log = await PWX.verifyLog(p.log.join('\n') + '\n', p.publicKey);
  assert.deepEqual([log.ok, log.count, log.torn], [true, p.log.length, false]);
});
test('the owner can refuse', async () => assert.deepEqual(await go(await phone(false), req()), [false, 'owner']));
test('requests at the same moment cannot overspend', async () => {
  const p = await phone(); await go(p, req({ amount: '10' }));
  const r = await Promise.all([1, 2, 3].map(() => go(p, req({ amount: '5' }))));
  assert.equal(r.filter(x => x[0]).length, 2);
});
test('odd amounts are refused', async () => {
  const p = await phone();
  for (const amount of ['-5', '1e3', '0x10', '1.0000001', 'NaN', '', '01', ' 1', 5]) await assert.rejects(p.handle(req({ amount })), /amount/);
  assert.equal(p.log.length, 0);
});
test('a receipt is good for one request, one key and its exact text', async () => {
  const p = await phone(), q = req({ amount: '1' }), line = await p.handle(q);
  await assert.rejects(PWX.permits(line, req({ amount: '1' }), p.publicKey), /different request/);
  await assert.rejects(PWX.permits(line, q, (await phone()).publicKey), /different key/);
  const forged = line.replace('\\"amount\\":\\"1\\"', '\\"amount\\":\\"900\\"');
  assert.notEqual(forged, line);
  await assert.rejects(PWX.permits(forged, q, p.publicKey), /signature/);
});
test('signatures survive the DER conversion', async () => {
  const k = await crypto.subtle.generateKey(PWX.ALG, false, ['sign', 'verify']), pub = await crypto.subtle.exportKey('spki', k.publicKey), key = await PWX.keyId(pub);
  for (let i = 0; i < 300; i++) await PWX.verifyLine(await PWX.signLine({ v: 1, alg: 'ecdsa-p256-sha256', key, i }, k.privateKey), pub);
});
const V = process.env.PWX_VECTORS;
test('shared receipt logs', { skip: !V && 'set PWX_VECTORS' }, async () => {
  const read = f => fs.readFileSync(path.join(V, f), 'utf8'), spki = Buffer.from(read('public-key.txt').trim(), 'base64url');
  /* forged-seal needs the post-quantum check, which this verifier doesn't have. */
  for (const l of read('expected.txt').split('\n').filter(l => /^[\w-]+\.jsonl /.test(l) && !l.startsWith('forged-seal'))) {
    const [file, result, count] = l.split(/\s+/), r = await PWX.verifyLog(read(file), spki);
    assert.deepEqual([r.ok ? 'ok' : 'fail', r.ok ? r.count : r.line, r.ok && r.torn], [result, +count, l.trim().endsWith(' torn')], file);
  }
});
