import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { parseEventLogs } from 'viem'
import { compile, start } from './chain.mjs'
import { split, saleMatches, safeToSend } from '../lib/terms.mjs'
import { newHolder, publicBytes, lockKey, openKey, sha256, hex, unhex } from '../lib/package.mjs'

const CENT = 10000n, usd = (n) => BigInt(Math.round(n * 100)) * CENT
const TERMS = { royaltyBps: 1000n, royaltyMin: usd(10), priceMin: usd(20) }
let c, art, escrow, coin, A
const addr = (w) => w.account.address

const deploy = async (name) => {
  const hash = await c.who.deployer.deployContract({ ...art[name], args: [] })
  return (await c.pub.waitForTransactionReceipt({ hash })).contractAddress
}
const send = async (w, address, abi, functionName, args, extra = {}) => {
  const hash = await w.writeContract({ address, abi, functionName, args, ...extra })
  const r = await c.pub.waitForTransactionReceipt({ hash })
  assert.equal(r.status, 'success')
  return r
}
const esc = (w, fn, args, extra) => send(w, escrow, art.PwxEscrow.abi, fn, args, extra)
const bal = (who, t = coin) => c.pub.readContract({ address: t, abi: art.TestCoin.abi, functionName: 'balanceOf', args: [who] })
const read = (fn, args) => c.pub.readContract({ address: escrow, abi: art.PwxEscrow.abi, functionName: fn, args })
const now = async () => (await c.pub.getBlock()).timestamp
const fails = (p, name) => assert.rejects(p, (e) => { assert.match(String(e), new RegExp(name)); return true })
const fund = async (w, n, t = coin) => {
  await send(c.who.deployer, t, art.TestCoin.abi, 'mint', [addr(w), n])
  await send(w, t, art.TestCoin.abi, 'approve', [escrow, n])
}
const makeSale = async ({ seller = c.who.anna, buyer = c.who.ben, price = usd(150), secretHash, token = coin, secs = 86400n }) => {
  const s = split(price, TERMS, CENT)
  return { token, buyer: addr(buyer), seller: addr(seller), artist: A.artist, sellerAmount: s.seller, artistAmount: s.artist,
    secretHash, deadline: (await now()) + secs, offer: hex(randomBytes(32)) }
}
const ready = async (o = {}) => {
  const secret = hex(randomBytes(32))
  const sale = await makeSale({ ...o, secretHash: hex(await sha256(unhex(secret))) })
  const buyer = o.buyer ?? c.who.ben
  await fund(buyer, sale.sellerAmount + sale.artistAmount, sale.token)
  await esc(buyer, 'deposit', [sale])
  return { sale, secret, buyer }
}
const snap = async (t = coin) => Object.fromEntries(await Promise.all(
  Object.entries({ ...A, escrow }).map(async ([k, v]) => [k, await bal(v, t)])))
const moved = (a, b) => Object.fromEntries(Object.keys(a).filter((k) => a[k] !== b[k]).map((k) => [k, b[k] - a[k]]))

before(async () => {
  art = compile(); c = await start()
  A = Object.fromEntries(Object.entries(c.who).map(([k, w]) => [k, addr(w)]))
  escrow = await deploy('PwxEscrow'); coin = await deploy('TestCoin')
})
after(() => c?.stop())

test('Anna to Ben to Carla: exact shares, and each package opens only for its buyer', async () => {
  const copyKey = new Uint8Array(randomBytes(32)), keyHash = await sha256(copyKey)
  let held = copyKey
  for (const [seller, buyer, price, toSeller, toArtist] of [
    ['anna', 'ben', 150, 135, 15], ['ben', 'carla', 300, 270, 30], ['carla', 'anna', 40, 30, 10]]) {
    const holder = await newHolder(), nosy = await newHolder()
    const context = 'copy 7 ' + seller + '>' + buyer
    const pack = await lockKey(held, await publicBytes(holder), context)
    const sale = await makeSale({ seller: c.who[seller], buyer: c.who[buyer], price: usd(price), secretHash: hex(pack.secretHash) })
    await fund(c.who[buyer], usd(price)); await esc(c.who[buyer], 'deposit', [sale])
    await assert.rejects(openKey(pack.box, randomBytes(32), holder, context, keyHash)) // before payment
    const was = await snap()
    const r = await esc(c.who[seller], 'release', [sale, hex(pack.secret)])
    assert.deepEqual(moved(was, await snap()), { [seller]: usd(toSeller), artist: usd(toArtist), escrow: -usd(price) })
    // The secret comes from the same transaction that paid them.
    const [ev] = parseEventLogs({ abi: art.PwxEscrow.abi, logs: r.logs, eventName: 'Released' })
    const secret = unhex(ev.args.secret)
    held = await openKey(pack.box, secret, holder, context, keyHash)
    assert.deepEqual(held, copyKey)
    await assert.rejects(openKey(pack.box, secret, nosy, context, keyHash)) // the public secret alone is useless
    await assert.rejects(openKey(pack.box, secret, holder, 'copy 8', keyHash))
  }
})

test('a wrong copy key is spotted by the buyer', async () => {
  const holder = await newHolder()
  const p = await lockKey(randomBytes(32), await publicBytes(holder), 'x')
  await assert.rejects(openKey(p.box, p.secret, holder, 'x', await sha256(randomBytes(32))), /wrong key/)
})

test('seller never answers: full refund after the deadline, and the secret is dead', async () => {
  const { sale, secret, buyer } = await ready()
  await fails(esc(buyer, 'refund', [sale]), 'TooEarly')
  await c.vm.setNextBlockTimestamp({ timestamp: sale.deadline - 1n }) // one second early
  const hash = await buyer.writeContract({ address: escrow, abi: art.PwxEscrow.abi, functionName: 'refund', args: [sale], gas: 500000n })
  assert.equal((await c.pub.waitForTransactionReceipt({ hash })).status, 'reverted')
  await c.vm.increaseTime({ seconds: 5 }); await c.vm.mine({ blocks: 1 })
  await fails(esc(c.who.anna, 'release', [sale, secret]), 'TooLate')
  const was = await snap()
  await esc(c.who.stranger, 'refund', [sale]) // anyone may trigger it, only the buyer gets it
  assert.deepEqual(moved(was, await snap()), { ben: usd(150), escrow: -usd(150) })
  await fails(esc(buyer, 'refund', [sale]), 'BadState')
  await fails(esc(c.who.anna, 'release', [sale, secret]), 'BadState')
})

test('the deadline second itself: release refused, refund allowed', async () => {
  const { sale, secret } = await ready()
  await c.vm.setNextBlockTimestamp({ timestamp: sale.deadline })
  const h = await c.who.anna.writeContract({ address: escrow, abi: art.PwxEscrow.abi, functionName: 'release', args: [sale, secret], gas: 500000n })
  const r = await c.pub.waitForTransactionReceipt({ hash: h })
  assert.equal(r.status, 'reverted'); assert.equal((await c.pub.getBlock()).timestamp, sale.deadline)
  await esc(c.who.ben, 'refund', [sale])
})

test('wrong secret, changed address or changed amount pays nobody', async () => {
  const { sale, secret } = await ready()
  const was = await snap()
  await fails(esc(c.who.anna, 'release', [sale, hex(randomBytes(32))]), 'WrongSecret')
  for (const change of [{ seller: A.stranger }, { artist: A.stranger }, { buyer: A.stranger }, { artistAmount: 0n },
    { sellerAmount: sale.sellerAmount + 1n }, { artistAmount: sale.artistAmount - CENT, sellerAmount: sale.sellerAmount + CENT },
    { deadline: sale.deadline + 1n }, { token: A.stranger }, { offer: hex(randomBytes(32)) }, { secretHash: hex(randomBytes(32)) }])
    await fails(esc(c.who.stranger, 'release', [{ ...sale, ...change }, secret]), 'BadState')
  assert.deepEqual(moved(was, await snap()), {})
  await esc(c.who.stranger, 'release', [sale, secret]) // a stranger can send it, and gains nothing
  assert.deepEqual(moved(was, await snap()), { anna: usd(135), artist: usd(15), escrow: -usd(150) })
  await fails(esc(c.who.anna, 'release', [sale, secret]), 'BadState') // never twice
})

test('bad deposits are refused', async () => {
  const { sale } = await ready()
  await fund(c.who.ben, usd(500))
  await fails(esc(c.who.ben, 'deposit', [sale]), 'BadState')
  await fails(esc(c.who.stranger, 'deposit', [{ ...sale, offer: hex(randomBytes(32)) }]), 'BadSale')
  const zero = '0x' + '0'.repeat(40)
  for (const change of [{ seller: zero }, { artist: zero }, { artist: escrow }, { token: A.stranger }, { deadline: await now() }, { sellerAmount: 0n, artistAmount: 0n }])
    await fails(esc(c.who.ben, 'deposit', [{ ...sale, ...change }]), 'BadSale')
  const fee = await deploy('FeeCoin')
  const f = await makeSale({ secretHash: sale.secretHash, token: fee })
  await fund(c.who.ben, usd(150), fee)
  await fails(esc(c.who.ben, 'deposit', [f]), 'TokenFailed')
})

test('a blocked artist or seller: the release still stands and the money waits for them alone', async () => {
  for (const who of ['artist', 'anna']) {
    const { sale, secret } = await ready()
    const block = (b) => send(c.who.deployer, coin, art.TestCoin.abi, 'setBlocked', [A[who], b])
    await block(true)
    await esc(c.who.anna, 'release', [sale, secret])
    const due = who === 'artist' ? usd(15) : usd(135)
    assert.equal(await read('owed', [coin, A[who]]), due)
    await fails(esc(c.who.ben, 'refund', [sale]), 'BadState') // no key and refund together
    await fails(esc(c.who.stranger, 'collect', [coin, A[who]]), 'TokenFailed')
    await fails(esc(c.who.stranger, 'collect', [coin, A.stranger]), 'BadState')
    await block(false)
    const was = await snap()
    await esc(c.who.stranger, 'collect', [coin, A[who]])
    assert.deepEqual(moved(was, await snap()), { [who]: due, escrow: -due })
    // Other buyers' money is in the contract now. A second collect must not touch it.
    await ready()
    await fails(esc(c.who[who], 'collect', [coin, A[who]]), 'BadState')
  }
})

test('starving the release of gas cannot lose money', async () => {
  for (let gas = 60000n; gas <= 200000n; gas += 10000n) {
    const { sale, secret } = await ready()
    const was = await snap(), owedWas = [await read('owed', [coin, A.anna]), await read('owed', [coin, A.artist])]
    const hash = await c.who.stranger.writeContract({ address: escrow, abi: art.PwxEscrow.abi, functionName: 'release', args: [sale, secret], gas })
    const r = await c.pub.waitForTransactionReceipt({ hash })
    const m = moved(was, await snap())
    const o = [await read('owed', [coin, A.anna]) - owedWas[0], await read('owed', [coin, A.artist]) - owedWas[1]]
    if (r.status === 'success') { assert.equal((m.anna ?? 0n) + o[0], usd(135)); assert.equal((m.artist ?? 0n) + o[1], usd(15)) }
    else { assert.deepEqual(m, {}); assert.deepEqual(o, [0n, 0n]) }
  }
})

test('a token that calls back in gets nothing extra', async () => {
  const sneaky = await deploy('SneakyCoin')
  const { encodeFunctionData } = await import('viem')
  const one = await ready({ token: sneaky }), two = await ready({ token: sneaky })
  await send(c.who.deployer, sneaky, art.SneakyCoin.abi, 'arm', [escrow,
    encodeFunctionData({ abi: art.PwxEscrow.abi, functionName: 'release', args: [two.sale, two.secret] })])
  await esc(c.who.anna, 'release', [one.sale, one.secret])
  assert.equal(await c.pub.readContract({ address: sneaky, abi: art.SneakyCoin.abi, functionName: 'innerWorked' }), false)
  assert.equal(await bal(escrow, sneaky), usd(150))
})

test('royalty: rounding, minimums, and the check made before release', async () => {
  assert.deepEqual(split(usd(150.05), TERMS, CENT), { artist: usd(15.01), seller: usd(135.04) })
  assert.deepEqual(split(usd(40), TERMS, CENT), { artist: usd(10), seller: usd(30) })
  assert.throws(() => split(usd(19.99), TERMS, CENT)); assert.throws(() => split(usd(30) + 1n, TERMS, CENT))
  const sale = await makeSale({ secretHash: hex(randomBytes(32)) })
  assert.ok(saleMatches({ ...sale }, sale))
  assert.throws(() => saleMatches({ ...sale, artistAmount: sale.artistAmount - CENT }, sale), /artistAmount/)
  assert.ok(safeToSend(1000, 4601)); assert.ok(!safeToSend(1000, 4600))
})

test('300 random moves over many sales: the books always balance', async () => {
  const seed = Number(process.env.SEED ?? 20261229); let x = seed
  const rnd = (n) => { x = (Math.imul(x, 1103515245) + 12345) >>> 0; return (x >>> 8) % n }
  const names = ['anna', 'ben', 'carla'], sales = []
  const t = await deploy('TestCoin'), done = { release: 0, refund: 0, refused: 0 }
  const want = Object.fromEntries([...names, 'artist'].map((n) => [n, 0n])); let open = 0n
  for (let i = 0; i < 300; i++) {
    const pick = sales[rnd(Math.max(1, sales.length))], op = rnd(5)
    if (op < 2 || !pick) {
      const s = rnd(3), b = (s + 1 + rnd(2)) % 3
      const o = await ready({ seller: c.who[names[s]], buyer: c.who[names[b]], price: usd(20) + BigInt(rnd(50000)) * CENT, token: t, secs: BigInt(100 + rnd(3000)) })
      sales.push({ ...o, s: names[s], b: names[b], open: true }); open += o.sale.sellerAmount + o.sale.artistAmount
    } else if (op === 4) { await c.vm.increaseTime({ seconds: rnd(600) }); await c.vm.mine({ blocks: 1 }) }
    else {
      const fn = op === 2 ? 'release' : 'refund', total = pick.sale.sellerAmount + pick.sale.artistAmount
      const hash = await c.who.stranger.writeContract({ address: escrow, abi: art.PwxEscrow.abi, functionName: fn, args: op === 2 ? [pick.sale, pick.secret] : [pick.sale], gas: 500000n })
      const r = await c.pub.waitForTransactionReceipt({ hash })
      const late = (await c.pub.getBlock({ blockNumber: r.blockNumber })).timestamp >= pick.sale.deadline
      const should = pick.open && (fn === 'release' ? !late : late)
      assert.equal(r.status === 'success', should, `seed ${seed} step ${i} ${fn}`)
      if (!should) done.refused++
      else {
        done[fn]++; pick.open = false; open -= total
        if (fn === 'release') { want[pick.s] += pick.sale.sellerAmount; want.artist += pick.sale.artistAmount } else want[pick.b] += total
      }
    }
    assert.equal(await bal(escrow, t), open, `seed ${seed} step ${i}`)
  }
  for (const n of Object.keys(want)) assert.equal(await bal(A[n], t), want[n])
  assert.ok(done.release > 10 && done.refund > 10 && done.refused > 10, JSON.stringify(done))
})
