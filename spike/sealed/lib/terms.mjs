// Shares and the checks each side makes. Amounts are BigInt in the coin's smallest unit.
// `coin` is one smallest coin of the currency in those units: 10000n for cents in a 6-decimal token.
export function split(price, { royaltyBps, royaltyMin, priceMin }, coin) {
  if (price % coin !== 0n) throw new Error('price has fractions of a coin')
  if (price < royaltyMin || price < priceMin) throw new Error('price below the minimum')
  const per = 10000n * coin
  const pct = ((price * royaltyBps + per - 1n) / per) * coin // rounded up to a whole coin
  const artist = pct > royaltyMin ? pct : royaltyMin
  return { artist, seller: price - artist }
}

const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase()

/// Used by the seller's app before sending the secret, and by the log before naming a new owner.
export function saleMatches(sale, want) {
  const bad = Object.keys(want).filter((k) => !same(sale[k], want[k]))
  if (bad.length) throw new Error('sale differs from the offer: ' + bad.join(', '))
  return true
}

export const MARGIN = 3600n // never send the secret in the last hour
export function safeToSend(now, deadline) {
  return BigInt(now) + MARGIN < BigInt(deadline)
}
