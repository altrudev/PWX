// The locked package: the copy's key, readable only by the buyer, and only once the secret is out.
// Spike code: software keys stand in for the phone's security chip.
import { webcrypto as wc } from 'node:crypto'
const { subtle } = wc
const te = new TextEncoder()
const rand = (n) => wc.getRandomValues(new Uint8Array(n))
const join = (...a) => new Uint8Array(Buffer.concat(a.map((x) => Buffer.from(x))))
export const sha256 = async (b) => new Uint8Array(await subtle.digest('SHA-256', b))
export const hex = (b) => '0x' + Buffer.from(b).toString('hex')
export const unhex = (h) => new Uint8Array(Buffer.from(h.slice(2), 'hex'))

export const newHolder = () => subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
export const publicBytes = async (k) => new Uint8Array(await subtle.exportKey('raw', k.publicKey))

const aes = async (ikm, salt, info, use) => {
  const k = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey'])
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, k, { name: 'AES-GCM', length: 256 }, false, [use])
}
const shared = async (priv, pubRaw) => {
  const pub = await subtle.importKey('raw', pubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  return new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256))
}

// context ties the package to one offer, so it can't be reused for another.
export async function lockKey(copyKey, buyerPub, context) {
  const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const ephPub = await publicBytes(eph)
  const iv1 = rand(12), iv2 = rand(12), secret = rand(32)
  const aad = te.encode(context)
  const k1 = await aes(await shared(eph.privateKey, buyerPub), join(ephPub, buyerPub), 'pwx-sealed/v0/buyer', 'encrypt')
  const inner = join(ephPub, iv1, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: iv1, additionalData: aad }, k1, copyKey)))
  const k2 = await aes(secret, new Uint8Array(32), 'pwx-sealed/v0/secret', 'encrypt')
  const box = join(iv2, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: iv2, additionalData: aad }, k2, inner)))
  return { box, secret, secretHash: await sha256(secret) }
}

export async function openKey(box, secret, holder, context, keyHash) {
  const aad = te.encode(context)
  const k2 = await aes(secret, new Uint8Array(32), 'pwx-sealed/v0/secret', 'decrypt')
  const inner = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: box.slice(0, 12), additionalData: aad }, k2, box.slice(12)))
  const ephPub = inner.slice(0, 65), iv1 = inner.slice(65, 77)
  const k1 = await aes(await shared(holder.privateKey, ephPub), join(ephPub, await publicBytes(holder)), 'pwx-sealed/v0/buyer', 'decrypt')
  const key = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: iv1, additionalData: aad }, k1, inner.slice(77)))
  if (hex(await sha256(key)) !== hex(keyHash)) throw new Error('wrong key: not the one in the work statement')
  return key
}
