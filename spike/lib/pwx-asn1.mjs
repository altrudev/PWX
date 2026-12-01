// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// A strict DER reader (and a small writer) for the time-stamp code. Plain JS, no dependencies,
// so it runs in Node and in the loader. "Strict" means one encoding only: definite, shortest
// lengths; low tag numbers; shortest integers and OIDs; booleans 00 or FF; times in their DER
// form. Anything else is refused, because a token with two encodings is two tokens.

export class DerError extends Error {}
const fail = (why) => { throw new DerError("der: " + why); };

// Tag bytes used here.
export const T = {
  BOOL: 0x01, INT: 0x02, BITS: 0x03, OCTETS: 0x04, NULL: 0x05, OID: 0x06, UTF8: 0x0c,
  PRINTABLE: 0x13, IA5: 0x16, UTC: 0x17, GEN: 0x18, SEQ: 0x30, SET: 0x31,
  C0: 0xa0, C1: 0xa1, C2: 0xa2, C3: 0xa3, P0: 0x80, P1: 0x81,
};

// read(buf, off, end): one element starting at off, ending no later than end.
// Returns { tag, cons, off, start, end, buf }: tag is the identifier byte, start..end the content.
export function read(buf, off = 0, end = buf.length) {
  if (off + 2 > end) fail("truncated");
  const tag = buf[off];
  if ((tag & 0x1f) === 0x1f) fail("high tag numbers aren't used");
  let n = buf[off + 1], p = off + 2, len;
  if (n < 0x80) len = n;
  else if (n === 0x80) fail("indefinite length");
  else {
    const k = n & 0x7f;
    if (k > 4 || p + k > end) fail("bad length");
    if (buf[p] === 0) fail("length not in shortest form");
    len = 0;
    for (let i = 0; i < k; i++) len = len * 256 + buf[p + i];
    if (len < 0x80) fail("length not in shortest form");
    p += k;
  }
  if (p + len > end) fail("truncated");
  return { tag, cons: (tag & 0x20) !== 0, off, start: p, end: p + len, buf };
}

// The whole of buf must be exactly one element.
export function readAll(buf) {
  const e = read(buf, 0, buf.length);
  if (e.end !== buf.length) fail("trailing bytes");
  return e;
}

export const raw = (e) => e.buf.subarray(e.off, e.end);
export const content = (e) => e.buf.subarray(e.start, e.end);

// Base64 without spreading a large array onto the stack.
export function b64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

// The elements inside a constructed element, which must fill it exactly.
export function kids(e) {
  if (!e.cons) fail("expected a constructed element");
  const out = [];
  for (let p = e.start; p < e.end;) { const k = read(e.buf, p, e.end); out.push(k); p = k.end; }
  return out;
}

export function expect(e, tag, what = "element") {
  if (!e || e.tag !== tag) fail(`unexpected ${what}`);
  return e;
}

// A cursor over the children of a SEQUENCE, for optional fields.
export class Seq {
  constructor(e, tag = T.SEQ) { expect(e, tag, "structure"); this.k = kids(e); this.i = 0; }
  peek(tag) { return this.i < this.k.length && this.k[this.i].tag === tag; }
  next(tag, what) { return expect(this.k[this.i++], tag, what); }
  opt(tag) { return this.peek(tag) ? this.k[this.i++] : null; }
  done() { if (this.i !== this.k.length) fail("unexpected extra fields"); }
}

export function int(e) {
  expect(e, T.INT, "integer");
  const c = content(e);
  if (c.length === 0) fail("empty integer");
  if (c.length > 1024) fail("integer too large");
  if (c.length > 1 && ((c[0] === 0 && !(c[1] & 0x80)) || (c[0] === 0xff && (c[1] & 0x80)))) fail("integer not in shortest form");
  let v = 0n;
  for (const b of c) v = (v << 8n) | BigInt(b);
  if (c[0] & 0x80) v -= 1n << BigInt(8 * c.length);
  return v;
}

export function smallInt(e) {
  if (e && e.end - e.start > 4) fail("integer out of range");
  const v = int(e);
  if (v < 0n || v > 1000000n) fail("integer out of range");
  return Number(v);
}

export function oid(e) {
  expect(e, T.OID, "object identifier");
  const c = content(e);
  if (c.length === 0 || c.length > 64 || c[c.length - 1] & 0x80) fail("bad object identifier");
  const parts = [];
  let v = 0n, first = true;
  for (let i = 0; i < c.length; i++) {
    if (v === 0n && c[i] === 0x80) fail("object identifier not in shortest form");
    v = (v << 7n) | BigInt(c[i] & 0x7f);
    if (!(c[i] & 0x80)) {
      if (first) { if (v < 40n) parts.push(0n, v); else if (v < 80n) parts.push(1n, v - 40n); else parts.push(2n, v - 80n); first = false; }
      else parts.push(v);
      v = 0n;
    }
  }
  return parts.join(".");
}

export function bool(e) {
  expect(e, T.BOOL, "boolean");
  const c = content(e);
  if (c.length !== 1 || (c[0] !== 0 && c[0] !== 0xff)) fail("bad boolean");
  return c[0] === 0xff;
}

export const octets = (e) => content(expect(e, T.OCTETS, "octet string"));

// A BIT STRING with no unused bits (signatures and keys).
export function bits(e) {
  const c = content(expect(e, T.BITS, "bit string"));
  if (c.length === 0 || c[0] !== 0) fail("bit string with unused bits");
  return c.subarray(1);
}

// A named bit list (key usage): returns the set bit numbers. DER drops trailing zero bits.
export function bitList(e) {
  const c = content(expect(e, T.BITS, "bit string"));
  if (c.length === 0 || c[0] > 7 || (c.length === 1 && c[0] !== 0)) fail("bad bit string");
  const unused = c[0], out = new Set();
  if (c.length > 1) {
    const last = c[c.length - 1];
    if (last & ((1 << unused) - 1)) fail("bad bit string");
    if (unused < 8 && !(last & (1 << unused))) fail("bit string not in shortest form");
  }
  for (let i = 1; i < c.length; i++) for (let b = 0; b < 8; b++) if (c[i] & (0x80 >> b)) out.add((i - 1) * 8 + b);
  return out;
}

const ascii = (c) => String.fromCharCode(...c);

// UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSS[.f]Z), in DER form. Returns ms.
export function time(e) {
  const s = ascii(content(e));
  let m, y;
  if (e.tag === T.UTC) {
    if (!(m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s))) fail("bad UTCTime");
    y = +m[1]; y += y < 50 ? 2000 : 1900;
    return stamp(y, m.slice(2), "");
  }
  if (e.tag === T.GEN) {
    if (!(m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d*[1-9]))?Z$/.exec(s))) fail("bad GeneralizedTime");
    return stamp(+m[1], m.slice(2, 7), m[7] ?? "");
  }
  fail("expected a time");
}

function stamp(y, [mo, d, h, mi, se], frac) {
  const t = Date.UTC(y, +mo - 1, +d, +h, +mi, +se);
  const back = new Date(t);
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== +mo - 1 || back.getUTCDate() !== +d || +h > 23 || +mi > 59 || +se > 59) fail("impossible time");
  return t + (frac ? Math.floor(Number("0." + frac) * 1000) : 0);
}

// An AlgorithmIdentifier: { oid, params } where params is null when absent.
export function algId(e) {
  const s = new Seq(e);
  const id = oid(s.next(T.OID, "algorithm"));
  const params = s.i < s.k.length ? s.k[s.i++] : null;
  s.done();
  return { oid: id, params, der: raw(e) };
}

// Parameters absent, or NULL.
export const plainParams = (a) => a.params === null || (a.params.tag === T.NULL && a.params.end === a.params.start);

// ---------- writer (requests and test data) ----------

const lenBytes = (n) => {
  if (n < 0x80) return [n];
  const out = [];
  while (n > 0) { out.unshift(n & 0xff); n = Math.floor(n / 256); }
  return [0x80 | out.length, ...out];
};

export function enc(tag, ...parts) {
  const body = concat(parts.map((p) => (p instanceof Uint8Array ? p : new Uint8Array(p))));
  return concat([new Uint8Array([tag, ...lenBytes(body.length)]), body]);
}

export function concat(arrs) {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let p = 0;
  for (const a of arrs) { out.set(a, p); p += a.length; }
  return out;
}

export function encInt(v) {
  v = BigInt(v);
  const out = [];
  if (v >= 0n) {
    do { out.unshift(Number(v & 0xffn)); v >>= 8n; } while (v > 0n);
    if (out[0] & 0x80) out.unshift(0);
  } else {
    do { out.unshift(Number(v & 0xffn)); v >>= 8n; } while (v < -1n);
    if (!(out[0] & 0x80)) out.unshift(0xff);
  }
  return enc(T.INT, out);
}

export function encOid(s) {
  const p = s.split(".").map(BigInt), out = [];
  const arcs = [p[0] * 40n + p[1], ...p.slice(2)];
  for (let v of arcs) {
    const b = [Number(v & 0x7fn)];
    for (v >>= 7n; v > 0n; v >>= 7n) b.unshift(Number(v & 0x7fn) | 0x80);
    out.push(...b);
  }
  return enc(T.OID, out);
}

export const encNull = () => new Uint8Array([T.NULL, 0]);
export const encBool = (b) => new Uint8Array([T.BOOL, 1, b ? 0xff : 0]);
export const encOctets = (b) => enc(T.OCTETS, b);
export const encBits = (b) => enc(T.BITS, [0], b);
export const encSeq = (...parts) => enc(T.SEQ, ...parts);
export const encSet = (...parts) => enc(T.SET, ...parts);
export const encAlg = (o, params = encNull()) => encSeq(encOid(o), ...(params ? [params] : []));

export function encTime(ms, tag = T.GEN) {
  const d = new Date(ms), p = (n, w = 2) => String(n).padStart(w, "0");
  const core = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  const s = tag === T.UTC ? p(d.getUTCFullYear() % 100) + core : p(d.getUTCFullYear(), 4) + core;
  return enc(tag, [...s].map((c) => c.charCodeAt(0)));
}

// ---------- PEM ----------

export function pemToDer(pem) {
  const out = [];
  for (const m of pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)) {
    out.push(Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) => c.charCodeAt(0)));
  }
  return out;
}
