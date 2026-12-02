// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// OpenTimestamps: put a hash into a Bitcoin block through the public calendars, and check the
// proofs. A proof is a chain of hash operations from a digest to a block's merkle root: nothing in
// it is a signature, so it keeps dating things after quantum computers break RSA, ECDSA and
// Ed25519. Plain JS on WebCrypto; runs in Node and in browsers.
//
// Ported from Lullwire Band's internal/ots (Go), which Altru licensed to PWX under Apache-2.0 on
// 2026-11-30. The format follows python-opentimestamps (opentimestamps/core): ops sha256 0x08,
// append 0xf0, prepend 0xf1, reverse 0xf2, hexlify 0xf3; an attestation is 0x00 + 8-byte tag +
// varbytes payload; 0xff marks a fork. SHA-1, RIPEMD-160 and Keccak ops are refused: a weak hash
// in the chain would let a proof be redirected. Unlike Band, proofs here are kept as trees, so an
// upgrade from a calendar can be merged in and the result written as a standard .ots file that
// the `ots` command-line client verifies too.

export class OTSError extends Error {}
// ProofError: the proof itself is wrong (not a network or explorer problem): a block height
// that can't hold it, or a path that doesn't reach the block's merkle root.
export class ProofError extends OTSError {}
const fail = (why) => { throw new OTSError("ots: " + why); };

const MAX_MSG = 4096, MAX_PAYLOAD = 8192, MAX_URI = 1000, MAX_DEPTH = 256, MAX_ATTS = 64;
export const MAX_PROOF = 64 * 1024;
export const HEADER_MAGIC = Uint8Array.from("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94", (c) => c.charCodeAt(0));
const TAG_BITCOIN = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
const TAG_PENDING = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

const subtle = globalThis.crypto.subtle;
const sha256 = async (b) => new Uint8Array(await subtle.digest("SHA-256", b));
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (s) => {
  if (typeof s !== "string" || !/^([0-9a-f]{2})*$/.test(s)) fail("bad hex");
  return Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
};
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };

// ---------- reading ----------

class Reader {
  constructor(b, i = 0) { this.b = b; this.i = i; }
  byte() { if (this.i >= this.b.length) fail("malformed proof"); return this.b[this.i++]; }
  bytes(n) { if (n < 0 || this.i + n > this.b.length) fail("malformed proof"); const v = this.b.subarray(this.i, this.i + n); this.i += n; return v; }
  // LEB128, at most 9 bytes, shortest form only (one proof, one encoding).
  varuint() {
    let v = 0n;
    for (let k = 0; k < 9; k++) {
      const c = this.byte();
      v |= BigInt(c & 0x7f) << BigInt(7 * k);
      if (!(c & 0x80)) {
        if (k > 0 && c === 0) fail("malformed proof");
        return v;
      }
    }
    fail("malformed proof");
  }
  varbytes(min, max) {
    const n = this.varuint();
    if (n < BigInt(min) || n > BigInt(max)) fail("malformed proof");
    return this.bytes(Number(n));
  }
}

const varuint = (n) => {
  n = BigInt(n);
  const out = [];
  do { let c = Number(n & 0x7fn); n >>= 7n; if (n > 0n) c |= 0x80; out.push(c); } while (n > 0n);
  return Uint8Array.from(out);
};

async function apply(op, arg, msg) {
  if (msg.length > MAX_MSG) fail("malformed proof");
  let out;
  if (op === 0x08) out = await sha256(msg);
  else if (op === 0xf0) out = cat(msg, arg);
  else if (op === 0xf1) out = cat(arg, msg);
  else if (op === 0xf2) { if (!msg.length) fail("malformed proof"); out = msg.slice().reverse(); }
  else if (op === 0xf3) { if (!msg.length || msg.length > MAX_MSG / 2) fail("malformed proof"); out = new TextEncoder().encode(hex(msg)); }
  else fail(`unsupported operation 0x${op.toString(16).padStart(2, "0")}`);
  if (!out.length || out.length > MAX_MSG) fail("malformed proof");
  return out;
}

const validURI = (u) => u.length > 0 && u.length <= MAX_URI && /^[A-Za-z0-9._/:-]+$/.test(u);

// A timestamp tree: { msg, atts: [{ tag, payload, kind, height?, uri? }], ops: [{ op, arg, node }] }.
// parse(proof, msg): the whole of proof must be one timestamp starting from msg.
export async function parse(proof, msg) {
  if (proof.length > MAX_PROOF) fail("proof too large");
  const r = new Reader(proof), count = { atts: 0 };
  const node = await parseNode(r, msg, MAX_DEPTH, count);
  if (r.i !== proof.length) fail("malformed proof");
  return node;
}

async function parseNode(r, msg, depth, count) {
  if (depth === 0) fail("malformed proof");
  const node = { msg, atts: [], ops: [] };
  const item = async (tag) => {
    if (tag === 0x00) {
      const t = r.bytes(8), payload = r.varbytes(0, MAX_PAYLOAD);
      if (++count.atts > MAX_ATTS) fail("malformed proof");
      node.atts.push(await attestation(t.slice(), payload.slice(), msg));
      return;
    }
    const arg = tag === 0xf0 || tag === 0xf1 ? r.varbytes(1, MAX_MSG).slice() : null;
    const next = await apply(tag, arg, msg);
    node.ops.push({ op: tag, arg, node: await parseNode(r, next, depth - 1, count) });
  };
  let tag = r.byte();
  while (tag === 0xff) { await item(r.byte()); tag = r.byte(); }
  await item(tag);
  return node;
}

async function attestation(tag, payload, msg) {
  const a = { tag, payload, kind: "unknown" };
  const p = new Reader(payload);
  if (eq(tag, TAG_BITCOIN)) {
    const h = p.varuint();
    if (h > 0xffffffffn || p.i !== payload.length || msg.length !== 32) fail("malformed proof");
    a.kind = "bitcoin"; a.height = Number(h);
  } else if (eq(tag, TAG_PENDING)) {
    const u = new TextDecoder().decode(p.varbytes(0, MAX_URI));
    if (p.i !== payload.length || !validURI(u)) fail("malformed proof");
    a.kind = "pending"; a.uri = u;
  }
  return a;
}

// Every attestation in the tree, with the message it attests: [{ kind, height?, uri?, msg }].
export function attestations(node, out = []) {
  for (const a of node.atts) out.push({ ...a, msg: node.msg });
  for (const o of node.ops) attestations(o.node, out);
  return out;
}

// ---------- writing ----------

export function serialize(node) {
  const items = [
    ...node.atts.map((a) => cat(Uint8Array.of(0x00), a.tag, varuint(a.payload.length), a.payload)),
    ...node.ops.map((o) => cat(Uint8Array.of(o.op), o.arg ? cat(varuint(o.arg.length), o.arg) : new Uint8Array(0), serialize(o.node))),
  ];
  if (!items.length) fail("empty timestamp");
  return cat(...items.map((it, i) => (i < items.length - 1 ? cat(Uint8Array.of(0xff), it) : it)));
}

// merge(a, b): b's attestations and operations added to a (same message), in place.
export function merge(a, b) {
  if (!eq(a.msg, b.msg)) fail("can't merge timestamps of different messages");
  for (const x of b.atts) if (!a.atts.some((y) => eq(y.tag, x.tag) && eq(y.payload, x.payload))) a.atts.push(x);
  for (const o of b.ops) {
    const same = a.ops.find((p) => p.op === o.op && ((!p.arg && !o.arg) || (p.arg && o.arg && eq(p.arg, o.arg))));
    if (same) merge(same.node, o.node); else a.ops.push(o);
  }
  return a;
}

// mergeChecked(tree, at, extra): merge extra into the node at, but only if the result still
// parses within the limits (two answers within limits can exceed them together). Returns true if
// merged; on false the tree is unchanged.
export async function mergeChecked(tree, at, extra) {
  const before = toFile(tree);
  merge(at, extra);
  try { await parseFile(toFile(tree)); return true; }
  catch (e) {
    if (!(e instanceof OTSError)) throw e;
    const back = (await parseFile(before)).node;
    tree.atts = back.atts; tree.ops = back.ops;
    return false;
  }
}

// The tree's node whose message is msg, or null.
export function find(node, msg) {
  if (eq(node.msg, msg)) return node;
  for (const o of node.ops) { const f = find(o.node, msg); if (f) return f; }
  return null;
}

// A detached .ots file for a SHA-256 file digest (what `ots verify -f <file> <file>.ots` reads).
export const toFile = (node) => cat(HEADER_MAGIC, Uint8Array.of(0x01, 0x08), node.msg, serialize(node));

export async function parseFile(b) {
  if (b.length > MAX_PROOF + 100 || b.length < HEADER_MAGIC.length || !eq(b.subarray(0, HEADER_MAGIC.length), HEADER_MAGIC)) fail("not an OpenTimestamps proof");
  const r = new Reader(b, HEADER_MAGIC.length);
  if (r.byte() !== 1) fail("unsupported version");
  if (r.byte() !== 0x08) fail("only SHA-256 file digests are supported");
  const digest = r.bytes(32).slice();
  return { digest, node: await parse(b.subarray(r.i), digest) };
}

// ---------- calendars ----------

export const DEFAULT_CALENDARS = ["https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org"];
// Upgrades are asked only of https hosts on the OpenTimestamps client's own whitelist.
const CALENDAR_HOSTS = [".calendar.opentimestamps.org", ".calendar.eternitywall.com", ".calendar.catallaxy.com"];

export function allowedCalendar(uri) {
  let u;
  try { u = new URL(uri); } catch { return false; }
  if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash || u.port || uri.includes("@")) return false;
  return CALENDAR_HOSTS.some((h) => u.hostname.endsWith(h) && u.hostname.length > h.length);
}

async function get(fetchFn, url, init, cap) {
  const res = await fetchFn(url, { redirect: "error", signal: AbortSignal.timeout(20000), credentials: "omit", referrerPolicy: "no-referrer", ...init });
  const chunks = [];
  let total = 0;
  if (res.body) {
    const reader = res.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > cap) { await reader.cancel(); fail("answer too large"); }
      chunks.push(value);
    }
  }
  return { status: res.status, body: cat(...chunks) };
}

// submit(calendar, digest): the calendar's pending proof for the digest, as a tree.
export async function submit(calendar, digest, { fetch = globalThis.fetch } = {}) {
  if (!(digest instanceof Uint8Array) || digest.length !== 32) fail("digest must be 32 bytes");
  const { status, body } = await get(fetch, calendar.replace(/\/+$/, "") + "/digest",
    { method: "POST", body: digest, headers: { Accept: "application/vnd.opentimestamps.v1" } }, MAX_PROOF);
  if (status !== 200) fail(`${calendar} answered ${status}`);
  const node = await parse(body, digest);
  if (!attestations(node).some((a) => a.kind === "pending")) fail("the calendar's proof has no pending attestation");
  return node;
}

export class NotYet extends OTSError {}

// upgrade(pending): the Bitcoin part for a pending attestation { uri, msg }, as a tree from msg.
// Throws NotYet while the calendar hasn't put it in a block.
export async function upgrade(pending, { fetch = globalThis.fetch, allow = allowedCalendar } = {}) {
  if (pending.kind !== "pending" || !allow(pending.uri)) fail(`won't ask ${JSON.stringify(pending.uri)}`);
  const { status, body } = await get(fetch, pending.uri.replace(/\/+$/, "") + "/timestamp/" + hex(pending.msg),
    { headers: { Accept: "application/vnd.opentimestamps.v1" } }, MAX_PROOF);
  if (status === 404) throw new NotYet("ots: not in a Bitcoin block yet");
  if (status !== 200) fail(`${pending.uri} answered ${status}`);
  const node = await parse(body, pending.msg);
  if (!attestations(node).some((a) => a.kind === "bitcoin")) throw new NotYet("ots: not in a Bitcoin block yet");
  return node;
}

// ---------- Bitcoin headers ----------

// No proof of a PWX checkpoint can be in a block before 2025, so older heights are refused (a
// header claimed for an old height could get away with old, cheap difficulty).
export const MIN_HEIGHT = 880000;
const MAX_TARGET = 0xffffn << 208n;                 // difficulty 1
// Blocks from 2025 on ran at difficulty above 1e14. A header is accepted only with real proof of
// work behind it (difficulty 5e13 or more), so faking one costs about as much as mining a block.
const MIN_DIFFICULTY = 50000000000000n;

const le32 = (b, i) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;

// checkHeader(height, hash, raw): raw is 80 bytes that hash to the named block hash, meet their
// own target, and that target is hard enough. Returns { height, hash, raw, time (ms), merkleRoot }.
export async function checkHeader(height, hash, raw) {
  if (!Number.isSafeInteger(height) || height < MIN_HEIGHT) fail(`block heights below ${MIN_HEIGHT} aren't accepted`);
  if (!(raw instanceof Uint8Array) || raw.length !== 80) fail("a block header is 80 bytes");
  const h = (await sha256(await sha256(raw))).reverse();
  if (typeof hash !== "string" || hex(h) !== hash.toLowerCase()) fail("the header doesn't hash to its block hash");
  const bits = le32(raw, 72), exp = bits >>> 24, mant = bits & 0x007fffff;
  if (bits & 0x00800000 || mant === 0 || exp < 3 || exp > 32) fail("bad difficulty bits");
  const target = BigInt(mant) << BigInt(8 * (exp - 3));
  if (BigInt("0x" + hex(h)) > target) fail("the header doesn't meet its own proof of work");
  if (target > MAX_TARGET / MIN_DIFFICULTY) fail("the header's proof of work is too easy for a real block at that height");
  return { height, hash: hash.toLowerCase(), raw, time: le32(raw, 68) * 1000, merkleRoot: raw.slice(36, 68) };
}

// Esplora explorers (mempool.space, blockstream.info): the main-chain header at a height.
export function esplora(base, { fetch = globalThis.fetch, retryMs = 4000 } = {}) {
  const text = async (path) => {
    // Some explorers refuse Node's default user agent ("node") with 429; browsers ignore this.
    const init = { headers: { "User-Agent": "pwx (+https://pwx.altru.dev)" } };
    let { status, body } = await get(fetch, base + path, init, 1024);
    // Public explorers rate-limit bursts (HTTP 429): wait a few seconds and ask once more.
    if (status === 429) { await new Promise((r) => setTimeout(r, retryMs)); ({ status, body } = await get(fetch, base + path, init, 1024)); }
    if (status !== 200) fail(`${base} answered ${status}`);
    return new TextDecoder().decode(body).trim();
  };
  return async (height) => {
    const hash = await text(`/block-height/${height}`);
    if (!/^[0-9a-f]{64}$/.test(hash)) fail("unexpected block hash");
    const hx = await text(`/block/${hash}/header`);
    if (!/^[0-9a-f]{160}$/.test(hx)) fail("unexpected block header");
    return checkHeader(height, hash, unhex(hx));
  };
}

// quorum(sources, need): the header at least need sources gave. One dishonest, broken or
// rate-limited explorer can neither vouch alone nor, with need of three, block the answer.
export function quorum(sources, need) {
  return async (height) => {
    const votes = [];
    let last = null;
    for (const s of sources) {
      let h;
      try { h = await s(height); } catch (e) { last = e; continue; }
      const v = votes.find((x) => eq(x.h.raw, h.raw));
      if (v) v.n++; else votes.push({ h, n: 1 });
    }
    const win = votes.find((v) => v.n >= need);
    if (need >= 1 && win) return win.h;
    if (votes.length > 1) fail(`header sources disagree about block ${height}`);
    fail(`block ${height}: only ${votes[0]?.n ?? 0} of ${need} needed header sources answered${last ? ` (${last.message})` : ""}`);
  };
}

export const defaultHeaders = (opts) => quorum(["https://mempool.space/api", "https://blockstream.info/api", "https://mempool.emzy.de/api"].map((b) => esplora(b, opts)), 2);

// confirm(node, headerFor): the earliest Bitcoin block whose merkle root the proof reaches.
// At most MAX_CONFIRM distinct heights are looked up (lowest first). If none confirms, it throws
// ProofError when every attestation is wrong in itself (too low, or the path misses the block's
// merkle root), else OTSError naming every reason (an explorer may only have been down).
const MAX_CONFIRM = 4;
export async function confirm(node, headerFor) {
  const byHeight = new Map();
  for (const a of attestations(node)) if (a.kind === "bitcoin") (byHeight.get(a.height) ?? byHeight.set(a.height, []).get(a.height)).push(a.msg);
  if (!byHeight.size) throw new ProofError("ots: no Bitcoin attestation");
  const reasons = [];
  let proofFaults = 0, tried = 0;
  for (const height of [...byHeight.keys()].sort((x, y) => x - y)) {
    if (height < MIN_HEIGHT) { reasons.push(`block ${height} is below ${MIN_HEIGHT}`); proofFaults++; continue; }
    if (tried++ >= MAX_CONFIRM) { reasons.push(`block ${height} not checked (limit ${MAX_CONFIRM})`); continue; }
    let h;
    try { h = await headerFor(height); } catch (e) { reasons.push(e.message.replace(/^ots: /, "")); continue; }
    if (byHeight.get(height).some((m) => eq(h.merkleRoot, m))) return h;
    reasons.push(`the proof doesn't reach block ${height}'s merkle root`); proofFaults++;
  }
  throw new (proofFaults === byHeight.size ? ProofError : OTSError)("ots: " + reasons.join("; "));
}
