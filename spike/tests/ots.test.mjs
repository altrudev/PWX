// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// OpenTimestamps (lib/pwx-ots.mjs): the OpenTimestamps client's example proofs, a 2025 proof that
// reaches Bitcoin block 912,095, every bit flip of it, header checks, and the calendar client.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as O from "../lib/pwx-ots.mjs";

const td = (n) => new Uint8Array(readFileSync(new URL(`./data/ots/${n}`, import.meta.url)));
const sha = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const BLOCK = "000000000000000000007f0753c6209263c7072e51b725e89e75a0c708b90345";
const header = () => O.checkHeader(912095, BLOCK, O.unhex(new TextDecoder().decode(td("block-912095.hex")).trim()));
const fixed = (map) => async (h) => { if (map[h]) return map[h]; throw new Error("unknown block"); };
const PENDING = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e], BITCOIN = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
// A calendar-style proof: append suffix, sha256, then an attestation.
const proofBytes = (suffix, tag, payload) => Uint8Array.from([0xf0, suffix.length, ...suffix, 0x08, 0x00, ...tag, payload.length, ...payload]);
const uriPayload = (u) => [u.length, ...new TextEncoder().encode(u)];

test("the OpenTimestamps client's example proofs parse, and write back byte for byte", async () => {
  for (const [name, want] of Object.entries({ "incomplete.txt": "pending", "two-calendars.txt": "pending pending", "merkle2.txt": "pending pending", "unknown-notary.txt": "unknown", "gdp2q25-2nd.pdf": null })) {
    const file = td(name + ".ots");
    const { digest, node } = await O.parseFile(file);
    if (want) {
      assert.deepEqual(digest, sha(td(name)), name);
      const atts = O.attestations(node);
      assert.equal(atts.map((a) => a.kind).join(" "), want, name);
      for (const a of atts) if (a.kind === "pending") assert.ok(O.allowedCalendar(a.uri), a.uri);
    }
    assert.deepEqual(O.toFile(node), file, `${name} round trip`);
  }
  // 2015 proofs go through RIPEMD-160, which this code refuses.
  await assert.rejects(O.parseFile(td("hello-world.txt.ots")), /0x03/);
});

test("a 2025 proof reaches block 912,095's merkle root", async () => {
  const { node } = await O.parseFile(td("gdp2q25-2nd.pdf.ots"));
  const h = await O.confirm(node, fixed({ 912095: await header() }));
  assert.equal(h.height, 912095);
  assert.equal(new Date(h.time).getUTCFullYear(), 2025);
});

test("every single-bit change to that proof fails to reach the block", async () => {
  const proof = td("gdp2q25-2nd.pdf.ots"), src = fixed({ 912095: await header() });
  const passed = [];
  for (let i = O.HEADER_MAGIC.length; i < proof.length; i++) {
    for (let b = 0; b < 8; b++) {
      const p = proof.slice(); p[i] ^= 1 << b;
      let node;
      try { ({ node } = await O.parseFile(p)); } catch { continue; }
      try { await O.confirm(node, src); passed.push(`${i}:${b}`); } catch { /* refused */ }
    }
  }
  assert.deepEqual(passed, []);
});

test("headers: hash, proof of work, the difficulty floor, old heights", async () => {
  const h = await header();
  await assert.rejects(O.checkHeader(912095, BLOCK.replace("45", "46"), h.raw), /hash/);
  for (let i = 0; i < 80; i++) { const r = h.raw.slice(); r[i] ^= 1; await assert.rejects(O.checkHeader(912095, BLOCK, r)); }
  await assert.rejects(O.checkHeader(100000, BLOCK, h.raw), /heights below/);
  // A header someone made with easy proof of work, claiming a recent block.
  const fake = new Uint8Array(80); fake.set(h.merkleRoot, 36); fake.set([0xff, 0xff, 0x7f, 0x20], 72);
  let hash;
  for (let nonce = 0; ; nonce++) {
    fake.set([nonce & 0xff, (nonce >> 8) & 0xff, 0, 0], 76);
    const d = sha(sha(fake));
    if (d[31] < 0x7f) { hash = O.hex(d.reverse()); break; }
  }
  await assert.rejects(O.checkHeader(912095, hash, fake), /too easy/);
});

test("quorum: two agreeing explorers needed, none disagreeing", async () => {
  const h = await header(), other = { ...h, raw: h.raw.slice() }; other.raw[0] ^= 1;
  const ok = fixed({ 912095: h }), down = fixed({}), liar = fixed({ 912095: other });
  assert.equal((await O.quorum([ok, down, ok], 2)(912095)).height, 912095);
  await assert.rejects(O.quorum([ok, down, down], 2)(912095), /only 1 of 2/);
  // One liar among three can't block two honest explorers, wherever it answers.
  assert.equal((await O.quorum([ok, liar, ok], 2)(912095)).height, 912095);
  assert.equal((await O.quorum([liar, ok, ok], 2)(912095)).height, 912095);
  await assert.rejects(O.quorum([ok, liar, down], 2)(912095), /disagree/);
});

test("confirm: wrong proofs are ProofErrors, unreachable explorers aren't", async () => {
  const h = await header();
  const bitcoin = (height, msg) => ({ msg, atts: [{ tag: Uint8Array.from(BITCOIN), payload: new Uint8Array(0), kind: "bitcoin", height }], ops: [] });
  const wrongRoot = new Uint8Array(32).fill(7);
  await assert.rejects(O.confirm(bitcoin(5, wrongRoot), fixed({})), O.ProofError);                 // too low a block
  await assert.rejects(O.confirm(bitcoin(912095, wrongRoot), fixed({ 912095: h })), O.ProofError);  // misses the merkle root
  const down = O.confirm(bitcoin(912095, h.merkleRoot), fixed({}));
  await assert.rejects(down, (e) => e instanceof O.OTSError && !(e instanceof O.ProofError) && /unknown block/.test(e.message));
  assert.equal((await O.confirm(bitcoin(912095, h.merkleRoot), fixed({ 912095: h }))).height, 912095);
  // Many attestations: at most 4 distinct heights are looked up.
  const many = { msg: wrongRoot, atts: Array.from({ length: 20 }, (_, i) => ({ tag: Uint8Array.from(BITCOIN), payload: new Uint8Array(0), kind: "bitcoin", height: 900000 + i })), ops: [] };
  let asked = 0;
  await assert.rejects(O.confirm(many, async () => { asked++; throw new Error("down"); }));
  assert.equal(asked, 4);
});

test("mergeChecked: two answers that are fine alone but too big together aren't merged", async () => {
  const d = sha(new TextEncoder().encode("y"));
  const many = (k) => Uint8Array.from([...Array.from({ length: 40 }, (_, i) => [0xff, 0x00, ...PENDING, 3, 2, 0x61 + k, 0x61 + i % 26]).flat().slice(0), 0x00, ...PENDING, 3, 2, 0x7a, 0x7a]);
  const a = await O.parse(many(0), d), b = await O.parse(many(1), d);
  const before = O.toFile(a);
  assert.equal(await O.mergeChecked(a, a, b), false);
  assert.deepEqual(O.toFile(a), before);
  const small = await O.parse(proofBytes([1], PENDING, uriPayload("https://alice.btc.calendar.opentimestamps.org")), d);
  assert.equal(await O.mergeChecked(a, a, small), true);
});

test("esplora: block hash, then header, checked", async () => {
  const h = await header();
  const fetch = async (url) => {
    const p = new URL(url).pathname;
    if (p === "/api/block-height/912095") return new Response(BLOCK);
    if (p === `/api/block/${BLOCK}/header`) return new Response(O.hex(h.raw));
    if (p === "/api/block-height/912096") return new Response("x".repeat(2000));
    return new Response("not found", { status: 404 });
  };
  const src = O.esplora("https://x.example/api", { fetch, retryMs: 1 });
  assert.deepEqual((await src(912095)).raw, h.raw);
  await assert.rejects(src(912097), /404/);
  await assert.rejects(src(912096), /too large/);
  // One 429 (rate limit) is retried; two are an answer.
  let calls = 0;
  const limited = O.esplora("https://x.example/api", { retryMs: 1, fetch: async (u, init) => (++calls === 1 ? new Response("", { status: 429 }) : fetch(u, init)) });
  assert.equal((await limited(912095)).height, 912095);
  await assert.rejects(O.esplora("https://x.example/api", { retryMs: 1, fetch: async () => new Response("", { status: 429 }) })(912095), /429/);
});

test("proofs: malformed, weak hashes, too deep, trailing data are refused", async () => {
  const d = sha(new TextEncoder().encode("x"));
  const good = proofBytes([1, 2, 3], PENDING, uriPayload("https://alice.btc.calendar.opentimestamps.org"));
  assert.equal(O.attestations(await O.parse(good, d))[0].kind, "pending");
  const cases = {
    "trailing data": Uint8Array.from([...good, 0]),
    "sha1 op": Uint8Array.from([0x02, ...good.slice(5)]),
    "keccak op": Uint8Array.from([0x67, ...good.slice(5)]),
    "long varuint": Uint8Array.from([0xf0, 0x83, 0x00, 1, 2, 3, 0x08, 0x00]),
    "bad uri": proofBytes([1], PENDING, uriPayload("ht?p:")),
    "empty append": Uint8Array.from([0xf0, 0x00, 0x08]),
    "cut short": good.slice(0, good.length - 3),
    "bitcoin on non-32": Uint8Array.from([0xf0, 0x01, 0x01, 0x00, ...BITCOIN, 0x01, 0x05]),
    "too deep": Uint8Array.from([...new Array(300).fill(0x08), ...good.slice(5)]),
    "empty": new Uint8Array(0),
  };
  for (const [name, p] of Object.entries(cases)) await assert.rejects(O.parse(p, d), O.OTSError, name);
});

test("calendars: only https hosts on the OpenTimestamps whitelist", () => {
  for (const [u, want] of Object.entries({
    "https://alice.btc.calendar.opentimestamps.org": true, "https://finney.calendar.eternitywall.com": true,
    "https://btc.calendar.catallaxy.com": true, "http://alice.btc.calendar.opentimestamps.org": false,
    "https://calendar.opentimestamps.org.evil.com": false, "https://evil.com/.calendar.opentimestamps.org": false,
    "https://x.calendar.opentimestamps.org:8443": false, "https://u@x.calendar.opentimestamps.org": false,
    "https://.calendar.opentimestamps.org": false, "https://169.254.169.254": false,
    "https://a.pool.opentimestamps.org": false,
  })) assert.equal(O.allowedCalendar(u), want, u);
});

test("calendar client: submit, not yet, upgrade, merge into one proof", async () => {
  const d = sha(new TextEncoder().encode("checkpoint"));
  const cal = "https://alice.btc.calendar.opentimestamps.org";
  const commitment = sha(Uint8Array.from([...d, 9, 9]));
  let inBlock = false, accept;
  const fetch = async (url, init) => {
    const p = new URL(url).pathname;
    accept = init.headers?.Accept;
    if (init.method === "POST" && p === "/digest") return new Response(proofBytes([9, 9], PENDING, uriPayload(cal)));
    if (p === `/timestamp/${O.hex(commitment)}`) {
      if (!inBlock) return new Response("", { status: 404 });
      return new Response(Uint8Array.from([0x08, 0x00, ...BITCOIN, 0x03, 0xdf, 0xd5, 0x37]));   // sha256, then block 912,095
    }
    return new Response("", { status: 404 });
  };
  const node = await O.submit("https://a.pool.opentimestamps.org", d, { fetch });
  assert.equal(accept, "application/vnd.opentimestamps.v1");
  const [pending] = O.attestations(node);
  assert.equal(pending.uri, cal);
  await assert.rejects(O.upgrade(pending, { fetch }), O.NotYet);
  inBlock = true;
  const up = await O.upgrade(pending, { fetch });
  O.merge(O.find(node, pending.msg), up);
  const kinds = O.attestations(node).map((a) => `${a.kind}${a.height ?? ""}`).sort();
  assert.deepEqual(kinds, ["bitcoin912095", "pending"]);
  // The merged tree survives a round trip through the standard file format.
  const back = await O.parseFile(O.toFile(node));
  assert.deepEqual(O.toFile(back.node), O.toFile(node));
  // Off the whitelist: not asked.
  await assert.rejects(O.upgrade({ ...pending, uri: "https://evil.example" }, { fetch }), /won't ask/);
  // A calendar answer without a pending attestation, or garbage: refused.
  await assert.rejects(O.submit(cal, d, { fetch: async () => new Response(Uint8Array.from([0x08, 0x00, ...BITCOIN, 0x01, 0x05])) }), /no pending/);
  await assert.rejects(O.submit(cal, d, { fetch: async () => new Response("<html>") }), O.OTSError);
  await assert.rejects(O.submit(cal, d, { fetch: async () => new Response("", { status: 500 }) }), /500/);
});
