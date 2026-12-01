// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// RFC 3161 time stamps (lib/pwx-tsa.mjs): a real FreeTSA token, every single-bit change to it,
// and a fake authority misbehaving in each way the client must refuse.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as A from "../lib/pwx-asn1.mjs";
import * as TSA from "../lib/pwx-tsa.mjs";
import * as F from "./fake-tsa.mjs";

const dir = new URL("./data/freetsa/", import.meta.url);
const file = (n) => new Uint8Array(readFileSync(new URL(n, dir)));
const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const refused = (p, re) => assert.rejects(p, (e) => e instanceof TSA.TSAError && (!re || re.test(e.message)) || assert.fail(`wrong error: ${e.message}`));

// The real FreeTSA exchange from Lullwire Band (fetched on the VPS on 2026-11-30, checked by openssl).
const SUM = sha256(file("data.txt"));
const RESP = file("resp.tsr");
const NONCE = (() => { const s = new A.Seq(A.readAll(file("req.tsq"))); s.next(A.T.INT); s.next(A.T.SEQ); return A.int(s.next(A.T.INT)); })();

test("the pinned FreeTSA root is the one freetsa.org publishes", () => {
  const roots = TSA.freeTSARoots();
  assert.equal(roots.length, 1);
  assert.equal(createHash("sha256").update(roots[0]).digest("hex"), TSA.FREETSA_ROOT_DER_SHA256);
  assert.equal(createHash("sha256").update(TSA.FREETSA_ROOT_PEM + "\n").digest("hex"), "2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438");
});

test("a real FreeTSA response verifies: time, nonce, serial", async () => {
  const s = await TSA.parseResponse(RESP, SUM, NONCE);
  assert.equal(new Date(s.time).toISOString(), "2026-11-30T22:04:54.000Z");
  assert.equal(s.serial, 0x0ae58e21n);
  const again = await TSA.verifyToken(s.token, SUM);
  assert.equal(again.time, s.time);
});

test("the real token is refused for another hash, another nonce, or an unknown root", async () => {
  const s = await TSA.parseResponse(RESP, SUM, NONCE);
  const other = SUM.slice(); other[0] ^= 1;
  await refused(TSA.verifyToken(s.token, other), /different hash/);
  await refused(TSA.parseResponse(RESP, SUM, NONCE + 1n), /nonce/);
  await refused(TSA.verifyToken(s.token, SUM, [F.authority().root]), /pinned root/);
});

test("every single-bit change to the real token is refused (outside the spare root copy it carries)", async () => {
  const tok = (await TSA.parseResponse(RESP, SUM, NONCE)).token;
  const root = TSA.freeTSARoots()[0];
  const at = Buffer.from(tok).indexOf(Buffer.from(root));
  assert.ok(at > 0, "the token carries a copy of the root");
  let passed = [];
  for (let i = 0; i < tok.length; i++) {
    if (i >= at && i < at + root.length) continue;     // the copy isn't trusted: the pinned root is
    for (let b = 0; b < 8; b++) {
      const t = tok.slice(); t[i] ^= 1 << b;
      try { await TSA.verifyToken(t, SUM); passed.push(`${i}:${b}`); } catch (e) { if (!(e instanceof TSA.TSAError)) throw e; }
    }
  }
  assert.deepEqual(passed, []);
});

test("requests: SHA-256 only, fresh 64-bit nonce, certReq set, readable by DER rules", () => {
  assert.throws(() => TSA.request(new Uint8Array(20)), TSA.TSAError);
  const a = TSA.request(SUM), b = TSA.request(SUM);
  assert.notEqual(a.nonce, b.nonce);
  const s = new A.Seq(A.readAll(a.der));
  assert.equal(A.int(s.next(A.T.INT)), 1n);
  const mi = new A.Seq(s.next(A.T.SEQ));
  assert.equal(A.algId(mi.next(A.T.SEQ)).oid, "2.16.840.1.101.3.4.2.1");
  assert.deepEqual(A.octets(mi.next(A.T.OCTETS)), SUM);
  const n = A.int(s.next(A.T.INT));
  assert.ok(n === a.nonce && n > 0n && n < 1n << 64n);
  assert.equal(A.bool(s.next(A.T.BOOL)), true);
  s.done();
});

test("fake authority: well-formed tokens verify (EC, RSA, intermediate, signing-certificate v1)", async () => {
  const now = Date.now();
  for (const o of [{}, { tsaKind: "rsa" }, { inter: true }]) {
    const auth = F.authority({ now, ...o });
    const s = await TSA.parseResponse(F.response(F.token(auth, SUM, { nonce: 42n })), SUM, 42n, [auth.root]);
    assert.equal(s.time, Math.floor(now / 1000) * 1000);
  }
  const auth = F.authority({ now });
  await TSA.verifyToken(F.token(auth, SUM, { certAttrV1: true }), SUM, [auth.root]);
  await TSA.verifyToken(F.token(auth, SUM, { extraCertsFirst: true }), SUM, [auth.root]);
});

test("fake authority: each misbehaviour is refused", async () => {
  const now = Date.now();
  const auth = F.authority({ now });
  const roots = [auth.root];
  const bad = async (why, tok, re, r = roots) => {
    await assert.rejects(TSA.verifyToken(tok, SUM, r), (e) => (e instanceof TSA.TSAError && (!re || re.test(e.message))) || assert.fail(`${why}: ${e.message}`), why);
  };
  const other = SUM.slice(); other[5] ^= 0x10;
  await bad("another hash", F.token(auth, SUM, { sum2: other }), /different hash/);
  await bad("SHA-512 imprint", F.token(auth, SUM, { imprintAlg: F.OID.sha512 }), /different hash/);
  await bad("bad signature", F.token(auth, SUM, { badSig: true }), /signature/);
  await bad("signed data version 1", F.token(auth, SUM, { sdVersion: 1 }), /time stamp/);
  await bad("signer version 3", F.token(auth, SUM, { siVersion: 3 }), /signer identifier/);
  await bad("TSTInfo version 2", F.token(auth, SUM, { tstVersion: 2 }));
  await bad("two signers", F.token(auth, SUM, { twoSigners: true }), /exactly one signer/);
  await bad("no certificates", F.token(auth, SUM, { noCerts: true }), /signer's certificate/);
  await bad("duplicate attribute", F.token(auth, SUM, { dupAttr: true }), /twice/);
  await bad("no signing-certificate attribute", F.token(auth, SUM, { noCertAttr: true }), /missing/);
  await bad("signing-certificate names the root", F.token(auth, SUM, { wrongCertHash: true }), /another certificate/);
  await bad("message digest mismatch", F.token(auth, SUM, { wrongDigest: true }), /digest/);
  await bad("wrong content type", F.token(auth, SUM, { wrongType: true }), /content type/);
  await bad("primitive [0] signed attributes", F.token(auth, SUM, { primitiveAttrs: true }));
  await bad("primitive [0] certificates", F.token(auth, SUM, { primitiveCerts: true }));
  await bad("digest list differs from the signer's", F.token(auth, SUM, { digestOid: F.OID.sha512 }), /digest algorithms/);
  await bad("unknown root", F.token(auth, SUM), /pinned root/, [F.authority().root]);
  await bad("trailing byte", A.concat([F.token(auth, SUM), new Uint8Array([0])]), /malformed/);
  await bad("unsigned attributes", F.token(auth, SUM, { unsignedAttrs: true }), /unsigned attributes/);
  await bad("empty CRLs", F.token(auth, SUM, { crls: true }), /CRLs/);
  await bad("the signer's certificate twice", F.token(auth, SUM, { dupCert: true }), /twice/);
  await bad("ECDSA with NULL parameters", F.token(auth, SUM, { ecdsaNull: true }), /parameters/);
  const rsa = F.authority({ now, tsaKind: "rsa" });
  await bad("RSA without NULL parameters", F.token(rsa, SUM, { rsaNoParams: true }), /parameters/, [rsa.root]);
  await bad("stamp before the certificate", F.token(auth, SUM, { time: now - 40 * F.DAY }), /valid at the stamp's time/);
  await bad("stamp after the certificate", F.token(auth, SUM, { time: now + 40 * F.DAY }), /valid at the stamp's time/);

  for (const [why, o, re] of [
    ["EKU not critical", { eku: "ts-noncrit" }, /extended key usage/],
    ["no EKU", { eku: "none" }, /extended key usage/],
    ["EKU with code signing too", { eku: "two" }, /extended key usage/],
    ["code-signing certificate", { eku: "code" }, /extended key usage/],
    ["key usage without signatures", { ku: [2] }, /signatures/],
    ["intermediate that isn't a CA", { inter: true, interCA: false }, /pinned root/],
  ]) {
    const a = F.authority({ now, ...o });
    await bad(why, F.token(a, SUM), re, [a.root]);
  }
  // An expired authority still verifies for stamps made while it was valid.
  const old = F.authority({ now, tsaFrom: now - 400 * F.DAY, tsaTo: now - 300 * F.DAY });
  await TSA.verifyToken(F.token(old, SUM, { time: now - 350 * F.DAY }), SUM, [old.root]);
});

test("size limits: big tokens and huge integers are refused quickly", async () => {
  const t0 = Date.now();
  await refused(TSA.verifyToken(new Uint8Array(TSA.MAX_TOKEN + 1), SUM), /too large/);
  const big = A.enc(A.T.INT, new Uint8Array(400000).fill(0x11));
  assert.throws(() => A.int(A.readAll(big)), /too large/);
  assert.throws(() => A.smallInt(A.readAll(big)), /out of range/);
  assert.throws(() => A.oid(A.readAll(A.enc(A.T.OID, new Uint8Array(100000).fill(0x81).map((v, i, a) => (i === a.length - 1 ? 1 : v))))), A.DerError);
  assert.ok(Date.now() - t0 < 1000);
});

test("re-encodings of the real token keep its signed TSTInfo", async () => {
  const s = await TSA.parseResponse(RESP, SUM, NONCE);
  const again = await TSA.verifyToken(s.token, SUM);
  assert.deepEqual(again.tstInfo, s.tstInfo);
  assert.equal(A.readAll(s.tstInfo).tag, A.T.SEQ);
});

test("responses: refused status, missing token, garbage", async () => {
  const auth = F.authority();
  await refused(TSA.parseResponse(F.response(null, 2), SUM, 1n, [auth.root]), /refused \(status 2\)/);
  await refused(TSA.parseResponse(F.response(null, 0), SUM, 1n, [auth.root]), /no token/);
  await refused(TSA.parseResponse(new Uint8Array([0x30, 0x80, 0, 0]), SUM, 1n, [auth.root]), /unreadable/);
  await refused(TSA.parseResponse(F.response(F.token(auth, SUM, { nonce: 5n }), 0), SUM, 6n, [auth.root]), /nonce/);
  await refused(TSA.parseResponse(F.response(F.token(auth, SUM), 0), SUM, 6n, [auth.root]), /nonce/);
});

test("stamp(): POST without redirects, size cap, status checks", async () => {
  const auth = F.authority();
  let seen;
  const fake = (build) => async (url, init) => {
    seen = init;
    const { der } = { der: init.body };
    const s = new A.Seq(A.readAll(der)); s.next(A.T.INT); s.next(A.T.SEQ); const nonce = A.int(s.next(A.T.INT));
    return build(nonce);
  };
  const ok = await TSA.stamp(SUM, { roots: [auth.root], fetch: fake((n) => new Response(F.response(F.token(auth, SUM, { nonce: n })))) });
  assert.ok(ok.time > 0);
  assert.equal(seen.method, "POST");
  assert.equal(seen.redirect, "error");
  assert.equal(seen.headers["Content-Type"], "application/timestamp-query");
  await refused(TSA.stamp(SUM, { roots: [auth.root], fetch: fake(() => new Response("no", { status: 503 })) }), /503/);
  await refused(TSA.stamp(SUM, { roots: [auth.root], fetch: fake(() => new Response(new Uint8Array(70000))) }), /too large/);
  await refused(TSA.stamp(SUM, { roots: [auth.root], fetch: fake(() => new Response(F.response(F.token(auth, SUM, { nonce: 1n })))) }), /nonce/);
});

test("DER reader: one encoding only", () => {
  const bad = (bytes) => assert.throws(() => A.readAll(new Uint8Array(bytes)), A.DerError);
  bad([0x30, 0x80, 0x00, 0x00]);                 // indefinite length
  bad([0x04, 0x81, 0x01, 0x00]);                 // long form for a short length
  bad([0x04, 0x82, 0x00, 0x01, 0x00]);           // leading zero in the length
  bad([0x1f, 0x22, 0x00]);                       // high tag number
  bad([0x04, 0x02, 0x00]);                       // truncated
  assert.throws(() => A.int(A.readAll(new Uint8Array([0x02, 0x02, 0x00, 0x01]))), A.DerError);
  assert.throws(() => A.int(A.readAll(new Uint8Array([0x02, 0x02, 0xff, 0x80]))), A.DerError);
  assert.throws(() => A.bool(A.readAll(new Uint8Array([0x01, 0x01, 0x01]))), A.DerError);
  assert.throws(() => A.oid(A.readAll(new Uint8Array([0x06, 0x02, 0x80, 0x01]))), A.DerError);
  const gt = (s) => A.time(A.readAll(new Uint8Array([0x18, s.length, ...[...s].map((c) => c.charCodeAt(0))])));
  assert.equal(gt("20261130220454Z"), Date.UTC(2026, 10, 30, 22, 4, 54));
  assert.equal(gt("20261130220454.5Z"), Date.UTC(2026, 10, 30, 22, 4, 54, 500));
  assert.throws(() => gt("20261130220454.50Z"), A.DerError);   // trailing zero in the fraction
  assert.throws(() => gt("20261130220454+0100"), A.DerError);
  assert.throws(() => gt("20260231000000Z"), A.DerError);     // 31 February
  for (const v of [0n, 1n, 127n, 128n, -1n, -128n, -129n, 1n << 64n]) assert.equal(A.int(A.readAll(A.encInt(v))), v);
  assert.equal(A.oid(A.readAll(A.encOid("1.2.840.113549.1.9.16.1.4"))), "1.2.840.113549.1.9.16.1.4");
});
