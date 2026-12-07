// The vendored noble files (what lib/pqx/provider.mjs calls) against official vectors: NIST ACVP
// (ML-DSA-65, SLH-DSA-SHA2-128s; pure mode) and C2SP Wycheproof (ML-DSA-65), extracted by
// tools/pqx-kat-extract.py. Plus: noble re-derives every deterministic signature in PWX's own
// primitive vectors byte for byte (made with OpenSSL), so two implementations agree on them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { ml_dsa65 } from "../lib/vendor/noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "../lib/vendor/noble/post-quantum/slh-dsa.js";

const load = (f) => JSON.parse(gunzipSync(readFileSync(new URL(`./vectors/pqx/kat/${f}`, import.meta.url))).toString("utf8"));
const H = (h) => Uint8Array.from(Buffer.from(h ?? "", "hex"));
const hex = (u) => Buffer.from(u).toString("hex");
const verdict = (f) => { try { return f() === true; } catch { return false; } };

for (const [file, alg, keygen] of [
  ["acvp-ml-dsa-65.json.gz", ml_dsa65, (t) => ml_dsa65.keygen(H(t.seed))],
  ["acvp-slh-dsa-sha2-128s.json.gz", slh_dsa_sha2_128s, (t) => slh_dsa_sha2_128s.keygen(new Uint8Array([...H(t.skSeed), ...H(t.skPrf), ...H(t.pkSeed)]))],
]) {
  test(`pqx kat: NIST ACVP ${file.slice(5, -8)} keyGen, sigGen (deterministic and hedged), sigVer`, () => {
    const K = load(file);
    let n = 0;
    for (const g of K.keyGen) for (const t of g.tests) {
      const k = keygen(t);
      assert.equal(hex(k.publicKey), t.pk.toLowerCase(), `keyGen #${t.tcId}`);
      assert.equal(hex(k.secretKey), t.sk.toLowerCase(), `keyGen #${t.tcId}`); n++;
    }
    for (const g of K.sigGen) for (const t of g.tests) {
      const rnd = g.deterministic ? false : H(t.rnd ?? t.additionalRandomness);
      assert.equal(hex(alg.sign(H(t.message), H(t.sk), { context: H(t.context), extraEntropy: rnd })), t.signature.toLowerCase(), `sigGen #${t.tcId}`); n++;
    }
    for (const g of K.sigVer) for (const t of g.tests) {
      assert.equal(verdict(() => alg.verify(H(t.signature), H(t.message), H(t.pk), { context: H(t.context) })), t.testPassed, `sigVer #${t.tcId} ${t.reason ?? ""}`); n++;
    }
    assert.ok(n > 30, `ran ${n} cases`);
  });
}

test("pqx kat: C2SP Wycheproof ML-DSA-65 verify (210) and sign from seed and expanded key", () => {
  const W = load("wycheproof-ml-dsa-65.json.gz");
  let n = 0;
  for (const g of W.verify.testGroups) for (const t of g.tests) {
    const opts = t.ctx !== undefined ? { context: H(t.ctx) } : {};
    assert.equal(verdict(() => ml_dsa65.verify(H(t.sig), H(t.msg), H(g.publicKey), opts)), t.result === "valid", `verify #${t.tcId} ${t.comment}`); n++;
  }
  for (const [part, getSk] of [["signSeed", (g) => ml_dsa65.keygen(H(g.privateSeed)).secretKey], ["signNoSeed", (g) => H(g.privateKey)]]) {
    for (const g of W[part].testGroups) {
      let sk = null; try { sk = getSk(g); } catch {}
      for (const t of g.tests) {
        let sig = null;
        try {
          const rnd = t.rnd !== undefined ? H(t.rnd) : false;
          sig = t.mu !== undefined && t.msg === undefined
            ? ml_dsa65.internal.sign(H(t.mu), sk, { externalMu: true, extraEntropy: rnd })
            : ml_dsa65.sign(H(t.msg), sk, { ...(t.ctx !== undefined ? { context: H(t.ctx) } : {}), extraEntropy: rnd });
        } catch {}
        if (t.result === "valid") assert.equal(sig && hex(sig), t.sig.toLowerCase(), `${part} #${t.tcId} ${t.comment}`);
        else assert.equal(sig, null, `${part} #${t.tcId} must be refused: ${t.comment}`);
        n++;
      }
    }
  }
  assert.ok(n > 390, `ran ${n} cases`);
});

test("pqx kat: noble re-derives every deterministic signature in PWX's own vectors (made with OpenSSL)", () => {
  const V = JSON.parse(readFileSync(new URL("./vectors/pqx/primitives.json", import.meta.url), "utf8"));
  const te = new TextEncoder();
  const ml = ml_dsa65.keygen(H(V.keys["ml-dsa-65"].seed.hex));
  const slh = slh_dsa_sha2_128s.keygen(H(V.keys["slh-dsa-sha2-128s"].seed.hex));
  assert.equal(hex(ml.publicKey), V.keys["ml-dsa-65"].publicKeyHex);
  assert.equal(hex(slh.publicKey), V.keys["slh-dsa-sha2-128s"].publicKeyHex);
  for (const s of V.statements) {
    const m = H(s.canonicalHex), context = te.encode(s.domain);
    assert.equal(hex(ml_dsa65.sign(m, ml.secretKey, { context, extraEntropy: false })), s.signatures["ml-dsa-65"], `${s.domain} ML-DSA-65`);
    assert.equal(hex(slh_dsa_sha2_128s.sign(m, slh.secretKey, { context, extraEntropy: false })), s.signatures["slh-dsa-sha2-128s"], `${s.domain} SLH-DSA`);
  }
});
