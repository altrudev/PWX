// Module worker for tests/pqx-browser.html: the provider must work without a page (as in the loader's worker).
import * as P from "/lib/pqx/provider.mjs";
const H = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
self.onmessage = async ({ data: V }) => {
  let ok = 0, bad = 0;
  for (const s of V.statements) for (const [alg, sig] of Object.entries(s.signatures))
    (await P.verify({ alg, publicKey: H(V.keys[alg].publicKeyHex), signature: H(sig), domain: s.domain, message: H(s.canonicalHex) }).catch(() => false)) === true ? ok++ : bad++;
  const seed = crypto.getRandomValues(new Uint8Array(32)), msg = new TextEncoder().encode("{}");
  const r = await P.sign({ alg: "ml-dsa-65", key: seed, domain: V.statements[0].domain, message: msg });
  (await P.verify({ alg: "ml-dsa-65", publicKey: r.publicKey, signature: r.signature, domain: V.statements[0].domain, message: msg })) === true ? ok++ : bad++;
  self.postMessage({ ok, bad });
};
