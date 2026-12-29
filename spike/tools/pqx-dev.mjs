// PQX-03 slice 3c test fixtures: the spike's development hybrid publisher and its key events, shared
// by tools/build-packages.mjs (packages bound to these events) and tests/make_status.mjs (status lists
// that log them), so both agree on every event's head. Keys live with the other dev keys
// (~/.config/pwx-dev, or $PWX_KEYS), never in a served folder, and are made on first use.
//   pqx-dev/            ed25519.jwk + ml-dsa-65.seed: a new publisher's everyday pair (genesis)
//   pqx-dev-recovery/   slh-dsa-sha2-128s.seed: its recovery key
//   the v0 dev key (dev-key.json) + pqx-dev's ML-DSA-65 key: the pair the v0 dev publisher upgrades to
//     (its Ed25519 key stays the same, so a Standard app's origin pinned to it can move to v1, D17)
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { KEYS, DEV, logKey, witnessKey } from "../log/devlog.mjs";
import { Log, Witness, receipt, addCosigs } from "../log/log.mjs";
import { signKeyEvent, RECOVERY_ALG } from "../lib/pqx/lineage.mjs";
import { keyIdV1 } from "../lib/pqx/registry.mjs";
import { publicKeyFromSeed } from "../lib/pqx/provider.mjs";

const hex = (u) => Buffer.from(u).toString("hex"), unhex = (h) => new Uint8Array(Buffer.from(h.trim(), "hex"));
const b64 = (u) => Buffer.from(u).toString("base64");
function seedFile(path, n) {
  if (!existsSync(path)) writeFileSync(path, hex(crypto.getRandomValues(new Uint8Array(n))) + "\n", { mode: 0o600 });
  return unhex(readFileSync(path, "utf8"));
}
async function edPairFromJwk(path, create) {
  if (!existsSync(path)) {
    if (!create) throw new Error(`${path} is missing`);
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    writeFileSync(path, JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600 });
  }
  const jwk = JSON.parse(readFileSync(path, "utf8"));
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
  const publicKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, true, ["verify"]);
  return { privateKey, publicKey, raw: new Uint8Array(Buffer.from(jwk.x, "base64url")) };
}

export async function devPqx() {
  const K = KEYS();
  mkdirSync(join(K, "pqx-dev"), { recursive: true, mode: 0o700 }); mkdirSync(join(K, "pqx-dev-recovery"), { recursive: true, mode: 0o700 });
  const ed = await edPairFromJwk(join(K, "pqx-dev", "ed25519.jwk"), true);
  const mlSeed = seedFile(join(K, "pqx-dev", "ml-dsa-65.seed"), 32), mlRaw = publicKeyFromSeed("ml-dsa-65", mlSeed);
  const recSeed = seedFile(join(K, "pqx-dev-recovery", `${RECOVERY_ALG}.seed`), 48), recRaw = publicKeyFromSeed(RECOVERY_ALG, recSeed);
  const recKid = await keyIdV1(RECOVERY_ALG, recRaw);
  const v0 = await edPairFromJwk(join(K, "dev-key.json"), false);
  const kids = async (edRaw) => ({ ed25519: await keyIdV1("ed25519", edRaw), "ml-dsa-65": await keyIdV1("ml-dsa-65", mlRaw) });
  const base = (o) => ({ v: 1, type: "publisher-key-event", policy: "v1-hybrid", ...o });
  const v0Author = `ed25519:${b64(v0.raw)}`;
  const genesisStatement = base({ publisher: null, seq: 0, prev: null, op: "genesis",
    keys: [{ alg: "ed25519", key: b64(ed.raw) }, { alg: "ml-dsa-65", key: b64(mlRaw) }], recovery: recKid });
  const upgradeStatement = base({ publisher: v0Author, seq: 0, prev: null, op: "v0-to-hybrid-upgrade",
    keys: [{ alg: "ed25519", key: b64(v0.raw) }, { alg: "ml-dsa-65", key: b64(mlRaw) }], recovery: recKid, v0: { key: b64(v0.raw) } });
  const signGenesis = () => signKeyEvent({ statement: genesisStatement, signers: [{ alg: "ed25519", key: ed }, { alg: "ml-dsa-65", key: mlSeed.slice() }], submitter: ed });
  const signUpgrade = () => signKeyEvent({ statement: upgradeStatement, signers: [{ alg: "ed25519", key: v0 }, { alg: "ml-dsa-65", key: mlSeed.slice() }], submitter: v0 });
  const g = await signGenesis(), u = await signUpgrade();
  return {
    v0Author,
    genesis: { name: g.name, head: g.head, sign: signGenesis },
    upgrade: { head: u.head, sign: signUpgrade },
    // pack-ready key sets: { ed25519: key pair, "ml-dsa-65": seed } and the statement keys list
    fresh: { keys: { ed25519: ed, "ml-dsa-65": mlSeed }, list: await kids(ed.raw) },
    upgraded: { keys: { ed25519: v0, "ml-dsa-65": mlSeed }, list: await kids(v0.raw) },
  };
}

// A lineage bundle for a package (envelope.lineage): the given signed key events in a fresh dev log,
// each with its inclusion proof against a checkpoint the dev witnesses co-signed.
export async function devLineageBundle(signedEntries, clock = () => Date.now()) {
  const log = new Log(DEV.origin, await logKey(), clock);
  const idx = [];
  for (const s of signedEntries) idx.push(await log.append(s));
  const ws = [];
  for (const name of DEV.witnesses) ws.push(new Witness(name, await witnessKey(name), log.vkey, DEV.origin));
  const note = await log.checkpoint();
  const cp = addCosigs(note, await Promise.all(ws.map((w) => w.cosign(note, []))));
  return Promise.all(idx.map(async (i) => { const r = await receipt(log, i, cp); return { leaf: r.leaf, index: r.index, proof: r.proof, checkpoint: r.checkpoint }; }));
}
