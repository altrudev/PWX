#!/usr/bin/env node
// Builds the packages a hijacked loader might push at the Notes origin. Prints one JSON object.
//   forged:  Notes' id and a higher version, signed with a different key
//   older:   genuine key, lower version
//   swapped: genuine key, same version, different contents
//   broken:  the genuine package with one file byte changed
//   other:   a genuine package for a different app
//   newer:   genuine key, higher version (must be accepted)
// pq: post-quantum (v1) cases for the hijacked loader (PQX-03c, D17). Each is { text, keys }: keys is what
// the loader would hand over (alg, kid, base64 public key).
//   genuine:   Hello PQ, the dev hybrid publisher's keys (must be accepted on a fresh origin)
//   noKeys:    the genuine package with no keys handed over
//   wrongKeys: the genuine package with a thief's keys handed over
//   thief:     Hello PQ 1.1.0 validly signed by a thief's own hybrid keys, same publisher name
//   v0Same:    a v0 package for Hello PQ's app ID, signed by the v0 dev key (an origin pinned to v1 must refuse it)
//   helloV0:   Hello 1.0.0 (v0, the dev key)
//   upOther:   Hello 2.0.0 (v1) from the upgraded dev publisher, but with an Ed25519 key that isn't the pinned v0 key
//   helloUp:   Hello 2.0.0 (v1) with the dev key as its Ed25519 key (the switch the origin must accept)
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir, homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { pack } from "../tools/pack.mjs";
import { devPqx } from "../tools/pqx-dev.mjs";
import { signPackage } from "../lib/pqx/package.mjs";
import { keyIdV1 } from "../lib/pqx/registry.mjs";
import { publicKeyFromSeed } from "../lib/pqx/provider.mjs";
import { strictParse, sha256 } from "../lib/pwx-verify.mjs";

const ROOT = join(fileURLToPath(import.meta.url), "../..");
const tmp = mkdtempSync(join(tmpdir(), "pwx-hostile-"));
const devKey = join(process.env.PWX_KEYS ?? join(homedir(), ".config/pwx-dev"), "dev-key.json");
const otherKey = join(tmp, "other-key.json");
const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
writeFileSync(otherKey, JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)));

const template = JSON.parse(readFileSync(join(ROOT, "apps/notes/manifest.template.json"), "utf8"));
const [a, b, c] = template.version.split(".").map(Number);
const build = async (name, changes, key) => {
  const t = join(tmp, `${name}.json`);
  writeFileSync(t, JSON.stringify({ ...template, ...changes }));
  return pack(join(ROOT, "apps/notes"), t, key);
};
const genuine = readFileSync(join(ROOT, "packages/notes.pwx.json"), "utf8");
const broken = JSON.parse(genuine);
const first = Object.keys(broken.files)[0];
broken.files[first] = Buffer.from("// replaced by a hijacked loader").toString("base64");

// ---------- post-quantum cases ----------
const b64 = (u) => Buffer.from(u).toString("base64");
const pqx = await devPqx();
const keysOf = async (edRaw, mlSeed) => [{ alg: "ed25519", kid: await keyIdV1("ed25519", edRaw), key: b64(edRaw) },
  { alg: "ml-dsa-65", kid: await keyIdV1("ml-dsa-65", publicKeyFromSeed("ml-dsa-65", mlSeed)), key: b64(publicKeyFromSeed("ml-dsa-65", mlSeed)) }];
const freshKeys = await keysOf(pqx.fresh.keys.ed25519.raw, pqx.fresh.keys["ml-dsa-65"]);
const upgradedKeys = await keysOf(pqx.upgraded.keys.ed25519.raw, pqx.upgraded.keys["ml-dsa-65"]);
const thiefEd = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]), thiefSeed = crypto.getRandomValues(new Uint8Array(32));
const thiefKeys = await keysOf(new Uint8Array(await crypto.subtle.exportKey("raw", thiefEd.publicKey)), thiefSeed);
async function v1(code, tpl, changes, publisher, head, keyPair, seed, keys) {
  const t = JSON.parse(readFileSync(join(ROOT, "apps", tpl, "manifest.template.json"), "utf8"));
  const app = Object.fromEntries(Object.entries({ ...t, ...changes }).filter(([k]) => ["id", "name", "version", "entry", "capabilities", "runtime"].includes(k)));
  const files = {}, hashes = {};
  for (const f of ["index.html"]) { files[`app/${f}`] = new Uint8Array(readFileSync(join(ROOT, "apps", code, f))); hashes[`app/${f}`] = await sha256(files[`app/${f}`]); }
  return signPackage({ statement: { v: 1, type: "package-release", policy: "v1-hybrid", publisher, lineage: { seq: 0, head },
    keys: keys.map(({ alg, kid }) => ({ alg, kid })), app, files: hashes }, files, keys: { ed25519: keyPair, "ml-dsa-65": seed.slice() } });
}
const helloPq = readFileSync(join(ROOT, "packages/hello-pq.pwx.json"), "utf8");
const hpTemplate = JSON.parse(readFileSync(join(ROOT, "apps/hello-pq/manifest.template.json"), "utf8"));
const v0SameTpl = join(tmp, "v0same.json"); writeFileSync(v0SameTpl, JSON.stringify({ ...hpTemplate, version: "2.0.0" }));
const pq = {
  genuine: { text: helloPq, keys: freshKeys },
  noKeys: { text: helloPq },
  wrongKeys: { text: helloPq, keys: thiefKeys },
  thief: { text: await v1("hello", "hello-pq", { version: "1.1.0" }, pqx.genesis.name, pqx.genesis.head, thiefEd, thiefSeed, thiefKeys), keys: thiefKeys },
  v0Same: { text: await pack(join(ROOT, "apps/hello"), v0SameTpl, devKey) },
  helloV0: { text: readFileSync(join(ROOT, "packages/hello.pwx.json"), "utf8") },
  upOther: { text: await v1("hello", "hello-up", {}, pqx.v0Author, pqx.upgrade.head, pqx.fresh.keys.ed25519, pqx.fresh.keys["ml-dsa-65"], freshKeys), keys: freshKeys },
  helloUp: { text: readFileSync(join(ROOT, "packages/hello-up.pwx.json"), "utf8"), keys: upgradedKeys },
};

console.log(JSON.stringify({
  pq,
  forged: await build("forged", { version: `${a}.${b}.${c + 5}` }, otherKey),
  older: await build("older", { version: "0.0.1" }, devKey),
  swapped: await build("swapped", { name: "Notes (swapped)" }, devKey),
  broken: JSON.stringify(broken),
  other: readFileSync(join(ROOT, "packages/evil-strict.pwx.json"), "utf8"),
  newer: await build("newer", { version: `${a}.${b}.${c + 1}` }, devKey),
}));
