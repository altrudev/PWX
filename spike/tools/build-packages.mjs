#!/usr/bin/env node
// Builds the spike's test packages into packages/ with a local development key.
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import { pack } from "./pack.mjs";
import { logPackages } from "../log/devlog.mjs";
import { keyFromJwk } from "../log/log.mjs";
import { signPackage } from "../lib/pqx/package.mjs";
import { sha256 } from "../lib/pwx-verify.mjs";
import { devPqx, devLineageBundle } from "./pqx-dev.mjs";
import { readdirSync, statSync } from "node:fs";
import { relative } from "node:path";

const ROOT = join(fileURLToPath(import.meta.url), "../..");
const out = join(ROOT, "packages");
mkdirSync(out, { recursive: true });
// Signing keys never live in a served folder.
const KEYS = process.env.PWX_KEYS ?? join(homedir(), ".config/pwx-dev");
mkdirSync(KEYS, { recursive: true, mode: 0o700 });
const key = join(KEYS, "dev-key.json");
if (!existsSync(key)) {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  writeFileSync(key, JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600 });
}
// "declared" reuses the leak-test code but declares the canary as an allowed host
// (loopback http is accepted only in dev mode), to show declared hosts still work.
const built = [];
for (const [app, code, dev] of [["evil", "evil", false], ["declared", "evil", true], ["evil-strict", "evil-strict", false], ["notes", "notes", false],
  // Updates of Notes for the update-consent test: the same access, and one more host.
  ["notes-same", "notes", false], ["notes-wider", "notes", false],
  // A Standard app for the post-quantum tests (PQX-03c): v0 here, v1 in hello-up after its publisher upgrades.
  ["hello", "hello", false]]) {
  built.push([app, await pack(join(ROOT, "apps", code), join(ROOT, "apps", app, "manifest.template.json"), key, { allowLoopbackHttp: dev })]);
}
// Key history test (M4 section 4): Notes signed by a rotated key (notes-k2) and by a key that was
// never in the history (notes-thief), both naming the dev key's history as their author. The
// recovery key only signs key events (tests/make_status.mjs).
const devJwk = JSON.parse(readFileSync(key, "utf8"));
const author = `ed25519:${devJwk.x.replace(/-/g, "+").replace(/_/g, "/")}=`;
const extraKey = async (name) => {
  const f = join(KEYS, name);
  if (!existsSync(f)) {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    writeFileSync(f, JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600 });
  }
  return f;
};
const k2 = await extraKey("dev-key-2.json"), thief = await extraKey("thief-key.json");
await extraKey("dev-recovery-key.json"); await extraKey("dev-key-3.json"); await extraKey("dev-recovery-key-2.json");
built.push(["notes-k2", await pack(join(ROOT, "apps", "notes"), join(ROOT, "apps", "notes-k2", "manifest.template.json"), k2, { author })]);
built.push(["notes-thief", await pack(join(ROOT, "apps", "notes"), join(ROOT, "apps", "notes-thief", "manifest.template.json"), thief, { author })]);
const signers = await Promise.all([key, k2, thief].map(async (f) => keyFromJwk(JSON.parse(readFileSync(f, "utf8")))));
// Every test package carries a receipt from the dev log (M4 soft mode); the log's static files
// go to devlog/ (not committed).
const logged = await logPackages(built.map(([, t]) => t), signers, join(ROOT, "devlog"));
built.forEach(([app], i) => { writeFileSync(join(out, `${app}.pwx.json`), logged[i]); console.log("built", `packages/${app}.pwx.json (logged)`); });

// ---------- post-quantum (v1) packages, PQX-03c ----------
// notes-pq (Strict) and hello-pq (Standard): a new pwx1: publisher, each carrying its genesis key
// event with an inclusion proof (so it installs offline, D8). hello-up: Hello 2.0.0 from the v0 dev
// publisher after its upgrade (same Ed25519 key; the upgrade comes from the status list).
// notes-pq-stripped: notes-pq with its ML-DSA-65 signature taken out (must be refused).
const pqx = await devPqx();
const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
async function packV1(code, tpl, publisher, head, set, lineage) {
  const template = JSON.parse(readFileSync(join(ROOT, "apps", tpl, "manifest.template.json"), "utf8"));
  const app = Object.fromEntries(["id", "name", "version", "entry", "capabilities", "runtime"].filter((k) => k in template).map((k) => [k, template[k]]));
  const files = {}, hashes = {};
  for (const abs of walk(join(ROOT, "apps", code)).sort()) {
    const rel = relative(join(ROOT, "apps", code), abs);
    if (rel === "manifest.template.json") continue;
    files["app/" + rel] = new Uint8Array(readFileSync(abs)); hashes["app/" + rel] = await sha256(files["app/" + rel]);
  }
  const statement = { v: 1, type: "package-release", policy: "v1-hybrid", publisher, lineage: { seq: 0, head },
    keys: [{ alg: "ed25519", kid: set.list.ed25519 }, { alg: "ml-dsa-65", kid: set.list["ml-dsa-65"] }], app, files: hashes };
  return signPackage({ statement, files, keys: { ed25519: set.keys.ed25519, "ml-dsa-65": set.keys["ml-dsa-65"].slice() }, ...(lineage ? { lineage } : {}) });
}
const genesisBundle = await devLineageBundle([(await pqx.genesis.sign()).signed]);
const v1 = {
  "notes-pq": await packV1("notes", "notes-pq", pqx.genesis.name, pqx.genesis.head, pqx.fresh, genesisBundle),
  "hello-pq": await packV1("hello", "hello-pq", pqx.genesis.name, pqx.genesis.head, pqx.fresh, genesisBundle),
  "hello-up": await packV1("hello", "hello-up", pqx.v0Author, pqx.upgrade.head, pqx.upgraded, null),
};
{ const e = JSON.parse(v1["notes-pq"]); e.sigs = e.sigs.filter((g) => g.alg !== "ml-dsa-65"); v1["notes-pq-stripped"] = JSON.stringify(e); }
// hello-pq-thief: Hello PQ 1.1.0 validly signed by a thief's own hybrid keys, naming the real publisher
// and its genesis (the audit's attack: keys that aren't in the publisher's history must be refused).
{
  const { keyIdV1 } = await import("../lib/pqx/registry.mjs"), { publicKeyFromSeed } = await import("../lib/pqx/provider.mjs");
  const ed = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]), seed = crypto.getRandomValues(new Uint8Array(32));
  const set = { keys: { ed25519: ed, "ml-dsa-65": seed }, list: { ed25519: await keyIdV1("ed25519", new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey))), "ml-dsa-65": await keyIdV1("ml-dsa-65", publicKeyFromSeed("ml-dsa-65", seed)) } };
  v1["hello-pq-thief"] = await packV1("hello", "hello-pq-thief", pqx.genesis.name, pqx.genesis.head, set, genesisBundle);
}
for (const [name, text] of Object.entries(v1)) { writeFileSync(join(out, `${name}.pwx.json`), text); console.log("built", `packages/${name}.pwx.json (v1)`); }

