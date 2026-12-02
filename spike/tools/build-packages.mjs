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
  ["notes-same", "notes", false], ["notes-wider", "notes", false]]) {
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
