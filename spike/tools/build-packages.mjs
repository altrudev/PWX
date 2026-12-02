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
// Every test package carries a receipt from the dev log (M4 soft mode); the log's static files
// go to devlog/ (not committed).
const logged = await logPackages(built.map(([, t]) => t), await keyFromJwk(JSON.parse(readFileSync(key, "utf8"))), join(ROOT, "devlog"));
built.forEach(([app], i) => { writeFileSync(join(out, `${app}.pwx.json`), logged[i]); console.log("built", `packages/${app}.pwx.json (logged)`); });
