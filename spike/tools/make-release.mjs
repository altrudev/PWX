#!/usr/bin/env node
// Signs a pwx-local release: hashes every file the local loader serves and signs the list.
//   node tools/make-release.mjs <version> [release-key.json]
// The public key is written to local/release.pub. In a real distribution it is compiled into
// the signed pwx-local binary; the OS code signature is the root of trust.
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { canonicalize, sha256, b64 } from "../lib/pwx-verify.mjs";

const ROOT = join(fileURLToPath(import.meta.url), "../..");
const [version = readFileSync(join(ROOT, "VERSION"), "utf8").trim(), keyPath = join(process.env.PWX_KEYS ?? join(homedir(), ".config/pwx-dev"), "release-key.json")] = process.argv.slice(2);
if (!/^\d{1,9}\.\d{1,9}\.\d{1,9}$/.test(version)) throw new Error(`version must be x.y.z, got ${version}`);
if (!existsSync(keyPath)) {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  writeFileSync(keyPath, JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600 });
}
const jwk = JSON.parse(readFileSync(keyPath, "utf8"));
const priv = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
const pub = b64.enc(b64.dec(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "="));

const walk = (d) => readdirSync(d).flatMap((n) => statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]);
const files = {};
for (const dir of ["lib", "loader", "app-origin"]) {
  for (const abs of walk(join(ROOT, dir)).sort()) {
    files[relative(ROOT, abs).split(sep).join("/")] = await sha256(new Uint8Array(readFileSync(abs)));
  }
}
// The hosted loader's kernel (loader/sw.js) never changes; what it serves, with which types and
// page CSP, comes from here, inside the signature (Quarantine Part 2).
const { sealedPins } = await import("../lib/pwx-sealed-csp.mjs");
const { shell, types, csp: cspTemplate } = JSON.parse(readFileSync(join(ROOT, "loader/shell.json"), "utf8"));
const pins = sealedPins(join(ROOT, "loader"));
const csp = cspTemplate.replaceAll("{SEALED_SCRIPT}", pins.script).replaceAll("{SEALED_STYLE}", pins.style);
for (const file of Object.values(shell)) if (!files[file]) throw new Error(`loader/shell.json lists ${file}, which isn't in the release`);
const release = { version, kernel: 1, shell, types, csp, files };
const sig = b64.enc(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, priv, new TextEncoder().encode(canonicalize(release)))));
writeFileSync(join(ROOT, "local/release.json"), JSON.stringify({ release, sig: { alg: "ed25519", key: pub, sig } }, null, 2) + "\n");
writeFileSync(join(ROOT, "local/release.pub"), pub + "\n");
console.log(`signed release ${version}: ${Object.keys(files).length} files`);
