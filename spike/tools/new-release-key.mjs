#!/usr/bin/env node
// Creates a new PWX release key, on purpose. It refuses to overwrite an existing key.
//   node tools/new-release-key.mjs [path]   (default: $PWX_KEYS/release-key.json)
// A new release key is a new trust anchor: pin it with
//   PWX_ROTATE_RELEASE_KEY=1 node tools/pin-runtime.mjs
// and sign a release that every installed loader must then accept.
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

const keyPath = process.argv[2] ?? join(process.env.PWX_KEYS ?? join(homedir(), ".config/pwx-dev"), "release-key.json");
if (existsSync(keyPath)) throw new Error(`${keyPath} already exists; refusing to overwrite a release key`);
const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
writeFileSync(keyPath, JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600, flag: "wx" });
console.log(`created a new release key at ${keyPath}; pin it with PWX_ROTATE_RELEASE_KEY=1 node tools/pin-runtime.mjs`);
