#!/usr/bin/env node
// Usage:
//   node tools/pack.mjs keygen <keyfile>
//   node tools/pack.mjs pack <appdir> <manifest-template.json> <keyfile> <out.pwx.json>
//   node tools/pack.mjs keygen-v1 <keydir>
//   node tools/pack.mjs pack-v1 <appdir> <manifest-template.json> <keydir> <out.pwx.json>
// v1 (PQX-03, docs/PQX-03.md): a hybrid Ed25519 + ML-DSA-65 package. keygen-v1 writes ed25519.jwk,
// ml-dsa-65.seed (both private, mode 600) and public.json. pack-v1 also needs <keydir>/identity.json:
// { publisher, lineage: { seq, head } } from the publisher's key history (slice 3b writes it).
// The template supplies id, name, version, entry and capabilities; the packer adds
// publisher and the file hashes, signs the canonical manifest, and writes the package.
import { readFileSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { mkdirSync } from "node:fs";
import { signPackage } from "../lib/pqx/package.mjs";
import { keyIdV1 } from "../lib/pqx/registry.mjs";
import { publicKeyFromSeed } from "../lib/pqx/provider.mjs";
import { canonicalize, sha256, strictParse, validateManifest, b64 } from "../lib/pwx-verify.mjs";

const [cmd, ...args] = process.argv.slice(2);

async function keygen(out) {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  writeFileSync(out, JSON.stringify(jwk), { mode: 0o600 });
  console.log("wrote", out);
}

function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

export async function pack(appDir, templatePath, keyPath, opts = {}) {
  const template = strictParse(readFileSync(templatePath, "utf8"));
  const jwk = JSON.parse(readFileSync(keyPath, "utf8"));
  const priv = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
  const pubRaw = b64.dec(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "=");
  const key = b64.enc(pubRaw);

  const files = {}, hashes = {};
  for (const abs of walk(appDir).sort()) {
    const rel = relative(appDir, abs);
    if (rel === "manifest.template.json" || rel.split(/[\\/]/).some((part) => part.startsWith("."))) continue;
    const path = "app/" + relative(appDir, abs).split("\\").join("/");
    const bytes = new Uint8Array(readFileSync(abs));
    files[path] = b64.enc(bytes);
    hashes[path] = await sha256(bytes);
  }
  // opts.author: the key history this release belongs to, when it's signed by a rotated key.
  const manifest = { ...template, ...(opts.author ? { author: opts.author } : {}), publisher: `ed25519:${key}`, files: hashes };
  validateManifest(manifest, opts);
  const canonical = canonicalize(manifest);
  const sig = b64.enc(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, priv, new TextEncoder().encode(canonical))));
  return JSON.stringify({ manifest: JSON.stringify(manifest, null, 2), sig: { alg: "ed25519", key, sig }, files });
}

// ---------- v1: hybrid Ed25519 + ML-DSA-65 ----------
const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));

async function keygenV1(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  writeFileSync(join(dir, "ed25519.jwk"), JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600, flag: "wx" });
  const seed = crypto.getRandomValues(new Uint8Array(32));
  writeFileSync(join(dir, "ml-dsa-65.seed"), hex(seed) + "\n", { mode: 0o600, flag: "wx" });
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)), mlRaw = publicKeyFromSeed("ml-dsa-65", seed);
  seed.fill(0);
  const keys = [{ alg: "ed25519", kid: await keyIdV1("ed25519", edRaw), publicKeyHex: hex(edRaw) },
                { alg: "ml-dsa-65", kid: await keyIdV1("ml-dsa-65", mlRaw), publicKeyHex: hex(mlRaw) }];
  writeFileSync(join(dir, "public.json"), JSON.stringify({ keys }, null, 2) + "\n", { flag: "wx" });
  console.log("wrote", dir);
}

export async function packV1(appDir, templatePath, keyDir, opts = {}) {
  const template = strictParse(readFileSync(templatePath, "utf8"));
  const identity = strictParse(readFileSync(join(keyDir, "identity.json"), "utf8"));
  const pub = strictParse(readFileSync(join(keyDir, "public.json"), "utf8"));
  const jwk = JSON.parse(readFileSync(join(keyDir, "ed25519.jwk"), "utf8"));
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
  const publicKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, true, ["verify"]);
  const seed = unhex(readFileSync(join(keyDir, "ml-dsa-65.seed"), "utf8").trim());
  const files = {}, hashes = {};
  for (const abs of walk(appDir).sort()) {
    const rel = relative(appDir, abs);
    if (rel === "manifest.template.json" || rel.split(/[\\/]/).some((part) => part.startsWith("."))) continue;
    const path = "app/" + rel.split("\\").join("/");
    files[path] = new Uint8Array(readFileSync(abs));
    hashes[path] = await sha256(files[path]);
  }
  const app = {};
  for (const k of ["id", "name", "version", "entry", "capabilities", "runtime"]) if (Object.hasOwn(template, k)) app[k] = template[k];
  const statement = { v: 1, type: "package-release", policy: "v1-hybrid", publisher: identity.publisher, lineage: identity.lineage,
    keys: pub.keys.map(({ alg, kid }) => ({ alg, kid })), app, files: hashes };
  try { return await signPackage({ statement, files, keys: { ed25519: { privateKey, publicKey }, "ml-dsa-65": seed }, allowLoopbackHttp: opts.allowLoopbackHttp }); }
  finally { seed.fill(0); }
}

if (cmd === "keygen") await keygen(args[0]);
else if (cmd === "keygen-v1") await keygenV1(args[0]);
else if (cmd === "pack-v1") {
  const [appDir, tpl, keyDir, out] = args;
  writeFileSync(out, await packV1(appDir, tpl, keyDir, { allowLoopbackHttp: process.env.PWX_DEV === "1" }));
  console.log("wrote", out);
}
else if (cmd === "pack") {
  const [appDir, tpl, keyfile, out] = args;
  writeFileSync(out, await pack(appDir, tpl, keyfile, { allowLoopbackHttp: process.env.PWX_DEV === "1" }));
  console.log("wrote", out);
} else if (cmd) {
  console.error("unknown command"); process.exit(2);
}
