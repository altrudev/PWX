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
import { readFileSync, writeFileSync, readdirSync, lstatSync, statSync, realpathSync, chmodSync, existsSync, rmSync } from "node:fs";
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

// Regular files and folders only: a symlink could pull in files from outside the app (or loop).
function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n), st = lstatSync(p);
    if (st.isDirectory()) return walk(p);
    if (st.isFile()) return [p];
    throw new Error(`refusing to pack ${p}: not a regular file or folder (symlinks aren't followed)`);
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
function readSeed(path) {
  const h = readFileSync(path, "utf8").trim();
  if (!/^[0-9a-f]{64}$/.test(h)) throw new Error(`${path} is not a 32-byte hex seed`);
  return Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
}
function checkPrivate(path) {
  if (statSync(path).mode & 0o077) throw new Error(`${path} is readable by others; chmod 600 it first`);
}

const KEY_FILES = ["ed25519.jwk", "ml-dsa-65.seed", "public.json"];
async function keygenV1(dir) {
  if (!dir) { console.error("usage: node tools/pack.mjs keygen-v1 <keydir>"); process.exit(2); }
  const existing = KEY_FILES.filter((f) => existsSync(join(dir, f)));
  if (existing.length) { console.error(`${dir} already has ${existing.join(", ")}; keys are never overwritten`); process.exit(1); }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  try { await writeKeys(dir); }
  catch (e) { for (const f of KEY_FILES) rmSync(join(dir, f), { force: true }); throw e; }   // no half-written key folder
  console.log("wrote", dir);
}
async function writeKeys(dir) {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  writeFileSync(join(dir, "ed25519.jwk"), JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)), { mode: 0o600, flag: "wx" });
  const seed = crypto.getRandomValues(new Uint8Array(32));
  writeFileSync(join(dir, "ml-dsa-65.seed"), hex(seed) + "\n", { mode: 0o600, flag: "wx" });
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)), mlRaw = publicKeyFromSeed("ml-dsa-65", seed);
  seed.fill(0);
  const keys = [{ alg: "ed25519", kid: await keyIdV1("ed25519", edRaw), publicKeyHex: hex(edRaw) },
                { alg: "ml-dsa-65", kid: await keyIdV1("ml-dsa-65", mlRaw), publicKeyHex: hex(mlRaw) }];
  writeFileSync(join(dir, "public.json"), JSON.stringify({ keys }, null, 2) + "\n", { flag: "wx" });
}

export async function packV1(appDir, templatePath, keyDir, opts = {}) {
  // The keys must never end up in the package: refuse a key folder inside the app folder.
  const app0 = realpathSync(appDir), keys0 = realpathSync(keyDir);
  if (keys0 === app0 || keys0.startsWith(app0 + "/")) throw new Error("the key folder is inside the app folder; move it out");
  for (const f of ["ed25519.jwk", "ml-dsa-65.seed"]) checkPrivate(join(keyDir, f));
  const template = strictParse(readFileSync(templatePath, "utf8"));
  const identity = strictParse(readFileSync(join(keyDir, "identity.json"), "utf8"));
  const pub = strictParse(readFileSync(join(keyDir, "public.json"), "utf8"));
  const jwk = JSON.parse(readFileSync(join(keyDir, "ed25519.jwk"), "utf8"));
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
  const publicKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, true, ["verify"]);
  const seed = readSeed(join(keyDir, "ml-dsa-65.seed"));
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
