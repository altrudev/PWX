// The file a person signs. It isn't a PWX package yet: every loader refuses it.
import { b64, canonicalize, strictParse, validateManifest, verifyPackage } from "../../lib/pwx-verify.mjs";
import { hashesOf, readTemplate } from "./check.mjs";

// For files over about 100 KB, spreading all bytes into one call (b64.enc) fails.
const enc = (u8) => Buffer.from(u8).toString("base64");

export function makeUnsigned({ templateText, files }, missing = []) {
  return JSON.stringify({ pwxUnsigned: 1, missing, manifest: readTemplate(templateText), files: Object.fromEntries(Object.entries(files).map(([p, b]) => [p, enc(b)])) });
}
export function openUnsigned(text) {
  const u = strictParse(text);
  if (u.pwxUnsigned !== 1 || Object.keys(u).sort().join() !== "files,manifest,missing,pwxUnsigned" || !Array.isArray(u.missing) || !u.missing.every((m) => typeof m === "string")) throw new Error("this isn't an unsigned PWX app");
  const files = {};
  for (const [p, s] of Object.entries(u.files)) { if (typeof s !== "string" || enc(Buffer.from(s, "base64")) !== s) throw new Error(`${p} is damaged`); files[p] = new Uint8Array(Buffer.from(s, "base64")); }
  return { templateText: JSON.stringify(u.manifest), files, missing: u.missing };
}
// Same bytes as tools/pack.mjs makes for the same app and key.
export async function signApp({ templateText, files }, jwk) {
  const priv = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
  const key = b64.enc(b64.dec(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "="));
  const manifest = { ...readTemplate(templateText), publisher: `ed25519:${key}`, files: await hashesOf(files) };
  validateManifest(manifest);
  const sig = b64.enc(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, priv, new TextEncoder().encode(canonicalize(manifest)))));
  const text = JSON.stringify({ manifest: JSON.stringify(manifest, null, 2), sig: { alg: "ed25519", key, sig }, files: Object.fromEntries(Object.entries(files).map(([p, b]) => [p, enc(b)])) });
  await verifyPackage(text);
  return text;
}
