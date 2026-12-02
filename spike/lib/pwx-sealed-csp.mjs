// The loader page's CSP pins the sealed runtime (Quarantine Part 1): only these exact inline
// bytes may run in a sealed app frame. Node side; tools/make-release.mjs writes the same values into the signed loader
// release's page CSP, which the kernel (loader/sw.js) serves.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
const h = (p) => "'sha256-" + createHash("sha256").update(readFileSync(p)).digest("base64") + "'";
export function sealedPins(loaderDir) {
  return { script: h(join(loaderDir, "sealed-runtime.js")), style: h(join(loaderDir, "sealed.css")) };
}
// frames: the app origins this loader may still frame (Standard apps until Step B). connect-src
// adds the status list's public mirror (docs/ONE-HISTORY.md), as the release's own page CSP does.
export function loaderCsp(loaderDir, frames) {
  const p = sealedPins(loaderDir);
  return `default-src 'self'; script-src 'self' ${p.script}; style-src 'self' ${p.style}; worker-src 'self' data:; connect-src 'self' https://raw.githubusercontent.com; frame-src ${frames}; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
}
