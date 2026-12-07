// Vendors the 13 audited noble files into lib/vendor/noble/ (audit condition 8,
// docs/audits/noble-post-quantum-0.7.1.md).
//
//   node tools/vendor-noble.mjs <dir with the three npm tarballs>          write lib/vendor/noble/
//   node tools/vendor-noble.mjs <dir with the three npm tarballs> --check  fail if it differs
//
// Get the tarballs with: npm pack --ignore-scripts @noble/post-quantum@0.7.1 @noble/hashes@2.4.0 @noble/curves@2.4.0
// Nothing from them is executed. Each tarball must match its npm registry integrity hash; each
// file must match the SHA-256 recorded by the audit; the only change is rewriting bare
// "@noble/..." import specifiers to relative paths (service workers don't support import maps).
// PROVENANCE.json records both hashes of every file.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, rmSync, readdirSync, statSync, copyFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, relative, posix } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "lib/vendor/noble");
const [srcDir, mode] = [process.argv[2], process.argv[3]];
if (!srcDir) { console.error("usage: node tools/vendor-noble.mjs <tarball dir> [--check]"); process.exit(2); }

const PACKAGES = {
  "post-quantum": { version: "0.7.1", tarball: "noble-post-quantum-0.7.1.tgz",
    integrity: "sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q==",
    gitHead: "a23736036d4d5b34dd3a9e0ee312fd43d00154ac" },
  hashes: { version: "2.4.0", tarball: "noble-hashes-2.4.0.tgz",
    integrity: "sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA==",
    gitHead: "663c2aeeffc308ac0cded59bd32f7c212adacfc2" },
  curves: { version: "2.4.0", tarball: "noble-curves-2.4.0.tgz",
    integrity: "sha512-P4/62zrgfH33CneE3Dn4WhJVA22YUU0eR51wKIan4NVRvwsA0YnPTwWGpNbpuacSujmSFLvyzpyuR30+fbq2Ew==",
    gitHead: "656c4364dffa44c64aa0c49914b8000b278b67a9" },
};
// The audit's file list with each file's SHA-256 as published (docs/evidence/noble-audit-2026-12-05/results/provenance.txt).
const FILES = {
  "post-quantum/ml-dsa.js": "7c64e733930b115b72bd0585731d8202f1caa819e081cc1e682a19d1fcbcfbda",
  "post-quantum/slh-dsa.js": "95c9292df4c2b371f6547d63ebe933d50c058f8068543285c665f4b54e14abe5",
  "post-quantum/_crystals.js": "f8a50221e4d2e7e849e8e4f7443ecff2f722581aef592c907ed57a5480c72885",
  "post-quantum/utils.js": "01e9046ea3e45fe7569d3ae2881515d0a9446882d602255ab7627915aa0fd2af",
  "hashes/sha3.js": "9a81e1edb24eae27b335533220167609cfb58008c5690e140ce478acdc669f32",
  "hashes/sha2.js": "471746bba6ec4c6238ca41358d1d3b40b6ff31cf3363f0b4d550c649c1a8e83b",
  "hashes/hmac.js": "fec9f8f3aeda785ea2de91cc4c059d54ef98196261c026c43f48341007ae52c9",
  "hashes/_md.js": "60cf3010fda89e3e4d3f0e7ff1ce249e9c467f34b4fd41b6fd6101d9f69be763",
  "hashes/_u64.js": "b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102",
  "hashes/utils.js": "037ad49adb78168b6b699598fd33f85f7877456b1d28b4d032e2a1a16807947c",
  "curves/utils.js": "be9ff86aef76419376e4d66cf01a134f3117f1f8dd62d81f1b79100145503367",
  "curves/abstract/fft.js": "a4b2ff7ca33f4acc85d61f0e83ec3303c3f6b38ecc19b20d0f6462d820e518cf",
  "curves/abstract/modular.js": "9ced3aa10598277a735e54f7b61d88e929d565da884ba5385f9006ebb3b6aab2",
};
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const sha512b64 = (b) => "sha512-" + createHash("sha512").update(b).digest("base64");

// 1. Verify and unpack the tarballs into a scratch folder (tar only extracts; nothing runs).
const tmp = mkdtempSync(join(tmpdir(), "vendor-noble-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));
for (const [name, p] of Object.entries(PACKAGES)) {
  const tgz = readFileSync(join(srcDir, p.tarball));
  if (sha512b64(tgz) !== p.integrity) throw new Error(`${p.tarball}: integrity mismatch`);
  mkdirSync(join(tmp, name));
  execFileSync("tar", ["-xzf", join(srcDir, p.tarball), "-C", join(tmp, name), "--no-same-owner", "--no-same-permissions"]);
}

// 2. Copy each audited file, check its published hash, rewrite bare specifiers.
// Matches static `from "…"`/`from '…'` and side-effect `import "…"`.
const SPEC = /(\bfrom\s*|\bimport\s*)(["'])(@noble\/(post-quantum|hashes|curves|ciphers)\/([^"']+))\2/g;
const build = join(tmp, "out");
const provenance = { description: "Vendored, audited noble files for PQX (docs/audits/noble-post-quantum-0.7.1.md). Regenerate with tools/vendor-noble.mjs.", packages: {}, files: {} };
for (const [name, p] of Object.entries(PACKAGES)) provenance.packages[`@noble/${name}`] = { version: p.version, integrity: p.integrity, gitHead: p.gitHead };
for (const [rel, want] of Object.entries(FILES)) {
  const [pkg, ...rest] = rel.split("/");
  const original = readFileSync(join(tmp, pkg, "package", ...rest));
  if (sha256(original) !== want) throw new Error(`${rel}: published hash mismatch`);
  const fromDir = posix.dirname(rel);
  // Rewrite code only: comments (doc examples mention other noble files) stay byte-identical.
  // Each rewrite is recorded with its position in the output, so a test can undo it exactly and
  // compare the result with the published hash.
  const COMMENT = /\/\*[\s\S]*?\*\/|\/\/[^\n]*/g;
  const src = original.toString("utf8");
  const edits = [];
  let text = "", last = 0;
  const rewrite = (code) => {
    let out = "", pos = 0, m;
    SPEC.lastIndex = 0;
    while ((m = SPEC.exec(code))) {
      const [whole, kw, q, spec, target, path] = m, to = `${target}/${path}`;
      if (!FILES[to]) throw new Error(`${rel} imports ${spec}, which isn't in the audited file list`);
      let r = posix.relative(fromDir, to); if (!r.startsWith(".")) r = "./" + r;
      out += code.slice(pos, m.index) + kw + q;
      edits.push({ at: text.length + out.length, from: spec, to: r });
      out += r + q; pos = m.index + whole.length;
    }
    return out + code.slice(pos);
  };
  for (const c of src.matchAll(COMMENT)) { text += rewrite(src.slice(last, c.index)); text += c[0]; last = c.index + c[0].length; }
  text += rewrite(src.slice(last));
  if (/["']@noble\//.test(text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, ""))) throw new Error(`${rel}: a bare @noble specifier is left in code`);
  // Safety net that doesn't trust the comment scan: no line outside a comment-looking line may still
  // import a bare @noble path (static, side-effect or dynamic import).
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (t.startsWith("*") || t.startsWith("//") || t.startsWith("/*")) continue;
    if (/(\bfrom|\bimport)\s*\(?\s*["']@noble\//.test(line)) throw new Error(`${rel}: a bare @noble import is left: ${t.slice(0, 80)}`);
  }
  mkdirSync(join(build, dirname(rel)), { recursive: true });
  writeFileSync(join(build, rel), text);
  provenance.files[rel] = { sha256Published: want, sha256Vendored: sha256(Buffer.from(text)), rewrites: edits };
}
// Every relative import must stay inside the vendored set.
for (const rel of Object.keys(FILES)) {
  const text = readFileSync(join(build, rel), "utf8");
  for (const m of text.matchAll(/\b(?:from|import)\s*["'](\.[^"']+)["']/g)) {
    const to = posix.normalize(posix.join(posix.dirname(rel), m[1]));
    if (!FILES[to]) throw new Error(`${rel} imports ${m[1]} -> ${to}, outside the vendored set`);
  }
}
for (const name of Object.keys(PACKAGES)) copyFileSync(join(tmp, name, "package", "LICENSE"), join(build, name, "LICENSE"));
writeFileSync(join(build, "PROVENANCE.json"), JSON.stringify(provenance, null, 1) + "\n");

// 3. Write, or compare with what's committed.
const walk = (d) => readdirSync(d).flatMap((n) => statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]);
const listing = (d) => existsSync(d) ? Object.fromEntries(walk(d).map((f) => [relative(d, f), sha256(readFileSync(f))])) : {};
if (mode === "--check") {
  const a = JSON.stringify(listing(build)), b = JSON.stringify(listing(OUT));
  rmSync(tmp, { recursive: true, force: true });
  if (a !== b) { console.error("vendor-noble: lib/vendor/noble differs from a fresh vendoring"); process.exit(1); }
  console.log("vendor-noble: lib/vendor/noble matches a fresh vendoring from the verified tarballs");
} else {
  rmSync(OUT, { recursive: true, force: true });
  mkdirSync(OUT, { recursive: true });
  for (const f of walk(build)) { const r = relative(build, f); mkdirSync(join(OUT, dirname(r)), { recursive: true }); copyFileSync(f, join(OUT, r)); }
  rmSync(tmp, { recursive: true, force: true });
  console.log(`vendor-noble: wrote ${Object.keys(FILES).length} files, 3 licenses and PROVENANCE.json to lib/vendor/noble`);
}
