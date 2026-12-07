#!/usr/bin/env node
// PQX-03 slice 3a: package-release vectors (tests/vectors/pqx/package.json).
// Usage: node tools/pqx-package-vectors.mjs           write the file
//        node tools/pqx-package-vectors.mjs --check   fail if the file differs
//
// One valid hybrid package (the Notes test app) built from the fixed PQX test keys
// (tests/vectors/pqx/primitives.json): canonical statement bytes, SHA-256, the Ed25519 domain-tagged
// message, the ML-DSA-65 context and both signatures, all deterministic, so every engine must agree
// byte for byte. ML-DSA-65 is signed with noble's deterministic variant and cross-checked against
// OpenSSL's (`deterministic:1`). Then the rejections of PQX-MIGRATION.md section 11 that apply to a
// package, each as a full envelope (and options) with its exact PQX_ERR_* code.
import { readFileSync, writeFileSync, mkdtempSync, rmSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { ml_dsa65 } from "../lib/vendor/noble/post-quantum/ml-dsa.js";
import { canonicalBytesV1 } from "../lib/pqx/canonical.mjs";
import { classicalMessage, keyIdV1 } from "../lib/pqx/registry.mjs";
import { DOMAIN, FORMAT } from "../lib/pqx/package.mjs";
import { sha256 as sriHash } from "../lib/pwx-verify.mjs";

const here = new URL(".", import.meta.url).pathname, spike = join(here, "..");
const OUT = join(spike, "tests/vectors/pqx/package.json");
const P = JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/primitives.json"), "utf8"));
const H = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (u) => Buffer.from(u).toString("hex");
const b64 = (u) => Buffer.from(u).toString("base64");
const te = new TextEncoder(), td = new TextDecoder();
const sha = async (u) => new Uint8Array(await crypto.subtle.digest("SHA-256", u));

// ---------- fixed keys ----------
const ED_SEED = H(P.keys.ed25519.seed.hex), ML_SEED = H(P.keys["ml-dsa-65"].seed.hex);
const edPriv = await crypto.subtle.importKey("pkcs8", Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), ED_SEED]), { name: "Ed25519" }, false, ["sign"]);
const edPub = H(P.keys.ed25519.publicKeyHex);
const ml = ml_dsa65.keygen(ML_SEED.slice());
if (hex(ml.publicKey) !== P.keys["ml-dsa-65"].publicKeyHex) throw new Error("ML-DSA test key differs from primitives.json");
const KID = { ed25519: await keyIdV1("ed25519", edPub), "ml-dsa-65": await keyIdV1("ml-dsa-65", ml.publicKey) };

const signEd = async (domain, bytes) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPriv, classicalMessage(domain, bytes)));
const signMl = (domain, bytes) => ml_dsa65.sign(bytes, ml.secretKey, { context: te.encode(domain), extraEntropy: false });

// OpenSSL cross-check of the deterministic ML-DSA-65 signature.
const tmp = mkdtempSync(join(tmpdir(), "pqx-pkg-vec-"));
function opensslMl(bytes, domain) {
  const ossl = (...a) => execFileSync("openssl", a, { stdio: ["ignore", "pipe", "pipe"] });
  const sk = join(tmp, "ml.pem"), m = join(tmp, "m"), s = join(tmp, "s");
  ossl("genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", `hexseed:${hex(ML_SEED)}`, "-out", sk);
  writeFileSync(m, bytes);
  ossl("pkeyutl", "-sign", "-rawin", "-inkey", sk, "-in", m, "-out", s, "-pkeyopt", "deterministic:1", "-pkeyopt", `hexcontext-string:${hex(te.encode(domain))}`);
  return new Uint8Array(readFileSync(s));
}

// ---------- the Notes test app ----------
const appDir = join(spike, "apps/notes");
const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
const tpl = JSON.parse(readFileSync(join(appDir, "manifest.template.json"), "utf8"));
const fileBytes = {}, hashes = {};
for (const abs of walk(appDir).sort()) {
  const rel = relative(appDir, abs);
  if (rel === "manifest.template.json" || rel.split("/").some((x) => x.startsWith("."))) continue;
  const p = "app/" + rel; fileBytes[p] = new Uint8Array(readFileSync(abs)); hashes[p] = await sriHash(fileBytes[p]);
}
const app = Object.fromEntries(Object.entries(tpl).filter(([k]) => ["id", "name", "version", "entry", "capabilities", "runtime"].includes(k)));
const PUBLISHER = "pwx1:" + Buffer.from(await sha(te.encode("pwx:pqx:v1:test-vector:genesis"))).toString("base64url");
const HEAD = Buffer.from(await sha(te.encode("pwx:pqx:v1:test-vector:key-event-0"))).toString("base64url");
const base = { v: 1, type: "package-release", policy: "v1-hybrid", publisher: PUBLISHER, lineage: { seq: 0, head: HEAD },
  keys: [{ alg: "ed25519", kid: KID.ed25519 }, { alg: "ml-dsa-65", kid: KID["ml-dsa-65"] }], app, files: hashes };

const canonicalText = (s) => td.decode(canonicalBytesV1(s));
const filesB64 = Object.fromEntries(Object.entries(fileBytes).map(([p, b]) => [p, b64(b)]));
async function sigsFor(stmt, domain = DOMAIN) {
  const bytes = canonicalBytesV1(stmt);
  return [{ alg: "ed25519", kid: KID.ed25519, sig: b64(await signEd(domain, bytes)) },
          { alg: "ml-dsa-65", kid: KID["ml-dsa-65"], sig: b64(signMl(domain, bytes)) }];
}
const envelope = (o) => JSON.stringify({ format: FORMAT, files: filesB64, ...o });

// ---------- the valid package ----------
const bytes = canonicalBytesV1(base);
const edSig = await signEd(DOMAIN, bytes), mlSig = signMl(DOMAIN, bytes);
if (hex(opensslMl(bytes, DOMAIN)) !== hex(mlSig)) throw new Error("noble and OpenSSL disagree on the deterministic ML-DSA-65 signature");
const goodSigs = await sigsFor(base);
const good = envelope({ statement: canonicalText(base), sigs: goodSigs });

// ---------- rejections ----------
const R = [];
const add = (name, env, error, opts = {}) => R.push({ name, envelope: env, opts, error });
const clone = (o) => JSON.parse(JSON.stringify(o));
const withStmt = (f) => { const s = clone(base); f(s); return s; };
const [gEd, gMl] = goodSigs;
const flip = (b64s, i) => { const u = Buffer.from(b64s, "base64"); u[i] ^= 1; return u.toString("base64"); };

add("Ed25519 only where hybrid is required", envelope({ statement: canonicalText(base), sigs: [gEd] }), "PQX_ERR_PQC_SIG_INVALID");
add("ML-DSA-65 only where hybrid is required", envelope({ statement: canonicalText(base), sigs: [gMl] }), "PQX_ERR_CLASSICAL_SIG_INVALID");
add("valid Ed25519, invalid ML-DSA-65", envelope({ statement: canonicalText(base), sigs: [gEd, { ...gMl, sig: flip(gMl.sig, 100) }] }), "PQX_ERR_PQC_SIG_INVALID");
add("invalid Ed25519, valid ML-DSA-65", envelope({ statement: canonicalText(base), sigs: [{ ...gEd, sig: flip(gEd.sig, 40) }, gMl] }), "PQX_ERR_CLASSICAL_SIG_INVALID");
const v2 = withStmt((s) => { s.app.version = "9.9.9"; });
add("signatures from another statement (other version)", envelope({ statement: canonicalText(base), sigs: await sigsFor(v2) }), "PQX_ERR_CLASSICAL_SIG_INVALID");
add("signatures under another domain (publisher-key-event)", envelope({ statement: canonicalText(base), sigs: await sigsFor(base, "pwx:pqx:v1:publisher-key-event") }), "PQX_ERR_CLASSICAL_SIG_INVALID");
add("statement changed to another publisher, signatures kept (its keys aren't in that history)", envelope({ statement: canonicalText(withStmt((s) => { s.publisher = "pwx1:" + "Q".repeat(43); })), sigs: goodSigs }), "PQX_ERR_REVOKED_OR_UNTRUSTED");
add("statement moved to another lineage head, signatures kept", envelope({ statement: canonicalText(withStmt((s) => { s.lineage.head = "I".repeat(43); })), sigs: goodSigs }), "PQX_ERR_CLASSICAL_SIG_INVALID");
add("statement changed to another app ID, signatures kept", envelope({ statement: canonicalText(withStmt((s) => { s.app.id = "org.example.other"; })), sigs: goodSigs }), "PQX_ERR_CLASSICAL_SIG_INVALID");
add("algorithm substitution (ML-DSA signature labelled SLH-DSA)", envelope({ statement: canonicalText(base), sigs: [gEd, { ...gMl, alg: "slh-dsa-sha2-128s" }] }), "PQX_ERR_MALFORMED_PAYLOAD");
add("duplicate signature", envelope({ statement: canonicalText(base), sigs: [gEd, gEd, gMl] }), "PQX_ERR_MALFORMED_PAYLOAD");
add("more signatures than D10 allows", envelope({ statement: canonicalText(base), sigs: [gEd, gMl, gEd, gMl, gEd] }), "PQX_ERR_MALFORMED_PAYLOAD");
add("signature with an extra field", envelope({ statement: canonicalText(base), sigs: [{ ...gEd, note: "x" }, gMl] }), "PQX_ERR_MALFORMED_PAYLOAD");
add("unknown policy", envelope({ statement: canonicalText(withStmt((s) => { s.policy = "v2-hybrid"; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("v1-pqc (recognised, not enabled)", envelope({ statement: canonicalText(withStmt((s) => { s.policy = "v1-pqc"; s.keys = [s.keys[1]]; })), sigs: [gMl] }), "PQX_ERR_PQC_UNSUPPORTED");
add("statement lists the keys in another order", envelope({ statement: canonicalText(withStmt((s) => { s.keys.reverse(); })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement lists an unknown algorithm", envelope({ statement: canonicalText(withStmt((s) => { s.keys[1] = { alg: "ml-dsa-87", kid: "ml-dsa-87:" + "A".repeat(43) }; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement with the same key ID twice", envelope({ statement: canonicalText(withStmt((s) => { s.keys[1].kid = s.keys[0].kid; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement not in canonical form (pretty-printed)", envelope({ statement: JSON.stringify(JSON.parse(canonicalText(base)), null, 2), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement with an unknown field", envelope({ statement: canonicalText(withStmt((s) => { s.mode = "legacy"; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement with a lone surrogate", envelope({ statement: canonicalText(base).replace('"name":"', '"name":"\\ud800'), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement with a path outside app/", envelope({ statement: canonicalText(withStmt((s) => { s.files["app/../x.js"] = s.files[s.app.entry]; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement with an integer beyond 2^53", envelope({ statement: canonicalText(base).replace('"seq":0', '"seq":9007199254740993'), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("statement of another type", envelope({ statement: canonicalText(withStmt((s) => { s.type = "publisher-key-event"; })), sigs: goodSigs }), "PQX_ERR_DOMAIN_MISMATCH");
add("envelope with a duplicate key", good.replace('{"format":"pwx/1",', '{"format":"pwx/1","format":"pwx/1",'), "PQX_ERR_MALFORMED_PAYLOAD");
add("envelope with an unknown field (policy override)", good.replace('{"format":"pwx/1",', '{"format":"pwx/1","policy":"v0",'), "PQX_ERR_MALFORMED_PAYLOAD");
add("unknown package format", good.replace('"format":"pwx/1"', '"format":"pwx/2"'), "PQX_ERR_MALFORMED_PAYLOAD");
add("signature not canonical base64", envelope({ statement: canonicalText(base), sigs: [{ ...gEd, sig: gEd.sig.replace(/=$/, "") }, gMl] }), "PQX_ERR_MALFORMED_PAYLOAD");
add("truncated ML-DSA-65 signature", envelope({ statement: canonicalText(base), sigs: [gEd, { ...gMl, sig: Buffer.from(gMl.sig, "base64").subarray(0, 3308).toString("base64") }] }), "PQX_ERR_MALFORMED_PAYLOAD");
{ const e = JSON.parse(good); e.files["app/extra.js"] = "AA=="; add("file not listed in the statement", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
{ const e = JSON.parse(good); delete e.files[app.entry]; add("listed file missing", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
{ const e = JSON.parse(good); e.files[app.entry] = b64(te.encode("tampered")); add("file doesn't match its signed hash", JSON.stringify(e), "PQX_ERR_HASH_MISMATCH"); }
{ const e = JSON.parse(good); e.lineage = ["x".repeat(256 * 1024)]; add("lineage bundle over 256 KiB", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
add("device has seen v1-pqc for this publisher", good, "PQX_ERR_DOWNGRADE_FORBIDDEN", { policyFloor: "v1-pqc" });
add("publisher differs from the installed app's", good, "PQX_ERR_REVOKED_OR_UNTRUSTED", { expectedPublisher: "pwx1:" + "M".repeat(43) });
add("package for another app (replay across app IDs)", good, "PQX_ERR_MALFORMED_PAYLOAD", { expectedAppId: "org.example.calculator" });
add("same version as installed (rollback)", good, "PQX_ERR_DOWNGRADE_FORBIDDEN", { installedVersion: app.version });
// Review findings, 2026-12-07.
const OTHER = "pwx1:" + "U".repeat(43);
const otherPub = withStmt((s) => { s.publisher = OTHER; });
add("validly signed for another publisher by keys that aren't in its history", envelope({ statement: canonicalText(otherPub), sigs: await sigsFor(otherPub) }), "PQX_ERR_REVOKED_OR_UNTRUSTED");
add("valid Ed25519 over this statement, valid ML-DSA-65 over another", envelope({ statement: canonicalText(base), sigs: [gEd, (await sigsFor(v2))[1]] }), "PQX_ERR_PQC_SIG_INVALID");
add("signature key IDs swapped between algorithms", envelope({ statement: canonicalText(base), sigs: [{ ...gEd, kid: gMl.kid }, { ...gMl, kid: gEd.kid }] }), "PQX_ERR_MALFORMED_PAYLOAD");
{ const e = JSON.parse(good); e.lineage = { events: [] }; add("lineage is not a list", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
{ const e = JSON.parse(good); e.receipt = "x"; add("receipt is not an object", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
{ const e = JSON.parse(good); e.files = []; add("files is not an object", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
{ const e = JSON.parse(good); e.lineage = ["\u20ac".repeat(90000)]; add("lineage over 256 KiB in UTF-8 bytes (90,000 three-byte characters)", JSON.stringify(e), "PQX_ERR_MALFORMED_PAYLOAD"); }
add("publisher name in non-canonical base64url", envelope({ statement: canonicalText(withStmt((s) => { s.publisher = "pwx1:" + "A".repeat(42) + "B"; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("capability v1 doesn't define (clipboard)", envelope({ statement: canonicalText(withStmt((s) => { s.app.capabilities.clipboard = true; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("network capability with an unknown field", envelope({ statement: canonicalText(withStmt((s) => { s.app.capabilities.network.any = true; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("app name with a zero-width joiner", envelope({ statement: canonicalText(withStmt((s) => { s.app.name = "No\u200dtes"; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("app name with a line separator", envelope({ statement: canonicalText(withStmt((s) => { s.app.name = "Notes\u2028"; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
{ const e = JSON.parse(good); e.lineage = ["A".repeat(270000)]; add("lineage over 256 KiB written with escapes", JSON.stringify(e).replace("A".repeat(270000), "\\u0041".repeat(270000)), "PQX_ERR_MALFORMED_PAYLOAD"); }
add("app name with a bidirectional override", envelope({ statement: canonicalText(withStmt((s) => { s.app.name = "Notes\u202e"; })), sigs: goodSigs }), "PQX_ERR_MALFORMED_PAYLOAD");
add("installed version not a version (must not switch the rollback check off)", good, "PQX_ERR_MALFORMED_PAYLOAD", { installedVersion: "1.0" });
add("policy floor null (must not be read as v0)", good, "PQX_ERR_MALFORMED_PAYLOAD", { policyFloor: null });
add("history can't be read (resolver fails)", good, "PQX_ERR_REVOKED_OR_UNTRUSTED", { resolve: "throw:ml-dsa-65" });
add("ML-DSA-65 key not in the publisher's history", good, "PQX_ERR_REVOKED_OR_UNTRUSTED", { resolve: "unknown:ml-dsa-65" });
add("Ed25519 key not in the publisher's history", good, "PQX_ERR_REVOKED_OR_UNTRUSTED", { resolve: "unknown:ed25519" });
add("history gives a key that doesn't match the key ID", good, "PQX_ERR_REVOKED_OR_UNTRUSTED", { resolve: "wrong:ml-dsa-65" });

const out = {
  description: "PQX-03 slice 3a package-release vectors. Generated by tools/pqx-package-vectors.mjs; keys from primitives.json. Accept the valid package with resolveKey giving keys[kid]; refuse each rejection with its error. resolveKey({ kid, alg, publisher }) gives keys[kid] only when keys[kid].publisher is that publisher. opts.resolve: 'unknown:<alg>' = it gives null for that algorithm, 'wrong:<alg>' = that key with its last byte changed, 'throw:<alg>' = it throws a plain Error.",
  domain: DOMAIN,
  keys: { [KID.ed25519]: { alg: "ed25519", publisher: PUBLISHER, publicKeyHex: hex(edPub) }, [KID["ml-dsa-65"]]: { alg: "ml-dsa-65", publisher: PUBLISHER, publicKeyHex: hex(ml.publicKey) } },
  valid: {
    statementText: canonicalText(base), canonicalHex: hex(bytes), sha256Hex: hex(await sha(bytes)),
    ed25519MessageHex: hex(classicalMessage(DOMAIN, bytes)), mlDsaContextHex: hex(te.encode(DOMAIN)),
    signatures: { ed25519: hex(edSig), "ml-dsa-65": hex(mlSig) }, mlDsaSignatureCrossCheck: "noble deterministic == OpenSSL deterministic:1",
    envelope: good,
  },
  reject: R,
};
rmSync(tmp, { recursive: true, force: true });
const text = JSON.stringify(out, null, 1) + "\n";
if (process.argv[2] === "--check") {
  let cur = ""; try { cur = readFileSync(OUT, "utf8"); } catch {}
  if (cur !== text) { console.error("package.json differs from a fresh generation"); process.exit(1); }
  console.log(`package vectors match (${R.length} rejections)`);
} else { writeFileSync(OUT, text); console.log(`wrote ${relative(process.cwd(), OUT)}: 1 valid, ${R.length} rejections`); }
