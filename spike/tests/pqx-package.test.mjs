// PQX-03 slice 3a: v1 package releases (lib/pqx/package.mjs) against tests/vectors/pqx/package.json,
// plus signing round trips, the packer (tools/pack.mjs pack-v1) and the v0 path refusing v1 envelopes.
// tests/pqx_browser_test.py runs the same vectors in Chromium, Firefox and WebKit.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, rmSync, mkdirSync, symlinkSync, chmodSync, cpSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { verifyPackageV1, signPackage, statementBytes, DOMAIN, FORMAT } from "../lib/pqx/package.mjs";
import { canonicalBytesV1 } from "../lib/pqx/canonical.mjs";
import { classicalMessage, keyIdV1 } from "../lib/pqx/registry.mjs";
import { publicKeyFromSeed } from "../lib/pqx/provider.mjs";
import { PqxError } from "../lib/pqx/errors.mjs";
import { verifyPackage, sha256 } from "../lib/pwx-verify.mjs";

const spike = new URL("..", import.meta.url).pathname;
const V = JSON.parse(readFileSync(join(spike, "tests/vectors/pqx/package.json"), "utf8"));
const H = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (u) => Buffer.from(u).toString("hex");
const te = new TextEncoder();

// resolveKey for the vectors; mode as in the vector file's description.
const resolver = (mode = "") => async ({ kid, alg, publisher }) => {
  const [what, which] = mode.split(":");
  const k = V.keys[kid];
  if (!k || k.alg !== alg || k.publisher !== publisher) return null;
  if (what === "unknown" && which === alg) return null;
  if (what === "throw" && which === alg) throw new Error("log unreachable");
  const raw = H(k.publicKeyHex);
  if (what === "wrong" && which === alg) raw[raw.length - 1] ^= 1;
  return raw;
};
const optsFor = (o = {}) => { const { resolve, ...rest } = o; return { ...rest, resolveKey: resolver(resolve) }; };
async function code(fn) {
  try { const r = await fn(); assert.fail(`expected a refusal, got ${typeof r}`); }
  catch (e) { if (!(e instanceof PqxError)) throw e; return e.code; }
}

test("pqx package: the valid vector verifies and its bytes match", async () => {
  const r = await verifyPackageV1(V.valid.envelope, optsFor());
  assert.equal(r.policy, "v1-hybrid");
  assert.equal(hex(canonicalBytesV1(r.statement)), V.valid.canonicalHex);
  assert.equal(hex(new Uint8Array(await crypto.subtle.digest("SHA-256", H(V.valid.canonicalHex)))), V.valid.sha256Hex);
  assert.equal(hex(classicalMessage(DOMAIN, H(V.valid.canonicalHex))), V.valid.ed25519MessageHex);
  assert.equal(hex(te.encode(DOMAIN)), V.valid.mlDsaContextHex);
  const env = JSON.parse(V.valid.envelope);
  assert.equal(env.statement, V.valid.statementText);
  assert.equal(hex(Buffer.from(env.sigs[0].sig, "base64")), V.valid.signatures.ed25519);
  assert.equal(hex(Buffer.from(env.sigs[1].sig, "base64")), V.valid.signatures["ml-dsa-65"]);
  for (const [p, b] of Object.entries(r.files)) assert.equal(await sha256(b), r.statement.files[p]);
});

test("pqx package: every rejection vector gives its exact code", async () => {
  assert.ok(V.reject.length >= 57, "too few rejection vectors");
  for (const r of V.reject) assert.equal(await code(() => verifyPackageV1(r.envelope, optsFor(r.opts))), r.error, r.name);
});

test("pqx package: the vector file is what the generator makes", () => {
  execFileSync(process.execPath, [join(spike, "tools/pqx-package-vectors.mjs"), "--check"], { stdio: "pipe" });
});

test("pqx package: resolveKey is required; the envelope never supplies keys", async () => {
  assert.equal(await code(() => verifyPackageV1(V.valid.envelope, {})), "PQX_ERR_MALFORMED_PAYLOAD");
  assert.equal(await code(() => verifyPackageV1(V.valid.envelope, { resolveKey: async () => "not bytes" })), "PQX_ERR_REVOKED_OR_UNTRUSTED");
  // The resolver is told which publisher and history point it answers for.
  const seen = [];
  await verifyPackageV1(V.valid.envelope, { resolveKey: async (q) => { seen.push(q); return resolver()(q); } });
  const S = JSON.parse(V.valid.statementText);
  assert.deepEqual(seen.map((q) => [q.alg, q.publisher, q.seq, q.head]), S.keys.map((k) => [k.alg, S.publisher, S.lineage.seq, S.lineage.head]));
  // A PqxError from the resolver passes through (3b uses it for a missing offline proof).
  assert.equal(await code(() => verifyPackageV1(V.valid.envelope, { resolveKey: async () => { throw new PqxError("PQX_ERR_OFFLINE_PROOF_MISSING"); } })), "PQX_ERR_OFFLINE_PROOF_MISSING");
  assert.equal(await code(() => verifyPackageV1(V.valid.envelope, { ...optsFor(), policyFloor: "v9" })), "PQX_ERR_MALFORMED_PAYLOAD");
});

test("pqx package: device checks pass when they should", async () => {
  const S = JSON.parse(V.valid.statementText);
  assert.equal((await verifyPackageV1(V.valid.envelope, { ...optsFor(), policyFloor: "v1-hybrid" })).policy, "v1-hybrid");
  assert.equal((await verifyPackageV1(V.valid.envelope, { ...optsFor(), installedVersion: "0.0.1", expectedPublisher: S.publisher, expectedAppId: S.app.id })).app.id, S.app.id);
});

// Small seeded PRNG (mulberry32), so a failing mutation can be reproduced from the seed printed.
const prng = (seed) => () => { seed |= 0; seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };

test("pqx package: odd inputs are refused with PQX codes only", async () => {
  for (const t of [undefined, null, 42, "", "{", "[]", "null", '{"format":"pwx/1"}', V.valid.envelope + " x"])
    assert.equal(await code(() => verifyPackageV1(t, optsFor())), "PQX_ERR_MALFORMED_PAYLOAD", String(t).slice(0, 20));
  // Random single-character mutations of the valid envelope: never accepted unless the bytes that
  // matter are unchanged, and always a PqxError otherwise.
  const src = V.valid.envelope, seed = Number(process.env.PQX_FUZZ_SEED ?? Date.now() % 2 ** 31), rnd = prng(seed);
  for (let i = 0; i < 300; i++) {
    const at = Math.floor(rnd() * src.length);
    const c = String.fromCharCode(32 + Math.floor(rnd() * 95));
    const m = src.slice(0, at) + c + src.slice(at + 1);
    if (m === src) continue;
    try { await verifyPackageV1(m, optsFor()); assert.fail(`mutation at ${at} accepted (PQX_FUZZ_SEED=${seed})`); }
    catch (e) { if (!(e instanceof PqxError)) throw e; }
  }
});

test("pqx package: sign, then verify (hedged signatures, fresh keys)", async () => {
  const S = JSON.parse(V.valid.statementText);
  const ed = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey)), mlRaw = publicKeyFromSeed("ml-dsa-65", seed);
  S.keys = [{ alg: "ed25519", kid: await keyIdV1("ed25519", edRaw) }, { alg: "ml-dsa-65", kid: await keyIdV1("ml-dsa-65", mlRaw) }];
  const files = Object.fromEntries(Object.entries(JSON.parse(V.valid.envelope).files).map(([p, b]) => [p, new Uint8Array(Buffer.from(b, "base64"))]));
  const env = await signPackage({ statement: S, files, keys: { ed25519: ed, "ml-dsa-65": seed } });
  assert.equal(JSON.parse(env).format, FORMAT);
  const keys = { [S.keys[0].kid]: edRaw, [S.keys[1].kid]: mlRaw };
  const r = await verifyPackageV1(env, { resolveKey: async ({ kid }) => keys[kid] ?? null });
  assert.equal(r.app.id, S.app.id);
  // The signer refuses a key that isn't the one the statement names, and files that don't match.
  const other = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  assert.equal(await code(() => signPackage({ statement: S, files, keys: { ed25519: other, "ml-dsa-65": seed } })), "PQX_ERR_MALFORMED_PAYLOAD");
  const bad = { ...files, [S.app.entry]: te.encode("x") };
  assert.equal(await code(() => signPackage({ statement: S, files: bad, keys: { ed25519: ed, "ml-dsa-65": seed } })), "PQX_ERR_HASH_MISMATCH");
  assert.equal(await code(() => signPackage({ statement: { ...S, policy: "v0" }, files, keys: { ed25519: ed, "ml-dsa-65": seed } })), "PQX_ERR_MALFORMED_PAYLOAD");
  assert.ok(seed.some((b) => b !== 0), "the caller's seed is left as it was");
});

test("pqx package: statementBytes is canonical and checked", () => {
  const S = JSON.parse(V.valid.statementText);
  assert.equal(hex(statementBytes(S).bytes), V.valid.canonicalHex);
  assert.throws(() => statementBytes({ ...S, extra: 1 }), (e) => e.code === "PQX_ERR_MALFORMED_PAYLOAD");
});

test("pqx package: the v0 path refuses a v1 envelope", async () => {
  await assert.rejects(() => verifyPackage(V.valid.envelope), (e) => e.code === "package");
});

test("pqx package: tools/pack.mjs keygen-v1 and pack-v1 make a package that verifies", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pqx-pack-"));
  try {
    const pack = (...a) => execFileSync(process.execPath, [join(spike, "tools/pack.mjs"), ...a], { cwd: spike, stdio: "pipe" }).toString();
    pack("keygen-v1", join(dir, "keys"));
    const keys = JSON.parse(readFileSync(join(dir, "keys/public.json"), "utf8"));
    writeFileSync(join(dir, "keys/identity.json"), JSON.stringify({ publisher: "pwx1:" + "E".repeat(43), lineage: { seq: 0, head: "A".repeat(43) } }));
    pack("pack-v1", join(spike, "apps/notes"), join(spike, "apps/notes/manifest.template.json"), join(dir, "keys"), join(dir, "notes.pwx1.json"));
    const env = readFileSync(join(dir, "notes.pwx1.json"), "utf8");
    const byKid = Object.fromEntries(keys.keys.map((k) => [k.kid, H(k.publicKeyHex)]));
    const r = await verifyPackageV1(env, { resolveKey: async ({ kid, publisher }) => publisher === "pwx1:" + "E".repeat(43) ? byKid[kid] ?? null : null });
    assert.equal(r.publisher, "pwx1:" + "E".repeat(43));
    assert.deepEqual(r.statement.keys.map((k) => k.kid), keys.keys.map((k) => k.kid));
    // Refusals: keys never overwritten, never packed, never readable by others; no symlinks.
    assert.throws(() => pack("keygen-v1", join(dir, "keys")), /never overwritten/);
    const app = join(dir, "app"); cpSync(join(spike, "apps/notes"), app, { recursive: true });
    assert.match(pack("pack-v1", app, join(app, "manifest.template.json"), join(dir, "keys"), join(dir, "x.json")), /wrote/);   // a clean copy packs
    cpSync(join(dir, "keys"), join(app, "keys"), { recursive: true });
    assert.throws(() => pack("pack-v1", app, join(app, "manifest.template.json"), join(app, "keys"), join(dir, "x.json")), /inside the app folder/);
    rmSync(join(app, "keys"), { recursive: true });
    symlinkSync("/etc/hostname", join(app, "link.txt"));
    assert.throws(() => pack("pack-v1", app, join(app, "manifest.template.json"), join(dir, "keys"), join(dir, "x.json")), /symlinks aren't followed/);
    rmSync(join(app, "link.txt"));
    chmodSync(join(dir, "keys/ml-dsa-65.seed"), 0o644);
    assert.throws(() => pack("pack-v1", app, join(app, "manifest.template.json"), join(dir, "keys"), join(dir, "x.json")), /readable by others/);
    chmodSync(join(dir, "keys/ml-dsa-65.seed"), 0o600);
    writeFileSync(join(dir, "keys/ml-dsa-65.seed"), "zz".repeat(32), { mode: 0o600 });
    assert.throws(() => pack("pack-v1", app, join(app, "manifest.template.json"), join(dir, "keys"), join(dir, "x.json")), /not a 32-byte hex seed/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
