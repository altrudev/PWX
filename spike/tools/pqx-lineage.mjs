#!/usr/bin/env node
// PQX-03 slice 3b: a publisher's v1 key events (lib/pqx/lineage.mjs), as log entries for
// `node tools/pwx-log.mjs append <dir> <origin> <entry.json>`.
//
//   node tools/pqx-lineage.mjs keygen-recovery <recdir>
//       an SLH-DSA-SHA2-128s recovery key (D7): slh-dsa-sha2-128s.seed (mode 600) and public.json.
//       Keep it offline; only its key ID is published.
//   node tools/pqx-lineage.mjs genesis <keydir> <recdir> <out.json>
//       a new publisher (pwx1: name). <keydir> from `pack.mjs keygen-v1`.
//   node tools/pqx-lineage.mjs upgrade <v0-key.jwk> <keydir> <recdir> <out.json> [--author ed25519:…]
//       move a v0 publisher to hybrid (in effect 7 days after it's logged). The v0 key signs it;
//       --author when that key isn't the one that began the v0 history.
//   node tools/pqx-lineage.mjs rotate <keydir> <newkeydir> <out.json>
//       new everyday keys (in effect 7 days after it's logged).
//   node tools/pqx-lineage.mjs recover <identity.json> <recdir> <newkeydir> <newrecdir> <out.json> [--since <ISO date>]
//       after a theft: in effect at once; cuts every earlier key off from --since (default: now).
//       It outranks events still waiting at its place (a thief's rotation). If a thief's event
//       already took effect, chain after the logged one: --seq <its seq + 1> --prev <its head>.
//   node tools/pqx-lineage.mjs confirm <keydir>
//       after the entry is in the log: identity.pending.json becomes identity.json.
//
// rotate also takes --seq/--prev. Each command writes identity.pending.json ({ publisher,
// lineage: { seq, head }, recovery }) into the folder of the new keys; `confirm` it once the entry
// is logged, so pack-v1 never binds a package to an event the log doesn't have.
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync, statSync, rmSync } from "node:fs";
import { join } from "node:path";
import { strictParse } from "../lib/pwx-verify.mjs";
import { signKeyEvent, RECOVERY_ALG } from "../lib/pqx/lineage.mjs";
import { keyIdV1 } from "../lib/pqx/registry.mjs";
import { publicKeyFromSeed } from "../lib/pqx/provider.mjs";

const [cmd, ...rest] = process.argv.slice(2);
const flags = {}, args = [];
for (let i = 0; i < rest.length; i++) rest[i].startsWith("--") ? (flags[rest[i].slice(2)] = rest[++i]) : args.push(rest[i]);
const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("");
const b64 = (u) => { let s = ""; for (const x of u) s += String.fromCharCode(x); return btoa(s); };
const json = (p) => strictParse(readFileSync(p, "utf8"));

function checkPrivate(path) { if (statSync(path).mode & 0o077) throw new Error(`${path} is readable by others; chmod 600 it first`); }
function readSeed(path, n) {
  checkPrivate(path);
  const h = readFileSync(path, "utf8").trim();
  if (!new RegExp(`^[0-9a-f]{${2 * n}}$`).test(h)) throw new Error(`${path} is not a ${n}-byte hex seed`);
  return Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
}
async function edPair(jwkPath) {
  checkPrivate(jwkPath);
  const jwk = JSON.parse(readFileSync(jwkPath, "utf8"));
  return { privateKey: await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]),
           publicKey: await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, true, ["verify"]) };
}
// A hybrid key folder (pack.mjs keygen-v1): the signers and the public keys for a statement.
async function hybrid(dir) {
  const ed = await edPair(join(dir, "ed25519.jwk")), seed = readSeed(join(dir, "ml-dsa-65.seed"), 32);
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey)), mlRaw = publicKeyFromSeed("ml-dsa-65", seed);
  return { ed, signers: [{ alg: "ed25519", key: ed }, { alg: "ml-dsa-65", key: seed }],
    keys: [{ alg: "ed25519", key: b64(edRaw) }, { alg: "ml-dsa-65", key: b64(mlRaw) }] };
}
async function recovery(dir) {
  const seed = readSeed(join(dir, `${RECOVERY_ALG}.seed`), 48), raw = publicKeyFromSeed(RECOVERY_ALG, seed);
  return { seed, raw, kid: await keyIdV1(RECOVERY_ALG, raw) };
}
const base = (o) => ({ v: 1, type: "publisher-key-event", policy: "v1-hybrid", ...o });
function write(out, r, identityDir, recoveryKid, seq) {
  writeFileSync(out, JSON.stringify(r.signed) + "\n", { flag: "wx" });
  writeFileSync(join(identityDir, "identity.pending.json"), JSON.stringify({ publisher: r.name, lineage: { seq, head: r.head }, recovery: recoveryKid }, null, 2) + "\n");
  console.log(`wrote ${out} (${r.signed.entry.statement.match(/"op":"([^"]+)"/)[1]}, ${r.name}, seq ${seq}); log it, then: pqx-lineage.mjs confirm ${identityDir}`);
}
const wipe = (...xs) => { for (const x of xs) for (const s of x?.signers ?? [x]) if (s?.key instanceof Uint8Array) s.key.fill(0); else if (s instanceof Uint8Array) s.fill(0); };
// Where the new event goes: after identity.json's event, unless --seq and --prev say otherwise.
function place(id) {
  if ((flags.seq === undefined) !== (flags.prev === undefined)) throw new Error("--seq and --prev go together");
  return flags.seq !== undefined ? { seq: Number(flags.seq), prev: flags.prev } : { seq: id.lineage.seq + 1, prev: id.lineage.head };
}
const need = (n, usage) => { if (args.length !== n) { console.error(`usage: node tools/pqx-lineage.mjs ${usage}`); process.exit(2); } };

if (cmd === "keygen-recovery") {
  need(1, "keygen-recovery <recdir>");
  const [dir] = args, files = [`${RECOVERY_ALG}.seed`, "public.json"];
  if (files.some((f) => existsSync(join(dir, f)))) { console.error(`${dir} already has a recovery key; keys are never overwritten`); process.exit(1); }
  mkdirSync(dir, { recursive: true, mode: 0o700 }); chmodSync(dir, 0o700);
  try {
    const seed = crypto.getRandomValues(new Uint8Array(48));
    writeFileSync(join(dir, files[0]), hex(seed) + "\n", { mode: 0o600, flag: "wx" });
    const raw = publicKeyFromSeed(RECOVERY_ALG, seed); seed.fill(0);
    writeFileSync(join(dir, files[1]), JSON.stringify({ alg: RECOVERY_ALG, kid: await keyIdV1(RECOVERY_ALG, raw), publicKeyHex: hex(raw) }, null, 2) + "\n", { flag: "wx" });
  } catch (e) { for (const f of files) rmSync(join(dir, f), { force: true }); throw e; }
  console.log("wrote", dir, "(keep it offline)");
} else if (cmd === "genesis") {
  need(3, "genesis <keydir> <recdir> <out.json>");
  const [keyDir, recDir, out] = args, k = await hybrid(keyDir), rec = await recovery(recDir);
  const r = await signKeyEvent({ statement: base({ publisher: null, seq: 0, prev: null, op: "genesis", keys: k.keys, recovery: rec.kid }), signers: k.signers, submitter: k.ed });
  wipe(k, rec.seed);
  write(out, r, keyDir, rec.kid, 0);
} else if (cmd === "upgrade") {
  need(4, "upgrade <v0-key.jwk> <keydir> <recdir> <out.json> [--author ed25519:…]");
  const [v0Path, keyDir, recDir, out] = args, v0 = await edPair(v0Path), k = await hybrid(keyDir), rec = await recovery(recDir);
  const v0Key = b64(new Uint8Array(await crypto.subtle.exportKey("raw", v0.publicKey)));
  const r = await signKeyEvent({ statement: base({ publisher: flags.author ?? `ed25519:${v0Key}`, seq: 0, prev: null, op: "v0-to-hybrid-upgrade", keys: k.keys, recovery: rec.kid, v0: { key: v0Key } }),
    signers: [{ alg: "ed25519", key: v0 }, ...k.signers], submitter: v0 });
  wipe(k, rec.seed);
  write(out, r, keyDir, rec.kid, 0);
} else if (cmd === "rotate") {
  need(3, "rotate <keydir> <newkeydir> <out.json>");
  const [oldDir, newDir, out] = args, id = json(join(oldDir, "identity.json")), from = await hybrid(oldDir), to = await hybrid(newDir);
  const { seq, prev } = place(id);
  const r = await signKeyEvent({ statement: base({ publisher: id.publisher, seq, prev, op: "hybrid-rotation", keys: to.keys, recovery: id.recovery }),
    signers: [...from.signers, ...to.signers], submitter: from.ed });
  wipe(from, to);
  write(out, r, newDir, id.recovery, seq);
} else if (cmd === "recover") {
  need(5, "recover <identity.json> <recdir> <newkeydir> <newrecdir> <out.json> [--since <ISO date>]");
  const [idPath, recDir, newDir, newRecDir, out] = args, id = json(idPath), rec = await recovery(recDir), to = await hybrid(newDir), next = await recovery(newRecDir);
  const since = flags.since ? Date.parse(flags.since) : Date.now();
  if (!Number.isSafeInteger(since)) throw new Error("--since: not a date");
  const { seq, prev } = place(id);
  const r = await signKeyEvent({ statement: base({ publisher: id.publisher, seq, prev, op: "recovery", keys: to.keys, recovery: next.kid, recoveryKey: b64(rec.raw), compromisedSince: since }),
    signers: [{ alg: RECOVERY_ALG, key: rec.seed }, ...to.signers], submitter: to.ed });
  wipe(to, rec.seed, next.seed);
  write(out, r, newDir, next.kid, seq);
} else if (cmd === "confirm") {
  need(1, "confirm <keydir>");
  const p = join(args[0], "identity.pending.json");
  if (!existsSync(p)) throw new Error(`${p} doesn't exist`);
  writeFileSync(join(args[0], "identity.json"), readFileSync(p)); rmSync(p);
  console.log(`${args[0]}/identity.json updated; pack-v1 can use it`);
} else {
  console.error("commands: keygen-recovery, genesis, upgrade, rotate, recover, confirm (see the top of this file)"); process.exit(2);
}
