// Test helper: writes a release status list (M4 5a) from the spike's dev log, as the public log's
// `pwx-log status` would. Steps run in order, so each list is a longer log than the one before:
//   node tests/make_status.mjs <out.json> <step,step,...> [message]
// steps: release (log Notes' release) | withdrawn | revoked (signed by Notes' publisher key)
//        | forged (a revoke of Notes signed by some other key: loaders must ignore it)
//        key history (M4 section 4), each optionally ":<days>" to date the entry that many days from now:
//        | create (the dev key's history, committing to dev-recovery-key) | rotate (dev key trusts dev-key-2)
//        | recover (dev-recovery-key cuts every key off from a day before, trusts dev-key-3)
//        | fakecreate (a create for the dev key's history signed by the thief key: loaders must ignore it)
//        post-quantum key events (PQX-03c, tools/pqx-dev.mjs):
//        | pqgenesis (the dev hybrid publisher's genesis) | upgrade (the v0 dev publisher moves to hybrid)
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalize, sha256, strictParse } from "../lib/pwx-verify.mjs";
import { Log, Witness, signEntry, keyFromJwk, newEd25519Jwk, receipt, addCosigs, pub, keyId } from "../log/log.mjs";
import { DEV, KEYS, logKey, witnessKey } from "../log/devlog.mjs";
import { devPqx } from "../tools/pqx-dev.mjs";

const [out, steps, message] = process.argv.slice(2);
const ROOT = new URL("..", import.meta.url).pathname;
const pkg = strictParse(readFileSync(join(ROOT, "packages/notes.pwx.json"), "utf8")), m = strictParse(pkg.manifest);
const hash = await sha256(new TextEncoder().encode(canonicalize(m)));
const publisher = await keyFromJwk(JSON.parse(readFileSync(join(KEYS(), "dev-key.json"), "utf8")));
// Repeatable times: entry i is logged at the start of today (UTC) + i seconds (+ its ":<days>"),
// so a list with more steps extends the earlier one, as a real log does (the loader checks that).
let shift = 0, n = 0;
const DAY0 = Math.floor(Date.now() / 86400000) * 86400000;
const log = new Log(DEV.origin, await logKey(), () => DAY0 + 1000 * n++ + shift);
const revokes = [], keyEvents = [];
const DAY = 86400000;
const kf = async (name) => keyFromJwk(JSON.parse(readFileSync(join(KEYS(), name), "utf8")));
for (const full of steps.split(",")) {
  const [step, days] = full.split(":"); shift = Number(days ?? 0) * DAY;
  if (step === "pqgenesis" || step === "upgrade") {
    const pqx = await devPqx();
    await log.append((await (step === "pqgenesis" ? pqx.genesis : pqx.upgrade).sign()).signed);
    continue;
  }
  if (["create", "rotate", "recover", "fakecreate"].includes(step)) {
    const author = `ed25519:${publisher.key}`;
    const rec = await kf("dev-recovery-key.json");
    const body = step === "create" || step === "fakecreate" ? { op: "create", keys: [pub(publisher)], recovery: await keyId(pub(rec)) }
      : step === "rotate" ? { op: "rotate", add: [pub(await kf("dev-key-2.json"))], remove: [] }
      : { op: "recover", keys: [pub(await kf("dev-key-3.json"))], recovery: await keyId(pub(await kf("dev-recovery-key-2.json"))), compromisedSince: DAY0 + shift - DAY };
    const signer = step === "create" ? publisher : step === "rotate" ? publisher : step === "recover" ? rec : await kf("thief-key.json");
    keyEvents.push(await log.append(await signEntry(signer, { type: "key-event", author, ...body })));
    continue;
  }
  if (step === "release") { await log.append(await signEntry(publisher, { type: "release", author: m.publisher, app: m.id, version: m.version, manifest: hash })); continue; }
  const key = step === "forged" ? await keyFromJwk(await newEd25519Jwk()) : publisher;
  const reason = step === "forged" ? "revoked" : step;
  // The message goes on the newest step only: an earlier entry keeps the default it was logged with,
  // so a longer list extends the shorter one (the loader refuses a log whose history changed).
  const last = full === steps.split(",").at(-1) && steps.split(",").indexOf(full) === steps.split(",").length - 1;
  const msg = last ? message : (message ? "Fixed in 1.0.1" : undefined);
  revokes.push(await log.append(await signEntry(key, { type: "revoke", reason, author: m.publisher, app: m.id, version: m.version, manifest: hash,
    ...(msg ? { message: msg } : {}) })));
}
const ws = [];
for (const name of DEV.witnesses) ws.push(new Witness(name, await witnessKey(name), log.vkey, DEV.origin));
const note = await log.checkpoint();
const cp = addCosigs(note, await Promise.all(ws.map((w) => w.cosign(note, []))));
const revocations = await Promise.all(revokes.map(async (i) => { const r = await receipt(log, i, cp); return { leaf: r.leaf, index: r.index, proof: r.proof }; }));
const keyEventsOut = await Promise.all(keyEvents.map(async (i) => { const r = await receipt(log, i, cp); return { leaf: r.leaf, index: r.index, proof: r.proof }; }));
// STATUS_HIDE=<step index>: play a host that leaves one entry out of the list (loaders must refuse it).
const leaves = log.leaves.filter((_, i) => String(i) !== process.env.STATUS_HIDE);
writeFileSync(out, JSON.stringify({ checkpoint: cp, leaves, revocations, keyEvents: keyEventsOut }));
console.log(`status: ${steps} -> size ${log.leaves.length}, ${revocations.length} revocation entries`);
