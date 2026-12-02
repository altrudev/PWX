#!/usr/bin/env node
// Runs a PWX log as a folder of static files that any web host can serve.
//   node tools/pwx-log.mjs init     <dir> <origin>                 new log (key: $PWX_KEYS/log-key.json)
//   node tools/pwx-log.mjs append   <dir> <origin> <entries.json>  add signed entries [{ entry, sig }]
//   node tools/pwx-log.mjs release  <dir> <origin> <pkg.pwx.json> <publisher-key.json>
//                                       log a package's release, signed by its publisher key
//                                       (does nothing if that exact release is already logged)
//   node tools/pwx-log.mjs withdraw <dir> <origin> <pkg.pwx.json> <publisher-key.json> withdrawn|revoked [message] [replacement]
//                                       log that a release is withdrawn (bug, replaced) or revoked (unsafe),
//                                       signed by its publisher key (M4 section 5a); then run publish and status
//   node tools/pwx-log.mjs status   <dir> <trust.json> [out]
//                                       write <dir>/status.json: every withdrawal, revocation and publisher key event,
//                                       each with its inclusion proof against the witnessed checkpoint (loaders download it whole)
//   node tools/pwx-log.mjs key create  <dir> <origin> <author-key.json> <recovery-key.json>
//                                       start the author's key history (M4 section 4): the author key and a commitment
//                                       to the recovery key, which then goes offline (print it, password manager)
//   node tools/pwx-log.mjs key rotate  <dir> <origin> <active-key.json> <new-key.json> [retire]
//                                       trust a new signing key, 7 days after it's logged; "retire" also retires the signing key then
//   node tools/pwx-log.mjs key recover <dir> <origin> <recovery-key.json> <new-key.json> <next-recovery-key.json> <compromised-since ISO time>
//                                       after a theft: cut off every key from that time, cancel pending rotations,
//                                       trust the new key at once, and commit to the next recovery key
//   node tools/pwx-log.mjs publish  <dir> <origin> <witness-url>...
//                                       get each witness to co-sign the current checkpoint
//                                       (c2sp.org/tlog-witness) and write the co-signatures in
//   node tools/pwx-log.mjs receipt  <dir> <trust.json> <pkg.pwx.json> [out]
//                                       add the log receipt to a package (needs a witnessed checkpoint),
//                                       with the checkpoint's FreeTSA stamp if stamps/<size>.json exists
//   node tools/pwx-log.mjs trust    <origin> <witness name>=<witness key file>...
//                                       the settings a loader pins (keys, quorum)
//   node tools/pwx-log.mjs stamp    <dir> <origin>
//                                       get FreeTSA to time-stamp the current checkpoint (docs/TIME-STAMPS.md):
//                                       writes <dir>/stamps/<size>.json and <dir>/stamps/latest; each stamp
//                                       covers the one before. Only a hash leaves; FreeTSA sees the host's IP.
//                                       Tests only: PWX_TSA_URL and PWX_TSA_ROOTS (a PEM file) pick another authority.
//   node tools/pwx-log.mjs anchor   <dir>
//                                       put the newest FreeTSA stamp into Bitcoin through the OpenTimestamps
//                                       calendars (once per stamp), and ask the calendars for the Bitcoin part of
//                                       any pending proof. Writes stamps/<size>.tstinfo (what FreeTSA signed) and
//                                       stamps/<size>.ots, a standard proof: `ots verify -f <size>.tstinfo <size>.ots`.
//                                       Each FreeTSA stamp covers the one before, so the newest proof anchors them all.
//                                       Only hashes leave; calendars see the host's IP. Run it again later: Bitcoin
//                                       takes a few hours. Tests only: PWX_OTS_CALENDARS (comma-separated).
//   node tools/pwx-log.mjs check-stamps <dir> [--offline]
//                                       monitor: check every stamp, the chain between them, and each Bitcoin proof
//                                       against block headers from two of three public explorers (not with --offline).
//                                       Exit 1: a problem (wrong proof, clocks disagree); 3: explorers didn't confirm yet.
// Each witness's last co-signed size is kept next to the folder, in <dir>.witnesses.json (not served).
import { readFile, writeFile, rename, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join, dirname, basename } from "node:path";
import { canonicalize, sha256, strictParse } from "../lib/pwx-verify.mjs";
import * as N from "../lib/pwx-note.mjs";
import { checkReceipt } from "../lib/pwx-receipt.mjs";
import { checkStatus, REASONS } from "../lib/pwx-status.mjs";
import { TileReader } from "../log/tiles.mjs";
import { Log, signEntry, keyFromJwk, receipt } from "../log/log.mjs";
import { loadLog, writeFiles, fromDir, readCheckpoint } from "../log/static.mjs";
import { logKey } from "../log/devlog.mjs";
import { requestCosignature } from "../log/witness-service.mjs";
import { stamp as tsaStamp, freeTSARoots, FREETSA_URL } from "../lib/pwx-tsa.mjs";
import { statementFor, statementHash, checkStamp } from "../lib/pwx-stamp.mjs";
import { pemToDer, b64 } from "../lib/pwx-asn1.mjs";
import * as OTS from "../lib/pwx-ots.mjs";
import { checkChain as checkStampChain } from "../lib/pwx-stamp.mjs";
import { readdir } from "node:fs/promises";

const te = new TextEncoder();
const publishFiles = async (dir, log) => { await writeFiles(dir, await log.files(await log.checkpoint())); return log.leaves.length; };
// The temporary name starts with a dot, so a leftover after a crash is never uploaded (rsync --exclude='.*').
const writeAtomic = async (path, text) => { const tmp = join(dirname(path), "." + basename(path) + ".tmp"); await writeFile(tmp, text); await rename(tmp, path); };
const writeAtomicBytes = writeAtomic;

const [cmd, ...a] = process.argv.slice(2);
try {
  if (cmd === "init") {
    const [dir, origin] = a;
    if (existsSync(join(dir, "checkpoint"))) throw new Error("a log already exists there");
    console.log(`log ${origin}: size ${await publishFiles(dir, new Log(origin, await logKey()))}`);
  } else if (cmd === "append") {
    const [dir, origin, file] = a;
    // PWX_LOG_TIME_SHIFT_MS: tests play a dishonest log that backdates or postdates entries.
    const shift = Number(process.env.PWX_LOG_TIME_SHIFT_MS ?? 0);
    const log = await loadLog(dir, origin, await logKey(), () => Date.now() + shift);
    for (const signed of [].concat(strictParse(await readFile(file, "utf8")))) await log.append(signed);
    console.log(`log ${origin}: size ${await publishFiles(dir, log)} (not co-signed yet: run publish)`);
  } else if (cmd === "release") {
    const [dir, origin, pkgFile, keyFile] = a;
    const log = await loadLog(dir, origin, await logKey());
    const pkg = strictParse(await readFile(pkgFile, "utf8")), m = strictParse(pkg.manifest);
    const pub = await keyFromJwk(JSON.parse(await readFile(keyFile, "utf8")));
    if (pub.key !== pkg.sig.key) throw new Error("that key didn't sign this package");
    const body = { type: "release", author: m.author ?? m.publisher, app: m.id, version: m.version, manifest: await sha256(te.encode(canonicalize(m))) };
    const have = log.leaves.findIndex((l) => ["type", "author", "app", "version", "manifest"].every((k) => l.entry[k] === body[k]) && l.entry.signer?.key === pub.key);
    if (have >= 0) { console.log(`${m.id} ${m.version} is already logged (entry ${have})`); process.exit(0); }
    await log.append(await signEntry(pub, body));
    console.log(`logged ${m.id} ${m.version}: size ${await publishFiles(dir, log)} (not co-signed yet: run publish)`);
  } else if (cmd === "withdraw") {
    const [dir, origin, pkgFile, keyFile, reason, message, replacement] = a;
    if (!REASONS.has(reason)) throw new Error("reason must be withdrawn or revoked");
    if (message !== undefined && message.length > 140) throw new Error("message is longer than 140 characters");
    const log = await loadLog(dir, origin, await logKey());
    const pkg = strictParse(await readFile(pkgFile, "utf8")), m = strictParse(pkg.manifest);
    const pub = await keyFromJwk(JSON.parse(await readFile(keyFile, "utf8")));
    if (pub.key !== pkg.sig.key) throw new Error("that key didn't sign this package");
    const body = { type: "revoke", reason, author: m.author ?? m.publisher, app: m.id, version: m.version, manifest: await sha256(te.encode(canonicalize(m))),
      ...(message ? { message } : {}), ...(replacement ? { replacement } : {}) };
    await log.append(await signEntry(pub, body));
    console.log(`logged: ${m.id} ${m.version} ${reason}: size ${await publishFiles(dir, log)} (not co-signed yet: run publish, then status)`);
  } else if (cmd === "status") {
    const [dir, trustFile, out = join(dir, "status.json")] = a;
    const trust = JSON.parse(await readFile(trustFile, "utf8")), get = fromDir(dir);
    const text = new TextDecoder().decode(await get("checkpoint"));
    const cp = await N.verifyCheckpointNote(text, trust);
    const reader = new TileReader(get, cp.size), revocations = [], keyEvents = [], leaves = [];
    for (let i = 0; i < cp.size; i++) {
      const leaf = strictParse(new TextDecoder().decode(await reader.entry(i)));
      leaves.push(leaf);
      const list = leaf.entry?.type === "revoke" ? revocations : leaf.entry?.type === "key-event" ? keyEvents : null;
      if (!list) continue;
      list.push({ leaf, index: i, proof: (await reader.inclusionProof(i)).map((h) => btoa(String.fromCharCode(...h))) });
    }
    // Every leaf (0.5.6 loaders rebuild the tree, so nothing can be left out); revocations and
    // keyEvents with proofs for older loaders.
    const status = { checkpoint: text, leaves, revocations, keyEvents };
    const v = await checkStatus(status, [trust]);                // the loader's own check, before writing
    if (v.dropped) throw new Error(`${v.dropped} entries failed the loader's check`);
    await writeAtomic(out, JSON.stringify(status));
    console.log(`release status: ${v.entries.length} withdrawn or revoked, ${v.keyEvents.length} key events, log size ${cp.size}, written to ${out}`);
  } else if (cmd === "key") {
    // Publisher key history (M4 section 4). The loader applies the same rules (lib/pwx-keys.mjs).
    const [op, dir, origin, ...f] = a;
    const log = await loadLog(dir, origin, await logKey());
    const load = async (file) => keyFromJwk(JSON.parse(await readFile(file, "utf8")));
    const { pub, keyId } = await import("../log/log.mjs");
    let signer, body;
    if (op === "create") {
      const [authorFile, recoveryFile] = f; signer = await load(authorFile); const rec = await load(recoveryFile);
      if (rec.key === signer.key) throw new Error("the recovery key must be a different key");
      body = { type: "key-event", op, author: `ed25519:${signer.key}`, keys: [pub(signer)], recovery: await keyId(pub(rec)) };
    } else if (op === "rotate") {
      const [activeFile, newFile, retire] = f; signer = await load(activeFile); const nk = await load(newFile);
      if (retire !== undefined && retire !== "retire") throw new Error('the last argument can only be "retire"');
      body = { type: "key-event", op, author: null, add: [pub(nk)], remove: retire ? [signer.key] : [] };
    } else if (op === "recover") {
      const [recFile, newFile, nextRecFile, since] = f; signer = await load(recFile);
      const nk = await load(newFile), next = await load(nextRecFile), t = Date.parse(since ?? "");
      if (!Number.isSafeInteger(t)) throw new Error("compromised-since must be an ISO time, e.g. 2026-12-01T00:00:00Z");
      body = { type: "key-event", op, author: null, keys: [pub(nk)], recovery: await keyId(pub(next)), compromisedSince: t };
    } else throw new Error("key: create, rotate or recover");
    if (body.author === null) {
      // Which history: the one this key (or recovery key) belongs to, found in the log itself.
      const { keyState } = await import("../lib/pwx-keys.mjs");
      const events = log.leaves.filter((l) => l.entry?.type === "key-event").map((l) => ({ entry: l.entry, loggedAt: l.loggedAt }));
      const authors = [...new Set(events.filter((e) => e.entry.op === "create").map((e) => e.entry.author))];
      for (const au of authors) {
        const st = await keyState(events, au, Date.now());
        if (op === "rotate" ? [...st.keys].some(([k, r]) => k === signer.key && r.from <= Date.now() && Date.now() < r.until) : st.recovery === await keyId(pub(signer))) { body.author = au; break; }
      }
      if (!body.author) throw new Error(op === "rotate" ? "that key isn't an active key in any key history in this log" : "that isn't the committed recovery key of any key history in this log");
    }
    await log.append(await signEntry(signer, body));
    console.log(`key ${op} for ${body.author}: size ${await publishFiles(dir, log)} (not co-signed yet: run publish, then status)`);
  } else if (cmd === "publish") {
    const [dir, origin, ...witnesses] = a;
    const get = fromDir(dir), lk = await logKey();
    const cp = await readCheckpoint(get, { name: origin, key: lk.key });
    const reader = new TileReader(get, cp.size);
    const sizesFile = dir.replace(/\/+$/, "") + ".witnesses.json";
    const sizes = existsSync(sizesFile) ? JSON.parse(await readFile(sizesFile, "utf8")) : {};
    const note = N.joinNote(cp.note.body, cp.note.sigs.filter((s) => s.name === origin).map((s) => s.line));
    const lines = [];
    for (const url of witnesses) {
      try {
        const { line } = await requestCosignature(url, note, reader, sizes[url] ?? 0);
        lines.push(line); sizes[url] = cp.size;
      } catch (e) { console.error(`pwx-log: ${e.message}`); }
    }
    await writeAtomic(sizesFile, JSON.stringify(sizes, null, 2));
    await writeAtomic(join(dir, "checkpoint"), note + lines.join(""));
    console.log(`log ${origin}: size ${cp.size}, ${lines.length} of ${witnesses.length} witnesses co-signed`);
    if (lines.length < witnesses.length) process.exit(1);
  } else if (cmd === "receipt") {
    const [dir, trustFile, pkgFile, out = pkgFile] = a;
    const trust = JSON.parse(await readFile(trustFile, "utf8")), get = fromDir(dir);
    const text = new TextDecoder().decode(await get("checkpoint"));
    const cp = await N.verifyCheckpointNote(text, trust);
    const pkg = strictParse(await readFile(pkgFile, "utf8")), m = strictParse(pkg.manifest);
    const want = await sha256(te.encode(canonicalize(m)));
    const reader = new TileReader(get, cp.size);
    for (let i = cp.size - 1; i >= 0; i--) {
      const leaf = strictParse(new TextDecoder().decode(await reader.entry(i)));
      const e = leaf.entry;
      if (e.type !== "release" || e.app !== m.id || e.version !== m.version || e.manifest !== want || e.signer?.key !== pkg.sig.key) continue;
      const proof = (await reader.inclusionProof(i)).map((h) => btoa(String.fromCharCode(...h)));
      const r = { leaf, index: i, proof, checkpoint: text };
      // The checkpoint's FreeTSA stamp, if `stamp` has taken one (run it before receipt).
      const stampFile = join(dir, "stamps", `${cp.size}.json`);
      if (existsSync(stampFile)) r.stamp = strictParse(await readFile(stampFile, "utf8"));
      const v = await checkReceipt(r, m, pkg.sig.key, trust, process.env.PWX_TSA_ROOTS ? pemToDer(await readFile(process.env.PWX_TSA_ROOTS, "utf8")) : undefined);
      if (v.stampError) throw new Error(`stamps/${cp.size}.json doesn't check: ${v.stampError}`);
      await writeFile(out, JSON.stringify({ ...pkg, receipt: r }));
      console.log(`receipt added: ${m.id} ${m.version}, entry ${i} of ${cp.size}, ${cp.cosigned.length} witness(es)${v.stampedAt ? `, stamped ${new Date(v.stampedAt).toISOString()}` : ", no time stamp"}`);
      process.exit(0);
    }
    throw new Error(`${m.id} ${m.version} isn't in the log at size ${cp.size}`);
  } else if (cmd === "stamp") {
    const [dir, origin] = a;
    const get = fromDir(dir), lk = await logKey();
    const cp = await readCheckpoint(get, { name: origin, key: lk.key });
    const body = N.checkpointBody(cp.origin, cp.size, cp.root);
    const sdir = join(dir, "stamps"), latestFile = join(sdir, "latest");
    const roots = process.env.PWX_TSA_ROOTS ? pemToDer(await readFile(process.env.PWX_TSA_ROOTS, "utf8")) : freeTSARoots();
    let prevTst = null, prevTime = 0;
    if (existsSync(sdir) && !existsSync(latestFile)) throw new Error(`${sdir} exists without "latest": not starting a new chain over old stamps`);
    if (existsSync(latestFile)) {
      const last = strictParse(await readFile(join(sdir, `${Number(await readFile(latestFile, "utf8"))}.json`), "utf8"));
      const c = await checkStamp(last, undefined, roots);
      if (c.body === body) { console.log(`checkpoint ${cp.size} is already stamped (${new Date(c.time).toISOString()})`); process.exit(0); }
      if (c.origin !== cp.origin || c.size > cp.size) throw new Error("the last stamp is for another log or a bigger tree");
      if (c.size === cp.size) throw new Error(`the tree at size ${cp.size} changed since it was stamped: a fork; not overwriting the stamp`);
      prevTst = c.tstInfo; prevTime = c.time;
    }
    if (existsSync(join(sdir, `${cp.size}.json`))) throw new Error(`stamps/${cp.size}.json exists but isn't the latest stamp: not overwriting it`);
    const statement = await statementFor(body, prevTst);
    const s = await tsaStamp(await statementHash(statement), { url: process.env.PWX_TSA_URL ?? FREETSA_URL, roots });
    const st = { v: 1, statement, tsa: b64(s.token) };
    await checkStamp(st, body, roots);                         // the loader's own check, before writing
    // The log's clock must not run ahead of the outside clock (LOG-SPIKE.md point 6). Allow 5 minutes.
    const newest = cp.size ? strictParse(new TextDecoder().decode(await new TileReader(get, cp.size).entry(cp.size - 1))).loggedAt : 0;
    if (newest > s.time + 300000) throw new Error(`entry ${cp.size - 1} is dated ${new Date(newest).toISOString()}, after FreeTSA's ${new Date(s.time).toISOString()}: the log's clock is ahead`);
    if (s.time < prevTime) throw new Error("FreeTSA's time is before the last stamp's");
    await mkdir(sdir, { recursive: true });
    await writeAtomic(join(sdir, `${cp.size}.json`), JSON.stringify(st));
    await writeAtomic(latestFile, `${cp.size}\n`);
    console.log(`stamped checkpoint ${cp.size}: existed by ${new Date(s.time).toISOString()} (FreeTSA serial ${s.serial.toString(16)})`);
  } else if (cmd === "anchor") {
    const [dir] = a;
    const sdir = join(dir, "stamps"), roots = process.env.PWX_TSA_ROOTS ? pemToDer(await readFile(process.env.PWX_TSA_ROOTS, "utf8")) : freeTSARoots();
    if (!existsSync(join(sdir, "latest"))) throw new Error("no FreeTSA stamp yet: run stamp first");
    const latest = Number(await readFile(join(sdir, "latest"), "utf8"));
    const calendars = process.env.PWX_OTS_CALENDARS ? process.env.PWX_OTS_CALENDARS.split(",") : OTS.DEFAULT_CALENDARS;
    const testOrigins = process.env.PWX_OTS_CALENDARS ? calendars.map((c) => new URL(c).origin) : [];
    const allow = (u) => { try { if (testOrigins.includes(new URL(u).origin)) return true; } catch { return false; } return OTS.allowedCalendar(u); };
    const otsFile = (n) => join(sdir, `${n}.ots`);
    // The stamp a proof is for, checked: what FreeTSA signed for stamps/<n>.json.
    const tstOf = async (n) => {
      const c = await checkStamp(strictParse(await readFile(join(sdir, `${n}.json`), "utf8")), undefined, roots);
      if (c.size !== n) throw new Error(`stamps/${n}.json is the stamp for size ${c.size}`);
      return c.tstInfo;
    };
    // 1. Submit the newest stamp, once.
    if (!existsSync(otsFile(latest))) {
      const tst = await tstOf(latest);
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", tst));
      let tree = null;
      for (const cal of calendars) {
        try {
          const t = await OTS.submit(cal, digest);
          if (!tree) tree = t; else if (!(await OTS.mergeChecked(tree, tree, t))) throw new Error("its proof doesn't fit with the others (too big)");
          console.log(`submitted stamp ${latest} to ${cal}`);
        } catch (e) { console.error(`pwx-log: ${cal}: ${e.message}`); }
      }
      if (!tree) throw new Error("no OpenTimestamps calendar answered");
      await writeAtomicBytes(join(sdir, `${latest}.tstinfo`), tst);
      await writeAtomicBytes(otsFile(latest), OTS.toFile(tree));
    }
    // 2. Ask for the Bitcoin part of every pending attestation whose own branch has none yet. A
    //    Bitcoin attestation from one calendar doesn't stop the others: it may be wrong, and
    //    check-stamps decides against real block headers.
    let done = 0, waiting = 0, broken = 0;
    for (const f of (await readdir(sdir)).filter((f) => /^\d+\.ots$/.test(f))) {
      const n = Number(f.slice(0, -4));
      try {
        const tst = await tstOf(n);
        if (OTS.hex(new Uint8Array(await readFile(join(sdir, `${n}.tstinfo`)))) !== OTS.hex(tst)) throw new Error(`${n}.tstinfo isn't what FreeTSA signed for stamp ${n}`);
        const { digest, node } = await OTS.parseFile(new Uint8Array(await readFile(otsFile(n))));
        if (OTS.hex(digest) !== OTS.hex(new Uint8Array(await crypto.subtle.digest("SHA-256", tst)))) throw new Error(`${f} isn't for ${n}.tstinfo`);
        let changed = false, open = 0;
        for (const p of OTS.attestations(node).filter((x) => x.kind === "pending")) {
          const at = OTS.find(node, p.msg);
          if (OTS.attestations(at).some((x) => x.kind === "bitcoin")) continue;
          open++;
          try {
            if (await OTS.mergeChecked(node, OTS.find(node, p.msg), await OTS.upgrade(p, { allow }))) { changed = true; open--; }
            else console.error(`pwx-log: ${p.uri}: its upgrade doesn't fit in the proof (too big); ignored`);
          } catch (e) { if (!(e instanceof OTS.NotYet)) console.error(`pwx-log: ${p.uri}: ${e.message}`); }
        }
        if (changed) {
          await writeAtomicBytes(otsFile(n), OTS.toFile(node)); done++;
          console.log(`stamp ${n}: in Bitcoin by its calendar's account (block ${[...new Set(OTS.attestations(node).filter((x) => x.kind === "bitcoin").map((x) => x.height))].join(", ")}); check-stamps confirms it`);
        } else if (open) waiting++;
      } catch (e) { broken++; console.error(`pwx-log: stamps/${f}: ${e.message}`); }
    }
    console.log(`OpenTimestamps: ${done} upgraded, ${waiting} still waiting for a Bitcoin block${broken ? `, ${broken} broken` : ""}`);
    if (broken) process.exit(1);
  } else if (cmd === "check-stamps") {
    const [dir, flag] = a;
    const sdir = join(dir, "stamps"), roots = process.env.PWX_TSA_ROOTS ? pemToDer(await readFile(process.env.PWX_TSA_ROOTS, "utf8")) : freeTSARoots();
    const sizes = (await readdir(sdir)).filter((f) => /^\d+\.json$/.test(f)).map((f) => Number(f.slice(0, -5))).sort((x, y) => x - y);
    const stamps = await Promise.all(sizes.map(async (n) => strictParse(await readFile(join(sdir, `${n}.json`), "utf8"))));
    const checked = await checkStampChain(stamps, roots);
    checked.forEach((c, i) => { if (c.size !== sizes[i]) throw new Error(`stamps/${sizes[i]}.json is the stamp for size ${c.size}`); });
    const headers = flag === "--offline" ? null : OTS.defaultHeaders();
    let problems = 0, unconfirmed = 0;
    for (const c of checked) {
      let line = `size ${c.size}: FreeTSA ${new Date(c.time).toISOString()}`;
      try {
        if (existsSync(join(sdir, `${c.size}.ots`))) {
          const { digest, node } = await OTS.parseFile(new Uint8Array(await readFile(join(sdir, `${c.size}.ots`))));
          const want = new Uint8Array(await crypto.subtle.digest("SHA-256", c.tstInfo));
          const heights = [...new Set(OTS.attestations(node).filter((x) => x.kind === "bitcoin").map((x) => x.height))];
          if (OTS.hex(digest) !== OTS.hex(want)) { line += "; PROBLEM: the Bitcoin proof is for something else"; problems++; }
          else if (!heights.length) line += "; Bitcoin: pending";
          else if (!headers) line += `; Bitcoin: block ${heights.join(", ")} (headers not checked offline)`;
          else {
            try {
              const h = await OTS.confirm(node, headers);
              line += `; Bitcoin block ${h.height}, ${new Date(h.time).toISOString()}`;
              // Block times can run up to 2 hours fast; a block much older than the FreeTSA time is wrong.
              if (h.time + 2 * 3600000 < c.time) { line += " (PROBLEM: before the FreeTSA time; one of the clocks is wrong)"; problems++; }
            } catch (e) {
              if (e instanceof OTS.ProofError) { line += `; PROBLEM: the Bitcoin proof is wrong: ${e.message}`; problems++; }
              else { line += `; Bitcoin not confirmed yet: ${e.message}`; unconfirmed++; }
            }
          }
        }
      } catch (e) { line += `; PROBLEM: ${e.message}`; problems++; }
      console.log(line);
    }
    console.log(`${checked.length} stamps, chain intact${problems ? `, ${problems} problem(s)` : ""}${unconfirmed ? `, ${unconfirmed} not confirmed (explorers unreachable or disagreeing: try again)` : ""}`);
    if (problems) process.exit(1);
    if (unconfirmed) process.exit(3);
  } else if (cmd === "trust") {
    const [origin, ...ws] = a;
    const lk = await logKey(), witnesses = [];
    for (const w of ws) {
      const [name, file] = w.split("=");
      witnesses.push({ name, key: (await keyFromJwk(JSON.parse(await readFile(file, "utf8")))).key });
    }
    console.log(JSON.stringify({ origin, log: { name: origin, key: lk.key }, witnesses, quorum: witnesses.length,
      vkeys: { log: await N.vkey(origin, N.ED25519, lk.key), witnesses: await Promise.all(witnesses.map((w) => N.vkey(w.name, N.COSIG_V1, w.key))) } }, null, 2));
  } else {
    console.error("usage: pwx-log.mjs init|append|release|withdraw|publish|status|receipt|trust|stamp|anchor|check-stamps ... (see the top of this file)"); process.exit(2);
  }
} catch (err) {
  console.error(`pwx-log: ${err.message}`); process.exit(1);
}
