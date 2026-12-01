// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// Checkpoint time stamps (lib/pwx-stamp.mjs and `pwx-log.mjs stamp`), against a fake authority
// served over HTTP on 127.0.0.1, so no test reaches the network.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, readFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as A from "../lib/pwx-asn1.mjs";
import * as S from "../lib/pwx-stamp.mjs";
import * as F from "./fake-tsa.mjs";
import { signEntry, newKey } from "../log/log.mjs";

const run = promisify(execFile);
const spike = new URL("..", import.meta.url).pathname;
const BODY = "example.org/log\n3\n" + "A".repeat(43) + "=\n";
const auth = F.authority();
const pem = (der) => `-----BEGIN CERTIFICATE-----\n${Buffer.from(der).toString("base64")}\n-----END CERTIFICATE-----\n`;

// The fake authority over HTTP; `clock` sets the time it stamps.
let server, url, clock = () => Date.now(), refuse = false;
before(async () => {
  server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (refuse) { res.writeHead(503); return res.end(); }
      const s = new A.Seq(A.readAll(new Uint8Array(Buffer.concat(chunks))));
      s.next(A.T.INT);
      const mi = new A.Seq(s.next(A.T.SEQ)); mi.next(A.T.SEQ);
      const sum = A.octets(mi.next(A.T.OCTETS)).slice();
      const nonce = A.int(s.next(A.T.INT));
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(F.response(F.token(auth, sum, { nonce, time: clock() })));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${server.address().port}/tsr`;
});
after(() => server.close());

const tst = async (st) => (await S.checkStamp(st, undefined, [auth.root])).tstInfo;
async function stampFor(body, prevTst, time = Date.now(), o = {}) {
  const statement = await S.statementFor(body, prevTst);
  const tok = F.token(auth, await S.statementHash(statement), { time, ...o });
  return { v: 1, statement, tsa: Buffer.from(tok).toString("base64") };
}

test("a stamp dates its checkpoint body, and nothing else", async () => {
  const st = await stampFor(BODY, null);
  const c = await S.checkStamp(st, BODY, [auth.root]);
  assert.equal(c.authority, "another authority");
  assert.equal(c.size, 3); assert.equal(c.origin, "example.org/log"); assert.equal(c.prev, "none");
  await assert.rejects(S.checkStamp(st, BODY.replace("\n3\n", "\n4\n"), [auth.root]), /another checkpoint/);
  await assert.rejects(S.checkStamp({ ...st, statement: st.statement.replace("\n3\n", "\n4\n") }, undefined, [auth.root]), /different hash/);
  await assert.rejects(S.checkStamp({ ...st, extra: 1 }, BODY, [auth.root]), /malformed/);
  await assert.rejects(S.checkStamp({ ...st, v: 2 }, BODY, [auth.root]), /malformed/);
  await assert.rejects(S.checkStamp({ ...st, tsa: st.tsa + "=" }, BODY, [auth.root]), /malformed/);
  await assert.rejects(S.checkStamp(st, BODY), /pinned root/);         // pinned FreeTSA root, not the fake one
  for (const bad of ["pwx-stamp/v1\nx\n03\n" + "A".repeat(43) + "=\nprev none\n", "pwx-stamp/v2\n" + BODY + "prev none\n", "pwx-stamp/v1\n" + BODY + "prev NONE\n"]) {
    assert.throws(() => S.parseStatement(bad), /malformed/);
  }
});

test("a chain: each stamp covers the one before; breaks are refused", async () => {
  const t = Date.now();
  const a = await stampFor(BODY, null, t);
  const b = await stampFor(BODY.replace("\n3\n", "\n5\n"), await tst(a), t + 1000);
  const c = await stampFor(BODY.replace("\n3\n", "\n9\n"), await tst(b), t + 2000);
  assert.equal((await S.checkChain([a, b, c], [auth.root])).length, 3);
  await assert.rejects(S.checkChain([a, c], [auth.root]), /doesn't cover/);
  const late = await stampFor(BODY.replace("\n3\n", "\n5\n"), await tst(a), t - 1000);
  await assert.rejects(S.checkChain([a, late], [auth.root]), /times go backwards/);
  const small = await stampFor(BODY.replace("\n3\n", "\n2\n"), await tst(a), t + 1000);
  await assert.rejects(S.checkChain([a, small], [auth.root]), /sizes go backwards/);
  const fork = await stampFor(BODY.replace("A".repeat(43), "B".repeat(43)), await tst(a), t + 1000);
  await assert.rejects(S.checkChain([a, fork], [auth.root]), /fork/);
  // A copy of a token re-encoded (here: certificates in another order) still links the chain.
  const a2 = { ...a, tsa: Buffer.from(F.token(auth, await S.statementHash(a.statement), { time: t, extraCertsFirst: true })).toString("base64") };
  assert.notEqual(a2.tsa, a.tsa);
  assert.equal((await S.checkChain([a2, b], [auth.root])).length, 2);
  assert.throws(() => S.parseStatement(""), /malformed/);
  await assert.rejects(S.statementFor("x\n03\n" + "A".repeat(43) + "=\n", null), /malformed/);
});

test("pwx-log stamp: stamps new checkpoints, chains them, refuses a clock that runs ahead", async () => {
  const T = await mkdtemp(join(tmpdir(), "pwx-stamp-"));
  const env = { ...process.env, PWX_KEYS: join(T, "keys"), PWX_TSA_URL: url, PWX_TSA_ROOTS: join(T, "root.pem") };
  await writeFile(env.PWX_TSA_ROOTS, pem(auth.root));
  const dir = join(T, "log"), origin = "example.org/log";
  const log = (...args) => run("node", ["tools/pwx-log.mjs", ...args], { cwd: spike, env });
  const author = await newKey();
  const append = async (n, shift = 0) => {
    const f = join(T, `e${n}.json`);
    await writeFile(f, JSON.stringify([await signEntry(author, { type: "release", author: "t", app: "a", version: `1.0.${n}`, manifest: `m${n}` })]));
    await run("node", ["tools/pwx-log.mjs", "append", dir, origin, f], { cwd: spike, env: { ...env, PWX_LOG_TIME_SHIFT_MS: String(shift) } });
  };
  await log("init", dir, origin);
  await append(1);
  assert.match((await log("stamp", dir, origin)).stdout, /stamped checkpoint 1/);
  assert.match((await log("stamp", dir, origin)).stdout, /already stamped/);
  await append(2); await append(3);
  assert.match((await log("stamp", dir, origin)).stdout, /stamped checkpoint 3/);
  const files = (await readdir(join(dir, "stamps"))).sort();
  assert.deepEqual(files, ["1.json", "3.json", "latest"]);
  assert.equal(await readFile(join(dir, "stamps/latest"), "utf8"), "3\n");
  const chain = await Promise.all(["1.json", "3.json"].map(async (f) => JSON.parse(await readFile(join(dir, "stamps", f), "utf8"))));
  assert.equal((await S.checkChain(chain, [auth.root])).length, 2);

  // A log whose clock is an hour ahead of the outside clock gets no stamp.
  await append(4, 3600000);
  await assert.rejects(log("stamp", dir, origin), (e) => /clock is ahead/.test(e.stderr));
  assert.equal(await readFile(join(dir, "stamps/latest"), "utf8"), "3\n");

  // A stamps folder without "latest" isn't silently restarted.
  const dir2 = join(T, "log2");
  await log("init", dir2, origin);
  await (await import("node:fs/promises")).mkdir(join(dir2, "stamps"));
  await assert.rejects(log("stamp", dir2, origin), (e) => /without "latest"/.test(e.stderr));

  // The authority down: no stamp, nothing overwritten.
  refuse = true;
  await assert.rejects(log("stamp", dir, origin), (e) => /503/.test(e.stderr));
  refuse = false;
  assert.equal(await readFile(join(dir, "stamps/latest"), "utf8"), "3\n");
});

test("pwx-log anchor: OpenTimestamps for the newest stamp, upgraded once it's in a block", async () => {
  const O = await import("../lib/pwx-ots.mjs");
  const PENDING = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e], BITCOIN = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
  let inBlock = false, submitted = 0;
  const cal = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const me = `http://127.0.0.1:${cal.address().port}`;
      if (req.method === "POST" && req.url === "/digest") {
        submitted++;
        const u = new TextEncoder().encode(me);
        return res.end(Uint8Array.from([0xf0, 2, 9, 9, 0x08, 0x00, ...PENDING, u.length + 1, u.length, ...u]));
      }
      if (req.url.startsWith("/timestamp/") && inBlock) return res.end(Uint8Array.from([0x08, 0x00, ...BITCOIN, 0x03, 0xdf, 0xd5, 0x37]));
      res.writeHead(404); res.end();
    });
  });
  await new Promise((r) => cal.listen(0, "127.0.0.1", r));
  try {
    const T = await mkdtemp(join(tmpdir(), "pwx-anchor-"));
    const env = { ...process.env, PWX_KEYS: join(T, "keys"), PWX_TSA_URL: url, PWX_TSA_ROOTS: join(T, "root.pem"), PWX_OTS_CALENDARS: `http://127.0.0.1:${cal.address().port}` };
    await writeFile(env.PWX_TSA_ROOTS, pem(auth.root));
    const dir = join(T, "log"), origin = "example.org/log";
    const log = (...args) => run("node", ["tools/pwx-log.mjs", ...args], { cwd: spike, env });
    await log("init", dir, origin);
    await assert.rejects(log("anchor", dir), (e) => /run stamp first/.test(e.stderr));
    await log("stamp", dir, origin);
    assert.match((await log("anchor", dir)).stdout, /submitted stamp 0[\s\S]*1 still waiting/);
    assert.match((await log("anchor", dir)).stdout, /0 upgraded, 1 still waiting/);
    assert.equal(submitted, 1);                                   // once per stamp
    inBlock = true;
    assert.match((await log("anchor", dir)).stdout, /stamp 0: in Bitcoin by its calendar's account \(block 912095\)/);
    assert.match((await log("anchor", dir)).stdout, /0 upgraded, 0 still waiting/);   // that branch isn't asked again
    // The files are a standard pair: the .ots proof is for the SHA-256 of the .tstinfo file.
    const { digest, node } = await O.parseFile(new Uint8Array(await readFile(join(dir, "stamps/0.ots"))));
    assert.deepEqual(digest, new Uint8Array(await crypto.subtle.digest("SHA-256", await readFile(join(dir, "stamps/0.tstinfo")))));
    assert.ok(O.attestations(node).some((x) => x.kind === "bitcoin" && x.height === 912095));
    assert.match((await log("check-stamps", dir, "--offline")).stdout, /size 0: FreeTSA .*; Bitcoin: block 912095 \(headers not checked offline\)\n1 stamps, chain intact\n$/);
    // A swapped file is caught, and named.
    await writeFile(join(dir, "stamps/0.tstinfo"), "other");
    await assert.rejects(log("anchor", dir), (e) => /stamps\/0.ots: 0.tstinfo isn't what FreeTSA signed/.test(e.stderr) && /1 broken/.test(e.stdout));
    assert.deepEqual((await readdir(join(dir, "stamps"))).filter((f) => f.startsWith(".")), []);
  } finally { cal.close(); }
});
