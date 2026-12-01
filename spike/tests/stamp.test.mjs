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
