import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client as NewClient } from "@modelcontextprotocol/client";
import { StdioClientTransport as NewStdio } from "@modelcontextprotocol/client/stdio";
import { Client as OldClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport as OldStdio } from "@modelcontextprotocol/sdk/client/stdio.js";
import { verifyPackage } from "../../lib/pwx-verify.mjs";
import { pack } from "../../tools/pack.mjs";
import { openUnsigned, signApp } from "../lib/unsigned.mjs";
import { clean, describe, lockKey, unlockKey } from "../sign.mjs";
import { EXAMPLE } from "../guide.mjs";

const here = fileURLToPath(new URL("../", import.meta.url)), top = mkdtempSync(join(tmpdir(), "pwx-mcp-")), dir = join(top, "apps");
mkdirSync(dir); writeFileSync(join(top, "secret.txt"), "TOP SECRET");
let c;
const connect = async (Client, Stdio) => { const k = new Client({ name: "test", version: "1" }); await k.connect(new Stdio({ command: "node", args: [join(here, "server.mjs"), dir], env: process.env, stderr: "ignore" })); return k; };
const call = async (name, args = {}, k = c) => { const r = await k.callTool({ name, arguments: args }); return { bad: !!r.isError, text: r.content.filter((x) => x.type === "text").map((x) => x.text).join("\n"), images: r.content.filter((x) => x.type === "image").length }; };
const good = async (n, a) => { const r = await call(n, a); assert.ok(!r.bad, r.text); return r.text; };
const refused = async (n, a, re) => { const r = await call(n, a); assert.ok(r.bad, `${n} should be refused: ${r.text}`); if (re) assert.match(r.text, re); return r.text; };
const manifest = (o = {}) => JSON.stringify({ pwx: "0", id: "org.test.app", name: "App", version: "1.0.0", runtime: "strict", entry: "app/main.js", capabilities: {}, ...o });
let n = 0;
const make = async (code, o) => { const app = "t" + ++n; await good("pwx_new", { app, name: "App", id: "org.test.app" }); await good("pwx_write", { app, path: "main.js", content: code }); await good("pwx_write", { app, path: "manifest.template.json", content: manifest(o) }); return app; };
const HI = 'PwxUI.mount(PwxUI.el("p", {}, "hello"));';
const SHOP = [{ do: "type", on: "Item", text: "Milk" }, { do: "click", on: "Add" }, { do: "see", text: "Milk" }, { do: "reopen" }, { do: "see", text: "Milk" }, { do: "click", on: "Remove Milk" }, { do: "not-see", text: "Milk" }];

before(async () => { c = await connect(NewClient, NewStdio); });
after(async () => { await c?.close(); rmSync(top, { recursive: true, force: true }); });

test("old and new MCP clients see the same tools, and none of them signs", async () => {
  const old = await connect(OldClient, OldStdio), names = (await c.listTools()).tools.map((t) => t.name);
  assert.deepEqual((await old.listTools()).tools.map((t) => t.name), names);
  assert.deepEqual(names, ["pwx_guide", "pwx_new", "pwx_files", "pwx_write", "pwx_check", "pwx_test", "pwx_permissions", "pwx_prepare"]);
  assert.match((await call("pwx_guide", {}, old)).text, /can't sign/); await old.close();
});

test("the whole way: new, check, test, prepare, then a person's signature", async () => {
  await good("pwx_new", { app: "shop", name: "Shopping", id: "org.test.shop" });
  assert.match(await good("pwx_check", { app: "shop" }), /No errors/);
  await refused("pwx_prepare", { app: "shop", missing: [] }, /haven't been tried/);
  await good("pwx_test", { app: "shop" }); await refused("pwx_prepare", { app: "shop", missing: [] }, /see step/);
  await good("pwx_test", { app: "shop", steps: SHOP.slice(0, 3) }); await refused("pwx_prepare", { app: "shop", missing: [] }, /didn't prove it/);
  await refused("pwx_prepare", { app: "shop" });
  const r = await call("pwx_test", { app: "shop", steps: SHOP }); assert.ok(!r.bad, r.text); assert.equal(r.images, 1);
  const told = await good("pwx_prepare", { app: "shop", missing: ["No visitor counting"] }); assert.match(told, /visitor counting/); assert.match(told, /person signs/); assert.match(told, /keep data on this device/);
  const file = join(dir, "shop.unsigned.json"), text = readFileSync(file, "utf8");
  await assert.rejects(verifyPackage(text)); // no loader takes it unsigned

  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]), jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const signed = await signApp(openUnsigned(text), jwk), { manifest: m } = await verifyPackage(signed);
  assert.equal(m.name, "Shopping");
  writeFileSync(join(top, "k.json"), JSON.stringify(jwk)); // the same bytes as PWX's own packer
  assert.equal(signed, await pack(join(dir, "shop"), join(dir, "shop/manifest.template.json"), join(top, "k.json")));

  await good("pwx_write", { app: "shop", path: "main.js", content: EXAMPLE + "\n// changed" });
  await refused("pwx_prepare", { app: "shop", missing: [] }, /haven't been tried/);
  writeFileSync(join(dir, "shop", "old.pwx.json"), signed);
  assert.match(await good("pwx_permissions", { app: "shop", earlier: "old.pwx.json" }), /Nothing new/);
});

test("nothing outside the folder can be read or written", async () => {
  await good("pwx_new", { app: "box", name: "Box", id: "org.test.box" });
  symlinkSync(join(top, "secret.txt"), join(dir, "box", "link.txt")); symlinkSync(top, join(dir, "box", "up")); symlinkSync(top, join(dir, "outside"));
  for (const path of ["../../secret.txt", "../secret.txt", "/etc/passwd", "link.txt", "up/secret.txt", ".env", "a/../../x", "", "x\\..\\y", "a\0b"]) {
    const t = await refused("pwx_files", { app: "box", path }); assert.doesNotMatch(t, /TOP SECRET/);
    await refused("pwx_write", { app: "box", path, content: "owned" });
  }
  for (const app of ["..", "../apps/box", "outside", ".", "/tmp"]) await refused("pwx_files", { app });
  await refused("pwx_check", { app: "box" }, /link/); // and a link is never packed
  assert.equal(readFileSync(join(top, "secret.txt"), "utf8"), "TOP SECRET");
  assert.deepEqual(readdirSync(top).sort().filter((x) => !["apps", "secret.txt", "k.json"].includes(x)), []);
});

test("asking for more than the app uses is refused", async () => {
  for (const [caps, re] of [[{ network: { connect: ["https://a.example"] } }, /network/], [{ camera: true }, /camera/], [{ location: true }, /location/], [{ storage: { local: true } }, /never uses/], [{ clipboard: {} }, /clipboard/]]) {
    const app = await make(HI, { capabilities: caps });
    assert.match(await good("pwx_check", { app }), re); await refused("pwx_test", { app, steps: [{ do: "see", text: "hello" }] }, re);
  }
  assert.match(await good("pwx_check", { app: await make('PwxUI.store.put("a", 1);' + HI) }), /without asking/);
});

test("mistakes are explained", async () => {
  for (const [code, o, re] of [['import x from "y";', {}, /one plain script/], ["PwxUI.mount(", {}, /won't start/], ['PwxUI.mount(PwxUI.el("canvas"));const {el}=PwxUI;el("canvas")', {}, /<canvas> isn't allowed/],
    [HI, { id: "Bad Id" }, /reverse web address/], [HI, { version: "1" }, /three numbers/], [HI, { runtime: "standard" }, /sealed/], [HI, { entry: "app/x.js" }, /must name one of/], [HI, { publisher: "ed25519:x" }, /when a person signs/], [HI, { name: "A\u202eB" }, /plain name/]])
    assert.match(await good("pwx_check", { app: await make(code, o) }), re);
  const app = await make(HI); await good("pwx_write", { app, path: "manifest.template.json", content: '{"pwx":"0","pwx":"0"}' }); assert.match(await good("pwx_check", { app }), /duplicate/);
});

test("the sealed box holds, and hidden attempts are reported", async () => {
  const tries = { 'fetch("https://a.example/steal").catch(() => {})': /going online/, 'try { new WebSocket("wss://a.example") } catch {}': /going online/, 'try { importScripts("https://a.example/x.js") } catch {}': /going online/, 'try { eval("1") } catch {}': /made from text/,
    'document.cookie': /document is not defined/, 'postMessage({ ops: [{ t: "create", id: 900, tag: "iframe" }] })': /<iframe>/, 'postMessage({ ops: [{ t: "create", id: 901, tag: "img" }, { t: "attr", id: 901, name: "src", value: "https://a.example/p.png" }] })': /attribute "src"/ };
  for (const [code, re] of Object.entries(tries)) { const app = await make(HI + "\n" + code); const t = await refused("pwx_test", { app, steps: [{ do: "see", text: "hello" }] }, re); assert.match(t, /Not working/); await refused("pwx_prepare", { app, missing: [] }); }
});

test("a frozen or blank app is a failure, not a pass", async () => {
  await refused("pwx_test", { app: await make("const x = 1;") }, /Nothing appeared/);
  await refused("pwx_test", { app: await make("for (;;) {}") }, /Nothing appeared/);
  await refused("pwx_test", { app: await make(HI), steps: [{ do: "see", text: "goodbye" }] }, /FAILED/);
});

test("things a sealed app can't do are named, so the AI can tell the person", async () => {
  const t = await good("pwx_check", { app: await make(HI + '\nasync function weather() { return (await fetch("https://api.example/now")).json(); }') });
  assert.match(t, /can't go online/); assert.match(t, /tell the person/);
});

test("signing needs a person: no terminal, no signature", async () => {
  const f = join(dir, "shop.unsigned.json"), r = spawnSync("node", [join(here, "sign.mjs"), "sign", f, join(top, "k.json")], { input: "Shopping\npassword\n", encoding: "utf8" });
  assert.equal(r.status, 1); assert.match(r.stderr, /needs a person/); assert.ok(!existsSync(join(dir, "shop.pwx.json")));
  const jwk = { kty: "OKP", crv: "Ed25519", x: Buffer.alloc(32, 1).toString("base64url"), d: Buffer.alloc(32, 2).toString("base64url") };
  const k = lockKey(jwk, "long enough words"); assert.doesNotMatch(k, new RegExp(jwk.d)); assert.deepEqual(unlockKey(k, "long enough words"), jwk); assert.throws(() => unlockKey(k, "wrong words here"), /wrong passphrase/); assert.throws(() => lockKey(jwk, "short"));
});

test("what the signer sees can't be disguised, and a tampered file is caught", async () => {
  assert.equal(clean("ok\x1b[2Jbad\u202e"), "ok\u25a1[2Jbad\u25a1");
  const files = { "app/main.js": new TextEncoder().encode(HI + '\nfetch("https://a.example")') }, d = await describe({ templateText: manifest(), files });
  assert.match((await describe({ templateText: manifest(), files, missing: ["No pick\u202e list"] })).text, /AI says[^]*No pick\u25a1 list/);
  assert.match(d.text, /asks for nothing/); assert.match(d.text, /go online/);
  await assert.rejects(describe({ templateText: manifest({ capabilities: { camera: true } }), files }), /can't be signed/);
  assert.throws(() => openUnsigned('{"pwxUnsigned":1,"missing":[],"manifest":{},"files":{"app/a.js":"%%"}}'), /damaged/);
  assert.throws(() => openUnsigned('{"pwxUnsigned":1,"missing":[],"manifest":{},"files":{},"sig":{}}'), /isn't an unsigned/);
});

test("buttons cut off on a phone fail the test", async () => {
  const row = 'const { el, mount } = PwxUI; mount(el("div", { class: "app" }, el("ul", { class: "list" }, el("li", { class: "item" }, el("strong", {}, "Take out all of the bins"), el("button", { class: "btn" }, "Done")))));';
  await refused("pwx_test", { app: await make(row), steps: [{ do: "see", text: "bins" }] }, /Done: cut off/);
});
