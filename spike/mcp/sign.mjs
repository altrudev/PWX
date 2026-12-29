#!/usr/bin/env node
// For a person, at a keyboard. Shows what an app really is and can do, then signs it.
//   node sign.mjs keygen <new key file>
//   node sign.mjs sign <app.unsigned.json> <key file> [earlier.pwx.json]
// The key is kept encrypted with a passphrase. Nothing here is offered to the AI.
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from "node:crypto";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { verifyPackage } from "../lib/pwx-verify.mjs";
import { diffAccess } from "../lib/pwx-capdiff.mjs";
import { check } from "./lib/check.mjs";
import { openUnsigned, signApp } from "./lib/unsigned.mjs";

const COST = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
export function lockKey(jwk, pass) {
  if (pass.length < 10) throw new Error("use at least 10 characters");
  const salt = randomBytes(16), iv = randomBytes(12), c = createCipheriv("aes-256-gcm", scryptSync(pass, salt, 32, COST), iv);
  const data = Buffer.concat([c.update(JSON.stringify(jwk)), c.final(), c.getAuthTag()]);
  return JSON.stringify({ pwxKey: 1, public: `ed25519:${Buffer.from(jwk.x, "base64url").toString("base64")}`, salt: salt.toString("base64"), iv: iv.toString("base64"), data: data.toString("base64") }) + "\n";
}
export function unlockKey(text, pass) {
  const k = JSON.parse(text);
  if (k.pwxKey !== 1) throw new Error("this isn't a PWX key file made by this tool");
  const b = (s) => Buffer.from(s, "base64"), data = b(k.data), d = createDecipheriv("aes-256-gcm", scryptSync(pass, b(k.salt), 32, COST), b(k.iv));
  d.setAuthTag(data.subarray(-16));
  try { return JSON.parse(Buffer.concat([d.update(data.subarray(0, -16)), d.final()]).toString()); } catch { throw new Error("wrong passphrase"); }
}
// App text can hold characters that repaint a terminal. Show them as marks instead.
export const clean = (s) => String(s).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "\u25a1");

export async function describe(app, earlierText) {
  const c = await check(app);
  if (c.errors.length) throw new Error("this app has mistakes and can't be signed:\n" + c.errors.map((e) => "- " + clean(e.what)).join("\n"));
  const t = c.template, out = [`${clean(t.name)}, version ${t.version}`, `Id: ${t.id}`, "", c.access.length ? "It will be able to:" : "It asks for nothing.", ...c.access.map((l) => "- " + clean(l.text)), "", "Inside:"];
  for (const [p, b] of Object.entries(app.files)) out.push(`- ${p}, ${b.length} bytes, ${createHash("sha256").update(b).digest("hex").slice(0, 16)}`);
  if (c.warnings.length) out.push("", "Worth a look before you sign:", ...c.warnings.map((w) => "- " + clean(w.what)));
  if (app.missing?.length) out.push("", "The AI says this was left out or changed:", ...app.missing.map((m) => "- " + clean(m)));
  if (earlierText) {
    const { manifest: m } = await verifyPackage(earlierText);
    if (m.id !== t.id) throw new Error(`the earlier package is a different app (${m.id})`);
    const d = diffAccess(m, t);
    out.push("", d.added.length ? `New since ${m.version}:` : `Asks for nothing new since ${m.version}.`, ...d.added.map((l) => "- " + clean(l.text)));
  }
  return { text: out.join("\n"), name: clean(t.name) };
}

function ask(q, hidden = false) {
  return new Promise((resolve, reject) => {
    const { stdin, stdout } = process; let s = "";
    stdout.write(q); stdin.setRawMode(true); stdin.setEncoding("utf8"); stdin.resume();
    const end = (f, v) => { stdin.setRawMode(false); stdin.pause(); stdin.off("data", on); stdout.write("\n"); f(v); };
    const on = (d) => { for (const ch of d) {
      if (ch === "\r" || ch === "\n") return end(resolve, s);
      if (ch === "\u0003" || ch === "\u0004") return end(reject, new Error("stopped"));
      if (ch === "\u007f" || ch === "\b") { if (s) { s = [...s].slice(0, -1).join(""); if (!hidden) stdout.write("\b \b"); } }
      else if (ch >= " ") { s += ch; if (!hidden) stdout.write(ch); }
    } };
    stdin.on("data", on);
  });
}

async function main([cmd, a, b, earlier]) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error("signing needs a person at a terminal");
  if (cmd === "keygen" && a) {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pass = await ask("Choose a passphrase (10 characters or more): ", true);
    if (pass !== await ask("Type it again: ", true)) throw new Error("they don't match");
    const { kty, crv, x, d } = await crypto.subtle.exportKey("jwk", kp.privateKey);
    writeFileSync(a, lockKey({ kty, crv, x, d }, pass), { mode: 0o600, flag: "wx" });
    console.log(`Saved ${a}. Keep it away from any folder an AI can read, and make a backup. If it's lost, you can't update apps signed with it.`);
  } else if (cmd === "sign" && a && b) {
    const app = openUnsigned(readFileSync(a, "utf8")), d = await describe(app, earlier && readFileSync(earlier, "utf8"));
    console.log(`\n${d.text}\n\nSigning says: I made this, or checked it, and I stand behind it.`);
    if (await ask(`Type the app's name to sign it (${d.name}): `) !== d.name) throw new Error("not signed");
    const out = a.replace(/(\.unsigned)?\.json$/, "") + ".pwx.json";
    writeFileSync(out, await signApp(app, unlockKey(readFileSync(b, "utf8"), await ask("Passphrase: ", true))), { flag: "wx" });
    console.log(`Signed: ${out}`);
  } else throw new Error("usage:\n  node sign.mjs keygen <new key file>\n  node sign.mjs sign <app.unsigned.json> <key file> [earlier.pwx.json]");
}
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2)).catch((e) => { console.error(e.message); process.exit(1); });
