#!/usr/bin/env node
// PWX tools for an AI assistant, over MCP (stdio). Usage: node server.mjs <folder for the apps>
// It can write, check, try and prepare an app inside that one folder. It has no key and can't sign.
import { realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import * as z from "zod/v4";
import { diffAccess } from "../lib/pwx-capdiff.mjs";
import { verifyPackage } from "../lib/pwx-verify.mjs";
import { check } from "./lib/check.mjs";
import { MANIFEST, openRoot } from "./lib/project.mjs";
import { run } from "./lib/run.mjs";
import { makeUnsigned } from "./lib/unsigned.mjs";
import { EXAMPLE, GUIDE } from "./guide.mjs";

const SIGN = fileURLToPath(new URL("sign.mjs", import.meta.url));
const lines = (title, list) => list.length ? `${title}\n${list.map((l) => "- " + l).join("\n")}` : "";
const say = (...parts) => ({ content: [{ type: "text", text: parts.filter(Boolean).join("\n\n") }] });
const problem = (p) => `${p.what} ${p.fix}`;

export function makeServer(root, tested = new Map()) {
  const s = new McpServer({ name: "pwx", version: "0.0.1" }, { instructions: "Tools for making PWX apps: small signed apps that run sealed on any device. Start with pwx_guide. You can prepare an app, but only a person can sign it." });
  const tool = (name, title, description, shape, annotations, fn) => s.registerTool(name, { title, description, inputSchema: z.object(shape), annotations: { openWorldHint: false, destructiveHint: false, ...annotations } },
    async (a) => { try { return await fn(a); } catch (e) { return { ...say(`Stopped: ${e.message}`), isError: true }; } });
  const app = z.string().describe("The app's folder name, like shopping-list");
  const ro = { readOnlyHint: true };

  tool("pwx_guide", "How PWX apps work", 'Read this first. Topics: start, example, screen, saving, manifest, limits.', { topic: z.enum(["start", "example", "screen", "saving", "manifest", "limits"]).default("start") }, ro,
    async ({ topic }) => say(topic === "example" ? "```js\n" + EXAMPLE + "```" : GUIDE[topic]));

  tool("pwx_new", "Start a new app", "Makes a folder with a small working app to change.", { app, name: z.string().min(1).max(60).describe("The name people see"), id: z.string().describe("A web address the person owns, backwards, like org.example.shopping") }, {},
    async (a) => {
      root.create(a.app);
      root.write(a.app, MANIFEST, JSON.stringify({ pwx: "0", id: a.id, name: a.name, version: "1.0.0", runtime: "strict", entry: "app/main.js", capabilities: { storage: { local: true } } }, null, 2) + "\n");
      root.write(a.app, "main.js", EXAMPLE);
      return say(`Made ${a.app} with ${MANIFEST} and main.js, a working shopping list. Change main.js with pwx_write.`);
    });

  tool("pwx_files", "See files", "Lists the folders, lists one folder's files, or reads one text file. Also works for an ordinary web app put in the folder.", { app: app.optional(), path: z.string().optional().describe("Leave out to list the files") }, ro,
    async (a) => {
      if (!a.app) return say(lines("Folders:", root.apps()) || "The folder is empty. Start with pwx_new.");
      if (!a.path) return say(lines(`Files in ${a.app}:`, root.list(a.app).map((f) => `${f.path} (${f.bytes} bytes)`)) || "No files yet.");
      return say(root.read(a.app, a.path));
    });

  tool("pwx_write", "Write a file", "Writes a whole text file in the app's folder, replacing what was there.", { app, path: z.string().describe("main.js or manifest.template.json"), content: z.string() }, { destructiveHint: true, idempotentHint: true },
    async (a) => { root.write(a.app, a.path, a.content); return say(`Saved ${a.path}. Run pwx_check next.`); });

  tool("pwx_check", "Check for mistakes", "Finds mistakes without running the app, and says how to fix each one. Also shows what the app asks for.", { app }, ro,
    async (a) => {
      const r = await check(root.gather(a.app));
      return say(r.errors.length ? lines(`${r.errors.length} to fix:`, r.errors.map(problem)) : "No errors. Try it with pwx_test.", lines("Worth a look:", r.warnings.map(problem)),
        r.cannot.length ? `A sealed app can't ${r.cannot.join(", or ")}. If this app needs that, tell the person instead of working around it.` : "", lines("What the app asks for:", r.access.map((l) => l.text)) || "The app asks for nothing.");
    });

  tool("pwx_test", "Try the app", 'Runs the app in the real PWX sealed box, does the steps in order, and shows the screen. Steps: click (on: button words), type (on: field label, text), press (on: field label, text: key), see (text), not-see (text), reopen (closes and opens the app; saved data stays).',
    { app, steps: z.array(z.object({ do: z.enum(["click", "type", "press", "see", "not-see", "reopen"]), on: z.string().optional(), text: z.string().optional() })).max(40).default([]) }, { readOnlyHint: true },
    async (a) => {
      const g = root.gather(a.app), c = await check(g);
      if (c.errors.length) return { ...say(lines("Fix these first:", c.errors.map(problem))), isError: true };
      const r = await run({ manifest: c.template, code: new TextDecoder().decode(g.files[c.template.entry]), steps: a.steps });
      const proofs = a.steps.filter((x) => x.do === "see" || x.do === "not-see").length, back = a.steps.findIndex((x) => x.do === "reopen");
      const kept = back >= 0 && a.steps.slice(back).some((x) => x.do === "see");
      tested.set(a.app, { digest: g.digest, ok: r.ok, proofs, kept });
      const out = say(r.ok ? `Works in the sealed box.${proofs ? "" : " But no step checked anything. Add see steps that prove the main things work."}` : "Not working yet.",
        lines("Errors:", r.errors), lines("The sealed box stopped:", r.blocked), lines("Wrong on a phone screen (400 wide):", r.layout) && lines("Wrong on a phone screen (400 wide):", r.layout) + "\nSee pwx_guide, topic screen, for a layout that fits.", lines("Steps:", r.steps.map((x) => `${x.ok ? "ok" : "FAILED"}: ${[x.do, x.on && `"${x.on}"`, x.text && `"${x.text}"`].filter(Boolean).join(" ")}${x.why ? ` (${x.why})` : ""}`)),
        r.notRun ? `${r.notRun} more not tried.` : "", lines("The app printed:", r.logs), `On the screen now:\n${r.screen || "(nothing)"}`);
      out.content.push({ type: "image", data: r.picture, mimeType: "image/png" });
      return r.ok ? out : { ...out, isError: true };
    });

  tool("pwx_permissions", "What the app can do", "Says in plain words what the app asks for, and what's new compared with an earlier signed package in the same folder.", { app, earlier: z.string().optional().describe("Path of an earlier .pwx.json inside the app's folder") }, ro,
    async (a) => {
      const r = await check(root.gather(a.app));
      if (!r.template) throw new Error("the manifest isn't valid; run pwx_check");
      const now = lines("It asks for:", r.access.map((l) => l.text)) || "It asks for nothing.";
      if (!a.earlier) return say(now);
      const { manifest } = await verifyPackage(root.read(a.app, a.earlier)), d = diffAccess(manifest, r.template);
      return say(now, lines("New since then, so the user will be asked again:", d.added.map((l) => l.text)) || "Nothing new since then.", lines("No longer asked for:", d.removed.map((l) => l.text)));
    });

  tool("pwx_prepare", "Get it ready to sign", "Writes the file a person signs. Needs a passing pwx_test of exactly these files. This doesn't sign or publish anything.", { app, missing: z.array(z.string().min(3).max(300)).max(30).describe("Everything the person asked for, or the original app did, that this app leaves out or does differently. Go through the original again before answering. An empty list means nothing at all.") }, {},
    async (a) => {
      const g = root.gather(a.app), c = await check(g), t = tested.get(a.app);
      if (c.errors.length) return { ...say(lines("Fix these first:", c.errors.map(problem))), isError: true };
      if (!t || t.digest !== g.digest) throw new Error("these exact files haven't been tried. Run pwx_test.");
      if (!t.ok || !t.proofs) throw new Error("the last pwx_test didn't show the app working. It needs to pass, with at least one see step.");
      if (c.template.capabilities?.storage?.local && !t.kept) throw new Error("the app keeps data, but the last pwx_test didn't prove it. Add reopen, then a see step for something saved.");
      const name = `${a.app}.unsigned.json`, file = join(root.base, name);
      writeFileSync(file, makeUnsigned(g, a.missing), { flag: "w" });
      return say(`Ready to sign: ${name}. It isn't a PWX app until a person signs it, and you can't do that part.`,
        `Tell the person to run this in their own terminal:\nnode "${SIGN}" sign "${file}" <their key file>`,
        lines("What it asks for:", c.access.map((l) => l.text)) || "It asks for nothing.", lines("Tell the person what was left out or changed, in your answer:", a.missing), lines("Tell the person about these too:", c.warnings.map(problem)));
    });
  return s;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dir = process.argv[2];
  if (!dir) { console.error("Usage: node server.mjs <folder for the apps>"); process.exit(2); }
  const root = openRoot(dir), tested = new Map();
  serveStdio(() => makeServer(root, tested));
  console.error(`PWX tools ready. Apps folder: ${root.base}`);
}
