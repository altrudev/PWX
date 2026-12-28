#!/usr/bin/env node
// Builds embed/pwx-app.js: one file a website can include. Nothing in the verifier or the sealed
// runtime is edited; only the verifier's "export" words go, so it can live in a plain script.
//   node embed/build.mjs          write it
//   node embed/build.mjs --check  exit 1 if the committed file is out of date
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url)), read = (p) => readFileSync(join(here, p), "utf8");
const verify = read("../lib/pwx-verify.mjs").replace(/^export \{ b64 \};$/m, "").replace(/^export (?=(async )?(function|class|const) ?)/gm, "");
if (/^\s*(export|import)\b/m.test(verify)) throw new Error("lib/pwx-verify.mjs has an import or export this build doesn't handle");
const runtime = read("../loader/sealed-runtime.js");
// Some sites' security policies block data: workers. For those, the same runtime starts the app
// from a blob: URL instead. This is the only line that differs.
const start = 'new Worker(toDataUrl(prelude + "\\n;\\n" + d.code))';
if (runtime.split(start).length !== 2) throw new Error("loader/sealed-runtime.js starts its worker differently now; update this build");
const blobRuntime = runtime.replace(start, () => 'new Worker(URL.createObjectURL(new Blob([prelude + "\\n;\\n" + d.code], { type: "text/javascript" })))');
const js = (s) => JSON.stringify(s).replace(/</g, "\\u003c");
const link = read("../lib/pwx-link.mjs").replace(/^import .*$/m, "").replace(/^export (?=(async )?(function|class|const) ?)/gm, "");
if (/^\s*(export|import)\b/m.test(link)) throw new Error("lib/pwx-link.mjs has an import or export this build doesn't handle");
const text = (p) => js(read(p));
const out = `/* <pwx-app>: runs signed PWX apps in a web page. Built by spike/embed/build.mjs; don't edit. Apache-2.0. */
(() => {
if (customElements.get("pwx-app")) return;
${verify}
${link}
const RUNTIME = ${js(runtime)};
const RUNTIME_BLOB = ${js(blobRuntime)};
const STYLE = ${text("../loader/sealed.css")};
${read("pwx-app.src.js")}})();
`;
const file = join(here, "pwx-app.js");
if (process.argv.includes("--check")) {
  let now = ""; try { now = readFileSync(file, "utf8"); } catch {}
  if (now !== out) { console.error("embed/pwx-app.js is out of date: run node embed/build.mjs"); process.exit(1); }
  console.log("embed/pwx-app.js is up to date");
} else { writeFileSync(file, out); console.log("wrote embed/pwx-app.js", out.length, "bytes"); }
