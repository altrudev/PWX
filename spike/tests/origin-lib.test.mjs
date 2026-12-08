// lib/pwx-origin-lib.mjs is exactly what an app origin needs: the import closure of pwx-verify.mjs
// and pqx/package.mjs, nothing missing, nothing extra; and every place that pins or serves the
// runtime uses that list.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname, normalize, relative } from "node:path";
import { ORIGIN_LIB } from "../lib/pwx-origin-lib.mjs";

const spike = new URL("..", import.meta.url).pathname, lib = join(spike, "lib");
function closure(entries) {
  const seen = new Set(), todo = [...entries];
  while (todo.length) {
    const rel = todo.pop();
    if (seen.has(rel)) continue;
    seen.add(rel);
    const src = readFileSync(join(lib, rel), "utf8");
    for (const m of src.matchAll(/(?:^|\n)\s*(?:import|export)\b[^"'`]*?\bfrom\s*["']([^"']+)["']/g)) {
      if (!m[1].startsWith(".")) assert.fail(`${rel} imports ${m[1]}: an app origin can only load relative files`);
      todo.push(relative(lib, normalize(join(dirname(join(lib, rel)), m[1]))));
    }
  }
  return [...seen].sort();
}

test("origin lib: exactly the import closure of pwx-verify.mjs and pqx/package.mjs", () => {
  assert.deepEqual([...ORIGIN_LIB].sort(), closure(["pwx-verify.mjs", "pqx/package.mjs"]));
});

test("origin lib: pin-runtime, the servers and build-site all use the shared list", () => {
  for (const f of ["tools/pin-runtime.mjs", "server/serve.mjs", "tools/build-site.mjs", "local/pwx-local.mjs"])
    assert.match(readFileSync(join(spike, f), "utf8"), /pwx-origin-lib\.mjs/, f);
  const sw = readFileSync(join(spike, "app-origin/sw.js"), "utf8");
  for (const p of ORIGIN_LIB) assert.ok(sw.includes(`"/__pwx/lib/${p}"`), `sw.js pins /__pwx/lib/${p}`);
});

test("loader shell: lists every lib file the loader imports (the closure of loader.mjs's /lib imports)", () => {
  const { shell } = JSON.parse(readFileSync(join(spike, "loader/shell.json"), "utf8"));
  const src = readFileSync(join(spike, "loader/loader.mjs"), "utf8");
  const entries = [...src.matchAll(/from\s*["']\/lib\/([^"']+)["']/g)].map((m) => m[1]);
  for (const rel of closure(entries)) assert.equal(shell[`/lib/${rel}`], `lib/${rel}`, `shell.json lists /lib/${rel}`);
});

