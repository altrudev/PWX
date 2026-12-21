#!/usr/bin/env node
// Compares a tests/run_matrix.sh log with tests/matrix-expected.tsv. Exits 1 on any difference,
// including a row that produced no result at all.
//   node tests/check-matrix.mjs /tmp/pwx-all-run_matrix.log
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const logPath = process.argv[2];
if (!logPath) { console.error("usage: node tests/check-matrix.mjs <run_matrix log>"); process.exit(2); }
const expected = new Map();
for (const line of readFileSync(join(dirname(fileURLToPath(import.meta.url)), "matrix-expected.tsv"), "utf8").split("\n")) {
  if (!line.trim() || line.startsWith("#")) continue;
  const [engine, config, result] = line.split("\t");
  expected.set(`${engine} ${config}`, result);
}
const actual = new Map();
let row = null;
for (const line of readFileSync(logPath, "utf8").split("\n")) {
  const m = /^##### (\S+) (.+)$/.exec(line);
  if (m) { row = `${m[1]} ${m[2]}`; actual.set(row, null); continue; }
  if (!row || actual.get(row) !== null) continue;
  if (line.startsWith("PASS: no vector leaked")) actual.set(row, "none");
  else if (line.startsWith("FAIL: leaked via")) actual.set(row, line.slice("FAIL: leaked via".length).split(",").map((s) => s.trim()).sort().join(","));
  else if (line.includes("skipping")) actual.set(row, "skipped");
}
const problems = [];
for (const [key, want] of expected) {
  if (!actual.has(key)) problems.push(`${key}: not run`);
  else if (actual.get(key) === null) problems.push(`${key}: no result (crashed or timed out?)`);
  else if (actual.get(key) !== want) problems.push(`${key}: expected ${want}, got ${actual.get(key)}`);
}
for (const key of actual.keys()) if (!expected.has(key)) problems.push(`${key}: not in matrix-expected.tsv`);
if (problems.length) { console.log(`matrix: ${problems.length} difference(s) from matrix-expected.tsv`); for (const p of problems) console.log(`  ${p}`); process.exit(1); }
console.log(`matrix: all ${expected.size} rows as expected`);
