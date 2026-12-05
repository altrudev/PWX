// Node entry for vectors-core.mjs. Usage: node vectors-node.mjs [--slh-sign] [--slh-set NAME]
import { readFileSync } from 'node:fs';
import { run } from './vectors-core.mjs';
const set = process.argv.includes('--slh-set') ? process.argv[process.argv.indexOf('--slh-set') + 1] : null;
const r = run((p) => JSON.parse(readFileSync('/vectors/' + p, 'utf8')), {
  slhSign: process.argv.includes('--slh-sign'),
  slhSignFilter: set ? (g) => g.parameterSet === set : null,
});
console.log(`node ${process.version}`);
console.log(r.lines.join('\n'));
process.exit(r.ok ? 0 : 1);
