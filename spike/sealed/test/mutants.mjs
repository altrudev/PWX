// Plants one bug at a time in a throwaway copy and checks that the tests notice.
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
const src = new URL('../', import.meta.url).pathname
const bugs = {
  'release after the deadline': ['if (block.timestamp >= s.deadline) revert TooLate();', ''],
  'release at the deadline second': ['block.timestamp >= s.deadline) revert TooLate', 'block.timestamp > s.deadline) revert TooLate'],
  'refund too early': ['if (block.timestamp < s.deadline) revert TooEarly();', ''],
  'refund one second early': ['block.timestamp < s.deadline) revert TooEarly', 'block.timestamp + 1 < s.deadline) revert TooEarly'],
  'any secret works': ['if (sha256(abi.encodePacked(secret)) != s.secretHash) revert WrongSecret();', ''],
  'release can repeat': ['state[id] = State.Paid;', ''],
  'refund can repeat': ['state[id] = State.Refunded;', ''],
  'same sale funded twice': ['if (state[id] != State.None) revert BadState();', ''],
  'terms left out of the id': ['abi.encode(block.chainid, address(this), s)', 'abi.encode(block.chainid, address(this), s.offer)'],
  'artist share goes to seller': ['_pay(s.token, s.artist, s.artistAmount)', '_pay(s.token, s.seller, s.artistAmount)'],
  'refund goes to caller': ['_pay(s.token, s.buyer,', '_pay(s.token, msg.sender,'],
  'refused payment is lost': ['owed[token][to] += amount;', ''],
  'refused payment undoes the release': ['owed[token][to] += amount;', 'require(amount == 0);'],
  'collect can repeat': ['owed[token][who] = 0;', ''],
  'collect goes to caller': ['abi.encodeWithSelector(0xa9059cbb, who, amount)', 'abi.encodeWithSelector(0xa9059cbb, msg.sender, amount)'],
  'fee tokens accepted': ['if (IERC20(s.token).balanceOf(address(this)) != before + total) revert TokenFailed();', 'if (before > type(uint128).max) revert TokenFailed();'],
  'no re-entry guard': ['if (lock != 1) revert Reentered();', ''],
  'anyone can deposit for a buyer': ['msg.sender != s.buyer || ', ''],
}
let missed = 0
for (const [name, [from, to]] of Object.entries(bugs)) {
  const dir = mkdtempSync(join(tmpdir(), 'pwx-mutant-'))
  for (const d of ['contracts', 'lib', 'test', 'package.json']) cpSync(src + d, join(dir, d), { recursive: true })
  symlinkSync(src + 'node_modules', join(dir, 'node_modules'))
  const f = join(dir, 'contracts/PwxEscrow.sol'), code = readFileSync(f, 'utf8')
  if (code.split(from).length !== 2) throw new Error('bug no longer fits the contract: ' + name)
  writeFileSync(f, code.replace(from, to))
  const r = spawnSync('node', ['--test', 'test/escrow.test.mjs'], { cwd: dir, encoding: 'utf8', timeout: 120000 })
  const out = r.stdout + r.stderr, tests = (out.match(/^✖ (?!failing)(.*?) \(/m) ?? [])[1]
  const built = !/ParserError|DeclarationError|TypeError:|Warning:/.test(out)
  const caught = r.status !== 0 && built
  if (!caught) missed++
  console.log(caught ? 'caught' : built ? 'MISSED' : 'BROKEN BUILD', '-', name, caught ? `(${tests})` : '')
  rmSync(dir, { recursive: true, force: true })
}
console.log(missed ? missed + ' missed' : 'all ' + Object.keys(bugs).length + ' planted bugs caught')
process.exit(missed ? 1 : 0)
