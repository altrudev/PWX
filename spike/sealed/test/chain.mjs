// A private chain in a child process. Nothing here touches a public network.
import { spawn } from 'node:child_process'
import { createServer } from 'node:net'
import { readFileSync } from 'node:fs'
import solc from 'solc'
import { createWalletClient, createPublicClient, createTestClient, http } from 'viem'
import { mnemonicToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'

const dir = new URL('../', import.meta.url)
export function compile() {
  const files = ['PwxEscrow.sol', 'TestTokens.sol']
  const sources = Object.fromEntries(files.map((f) => [f, { content: readFileSync(new URL('contracts/' + f, dir), 'utf8') }]))
  const out = JSON.parse(solc.compile(JSON.stringify({ language: 'Solidity', sources, settings: {
    optimizer: { enabled: true, runs: 200 }, evmVersion: 'cancun', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } } })))
  const said = (out.errors ?? []).map((e) => e.formattedMessage)
  if (said.length) throw new Error(said.join('\n')) // warnings count as failures
  const all = Object.assign({}, ...Object.values(out.contracts))
  return Object.fromEntries(Object.entries(all).map(([k, v]) => [k, { abi: v.abi, bytecode: '0x' + v.evm.bytecode.object }]))
}

const freePort = () => new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)) }) })

export async function start() {
  const port = await freePort()
  const proc = spawn(new URL('node_modules/.bin/anvil', dir).pathname, ['--host', '127.0.0.1', '--port', String(port), '--silent'], { stdio: 'ignore', detached: true })
  const transport = http(`http://127.0.0.1:${port}`)
  const pub = createPublicClient({ chain: foundry, transport, pollingInterval: 20, cacheTime: 0 })
  const vm = createTestClient({ chain: foundry, mode: 'anvil', transport })
  for (let i = 0; ; i++) { try { await pub.getChainId(); break } catch (e) { if (i > 100) throw e; await new Promise((r) => setTimeout(r, 50)) } }
  const phrase = 'test test test test test test test test test test test junk' // anvil's public test accounts
  const [deployer, artist, anna, ben, carla, stranger] = [0, 1, 2, 3, 4, 5].map((addressIndex) =>
    createWalletClient({ account: mnemonicToAccount(phrase, { addressIndex }), chain: foundry, transport }))
  const stop = () => { try { process.kill(-proc.pid) } catch {} }
  process.on('exit', stop)
  return { pub, vm, stop, who: { deployer, artist, anna, ben, carla, stranger } }
}
