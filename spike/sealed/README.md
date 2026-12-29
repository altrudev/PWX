# Sealed works: escrow spike

Tests way A of [`docs/SEALED.md`](../../docs/SEALED.md): the money and the locked package change hands in one step, or the buyer is refunded.

**Test money only. Not audited, never deployed to a public network.**

- `contracts/PwxEscrow.sol`: the escrow. No owner, fee, pause or upgrade.
- `contracts/TestTokens.sol`: pretend coins, two of them badly behaved on purpose.
- `lib/package.mjs`: locks a copy's key for one buyer and one secret. Software keys stand in for the phone's chip.
- `lib/terms.mjs`: the royalty split, and the checks the seller's app and the log must make.

## Run it

```
npm ci
npm test                  # about 10 seconds
node test/mutants.mjs     # plants 18 bugs one at a time; about 2 minutes
```

The tests start their own private chain on this machine and stop it afterwards.

## Result, 2026-12-29

- 11 of 11 tests pass, including 300 random moves with the balance checked after each one (seven seeds).
- 18 of 18 planted bugs are caught. The first run missed one, collecting a held payment twice, so a test was added.
- Slither 0.11.6: 9 notes, none needing a change. They're about calls to the token, which the re-entry guard covers and a test checks; use of block time, which deadlines need; and the low-level call that supports tokens returning nothing.

## What it taught us

1. **A refused payment must not cancel the release.** If the coin's issuer has blocked the artist or seller, a plain transfer fails and the whole transaction is undone. But the secret is already public in the failed transaction, so the buyer could open the work and take a refund too. The contract now completes the release and holds the refused share for that one address.
2. **The contract can't know the right royalty.** It pays whatever the deposit says. The seller's app must compare the deposit with the offer before sending the secret, and the log must compare it with the terms.
3. **A stranger can send the secret with too little gas,** so that a share is held instead of delivered. No money is lost: anyone can then trigger `collect`, and it still goes only to its owner.

## Not covered

The log, the seller's app, the phone's security chip, waiting for the chain to be final, real USDC, network fees, cards and bank transfers. A blocked buyer's refund also waits until they're unblocked.
