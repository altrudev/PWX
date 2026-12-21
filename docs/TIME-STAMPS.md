# Outside time stamps for the PWX log (handover from Lullwire Band)

Written 2026-11-30, when Altru noted that the FreeTSA work in Lullwire Band can serve PWX too.
Altru decided on 2026-11-30 (see "Decisions" at the end) and FreeTSA stamping is now built in PWX:
see "Built in PWX". OpenTimestamps is next.

## Why PWX wants this

[`LOG-SPIKE.md`](LOG-SPIKE.md) point 6: a C2SP checkpoint carries no time of its own, so a
dishonest log could backdate an entry. The witness service already refuses `loggedAt` that goes
backwards or runs ahead of its clock, but every witness today is ALTRU's. Two outside services can
date checkpoints without being run by ALTRU:

- **FreeTSA** (RFC 3161): a public time-stamp authority signs "this hash existed at this time".
  Fast (one HTTPS round trip), free. Its signature is ECDSA P-384, so a quantum computer could
  forge it one day.
- **OpenTimestamps**: the hash goes into a Bitcoin block through public calendars. The proof is
  only hash steps ending at the block's merkle root, with no signature anywhere, so it survives
  quantum attacks. Slow: the Bitcoin part arrives a few hours later.

Stamping each new checkpoint (or the newest one, at most hourly) gives every checkpoint an
outside "existed no later than" time. If each stamp also covers the previous stamp (a chain), a
later stamp re-covers all older ones. That is RFC 4998's renewal, done on every stamp, so moving
to a post-quantum time-stamp authority later renews the whole history at once.

**What it doesn't do:** it doesn't replace co-signing witnesses. A host could get two different
checkpoints of the same size stamped and show each to different people (a split view). Stamps
make such a fork provable once both copies are found; they don't stop it. Witnesses (M4 section
2) stay the defence against split views.

## What exists, in Lullwire Band

Repo `altrudev/Lullwire-Band`, main at `bc7166e` (2026-11-30). Go, standard library only.

| Path | What it is |
| --- | --- |
| `internal/tsa/tsa.go` | RFC 3161 client and token checks: request (SHA-256, 64-bit nonce, certReq), response status, CMS SignedData (version 3, one signer), TSTInfo hash and nonce, signed attributes (content type, message digest, signing certificate v1/v2, no duplicates), the signature (ECDSA or RSA with SHA-256/384/512), and the chain to the pinned root at the stamp's own time. Unsigned parts must have one encoding only. 64 KB response cap, no redirects, 20 s timeout. |
| `internal/tsa/freetsa-cacert.pem` | FreeTSA's root, pinned. SHA-256 `2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438`, as freetsa.org publishes it. The time-stamping certificate in use since March 2026 is P-384 and valid until 2040. |
| `internal/tsa/tsatest/` | A fake RFC 3161 authority for tests: it builds real-shaped tokens under a throwaway root and can misbehave in each way a client must refuse. |
| `internal/tsa/testdata/` | A real FreeTSA response (fetched on the VPS on 2026-11-30 and verified there by openssl), with its request. |
| `internal/ots/ots.go` | OpenTimestamps proof reader, following python-opentimestamps (`opentimestamps/core`). Ops sha256, append, prepend, reverse and hexlify; SHA-1, RIPEMD-160 and Keccak refused; shortest-form varints only; depth 256; at most 64 attestations; pending URIs limited to the allowed characters. |
| `internal/ots/calendar.go` | Calendar client: submit to `a.pool` / `b.pool.opentimestamps.org`; upgrade only from https calendar hosts on the OpenTimestamps client's whitelist (`*.calendar.opentimestamps.org`, `*.calendar.eternitywall.com`, `*.calendar.catallaxy.com`). |
| `internal/ots/bitcoin.go` | Bitcoin header checks: the header hashes to its block hash, meets its own target, and meets a floor. The floor is difficulty 5e13 for heights from 880,000 or times from 2025 on, whichever applies. Heights below 880,000 are refused. Headers come from mempool.space, blockstream.info and mempool.emzy.de, and 2 must agree with none disagreeing. |
| `internal/ots/testdata/` | The OpenTimestamps client's example proofs, including the 2025 US Commerce Department proof (block 912,095) and that block's real header. |
| `internal/guard/timestamps.go`, `opentimestamps.go` | How Band uses both: a chained stamp file, OpenTimestamps submissions that cover the seal *and* the newest FreeTSA stamp (so Bitcoin also renews the FreeTSA tokens), upgrades, a header cache, and verification. |
| `cmd/band/stamping.go` | A background stamper, so the user never waits on the network: one per data folder (file lock), at most hourly, notes instead of errors. |
| `.altru/specs/5d-seals.md` (parts 3 and 4) | The design, three separate-session reviews and every fix. |

### Evidence from that work

- A real FreeTSA token verifies, and every single-bit change to it is refused, outside the spare
  copy of the root the token carries (which isn't trusted anyway).
- A request built by the Go code was sent to FreeTSA from the VPS, and openssl verified the answer
  against it (the nonce matched).
- The 2025 OpenTimestamps proof reaches block 912,095's real merkle root, and every bit flip of it
  fails. A live submission to `a.pool.opentimestamps.org` (2026-11-30) parses.

### Lessons from the reviews that apply to PWX as well

- **One encoding per token and per line.** Go's `encoding/asn1` accepts a primitive `[0]` tag
  where DER needs the constructed one, and `encoding/json` accepts other key cases, duplicate keys
  and escapes. Require the exact bytes.
- **Never let a stored header choose its own difficulty floor.** Take the floor from both the
  claimed height and the header's time, refuse heights older than the project, and when online,
  ask the explorers even when a cached header exists.
- **A misbehaving calendar is not evidence of tampering.** Skip it, keep going with the others,
  and never count its proof.
- **Chain the stamps,** and have the Bitcoin anchor cover the newest RFC 3161 stamp. That is the
  renewal path.
- **Don't block the user** on time-stamp services: do it in the background, at most hourly.
- **Privacy:** only hashes leave, but FreeTSA and the calendars see the requesting IP and when it
  asks. Say so where it's turned on.

## How it could fit PWX (proposal)

1. **Who stamps:** the public log host on the VPS (`~/pwx-log`). After it signs a new checkpoint,
   it stamps the checkpoint (FreeTSA right away, OpenTimestamps at most hourly, upgrades later).
   The witness service could do the same for the checkpoints it co-signs.
2. **Where stamps live:** next to the tiles, as static files, for example `log/stamps/` holding
   each stamped checkpoint, its RFC 3161 token and its OpenTimestamps proof. That way monitors,
   and anyone else, can check them.
3. **Who checks:**
   - Monitors and the Go interop check can check everything, including Bitcoin headers online.
   - Loaders stay offline: a receipt could carry the stamp of its checkpoint, so the loader can
     show "existed by <time>, FreeTSA". In-browser checking needs an ASN.1 reader and a WebCrypto
     ECDSA P-384/SHA-512 verify. Bitcoin checks need headers, so they suit monitors more than
     loaders.
4. **Clock rule:** a checkpoint's FreeTSA time (and later its Bitcoin block time) bounds every
   `loggedAt` in it from above. Monitors flag any entry whose `loggedAt` is later than the stamp
   of the first checkpoint that contains it.

## Bringing the code across

- **License:** Band's files are AGPL-3.0-or-later; PWX is Apache-2.0. Altru wrote both projects
  and holds the copyright, so he can license these files to PWX under Apache-2.0. That is his
  call. The copied files should then carry PWX's header, not Band's.
- **Language:** PWX's log and witness are Node (`spike/log/*.mjs`); Go appears only in
  `spike/interop/`.
  - **Option A:** port to JS (`log/tsa.mjs`, `log/ots.mjs`). This is needed if the loader is ever
    to check stamps in the browser.
  - **Option B:** use the Go code server-side (a small helper next to the log host, plus checks in
    `spike/interop/`), and keep the loader to showing stamps.
  - Either way, port the tests and test vectors with the code: the real FreeTSA token, the
    bit-flip tests, the 2025 OpenTimestamps proof and the fake authority.
- **Pin it like the release:** if loaders check stamps, the FreeTSA root becomes a pinned trust
  input, like `loader/log-trust.mjs`.

## Gotchas

- Cloud sandboxes can't reach freetsa.org (their network allowlist). The VPS can: run live
  checks there (`curl` + `openssl ts -verify -CAfile cacert.pem -untrusted tsa.crt`).
- Blockstream's API rate-limits (the VPS got HTTP 429 in testing); that's why headers need two of
  three explorers.
- Installing python-bitcoinlib on the VPS with pip was refused by the session's safety check.
  Read the python-opentimestamps source instead (`git clone` works), or parse proofs with the Go
  reader.
- FreeTSA's previous certificate (2016-2026) has expired. Tokens from it verify only at their own
  time, which is what the chain check does (it uses the token's time, not today's).

## Built in PWX (2026-11-30, branch `ts/freetsa`)

| Path | What it is |
| --- | --- |
| `lib/pwx-asn1.mjs` | Strict DER reader and small writer: definite shortest lengths, low tags, shortest integers and OIDs, booleans 00/FF, DER times (no trailing fraction zeros, `Z` only, real dates). |
| `lib/pwx-tsa.mjs` | Port of Band's `internal/tsa` to plain JS on WebCrypto (runs in Node and in browsers): request, response, token checks, the pinned FreeTSA root (DER SHA-256 `a6379e7c…aabc`), and a client (POST, no redirects, 64 KB cap, 20 s timeout). Stricter than Band in two places: the signer's extended key usage must be time stamping only and critical (RFC 3161 2.3), and unknown critical extensions are refused. |
| `lib/pwx-stamp.mjs` | The stamp format for checkpoints and its checks (below), including the chain check for monitors. |
| `tools/pwx-log.mjs stamp <dir> <origin>` | Stamps the current checkpoint: `<dir>/stamps/<size>.json` and `<dir>/stamps/latest`. Does nothing if already stamped; refuses to overwrite a stamp for a same-size tree that changed (a fork), a log clock more than 5 minutes ahead of FreeTSA's, or an authority time before the last stamp. |
| `tools/deploy-demo.sh` | Stamps after publishing; if FreeTSA is down the deploy goes on and says so. Stamps ship in `/log/stamps/` with the site. |
| `tests/tsa.test.mjs`, `tests/stamp.test.mjs`, `tests/fake-tsa.mjs`, `tests/data/freetsa/` | Band's real FreeTSA exchange; every single-bit change to the token refused (outside the root copy it carries); a fake authority (EC, RSA, intermediate CA) misbehaving 31 ways; the CLI against the fake authority over HTTP. In `tests/run_log.sh`. |

**Stamp format.** `{ "v": 1, "statement": ..., "tsa": base64 token }`, where the token stamps the
SHA-256 of this text:

```
pwx-stamp/v1
<origin>
<size>
<base64 root>
prev <hex SHA-256 of the previous stamp's TSTInfo, or "none">
```

The middle lines are the checkpoint body, so a stamp dates the tree whoever co-signed it, and each
stamp covers the one before (the renewal chain). The link is the previous token's TSTInfo (the
bytes FreeTSA signed: hash, time, serial), not the token's bytes: a token can be re-encoded
without breaking its signature (certificate order, ECDSA `s` or `n−s`, digest parameters absent
or NULL), and such a copy mustn't break the chain. Requiring low-`s` isn't an option: FreeTSA
(OpenSSL) doesn't normalise it.

**Separate-session review (2026-11-30):** no way to forge a token. Fixed from its findings: the chain
now links on TSTInfo (above); unsigned attributes, CRLs, duplicate certificates and the wrong
signature-parameter form are refused; a chain with two trees of one size is refused as a fork;
tokens are capped at 64 KB and integers at 1 KB, OIDs at 64 bytes (a 400 KB integer used to
hang the parser); critical TSTInfo extensions are refused; the CLI won't restart a chain over an
existing `stamps/` folder or overwrite a stamp file. Left as is, because the root is pinned:
path-length and name constraints in the chain aren't checked, and certificate time formats
aren't held to RFC 5280's year rule.

**Evidence (2026-11-30, VPS):** a copy of the public log was stamped by the real FreeTSA
(`existed by 2026-12-01T05:48:12Z`), and `openssl ts -verify` accepted the same token for the same
statement against the pinned root. After the review fixes the same live stamp was taken again
and checked by `lib/pwx-stamp.mjs` (`FreeTSA, 2026-12-01T05:58:33Z`). `tests/run_log.sh` passes
(units, three browsers, Go interop), as do the other unit suites, and `safeaudit.sh` shows only the
findings it showed before.

**Lap 2 (release 0.5.3, branch `ts/receipts`):** receipts carry their checkpoint's stamp
(`pwx-log.mjs receipt` adds `stamps/<size>.json` when it exists), and `lib/pwx-receipt.mjs`
checks it offline. The loader shows "Existed by <time>, by an outside clock (FreeTSA time
stamp)" on the install screen and App facts. A stamp it can't check is shown, not counted; a good
stamp more than 5 minutes older than the entry's `loggedAt` makes the receipt bad (the log's clock
lied). The stamp code ships in the signed loader release (`loader/shell.json`). Checked against
the real FreeTSA on a copy of the public log: `receipt added: ... stamped 2026-12-01T12:40:33Z`.

**Lap 3 (branch `ts/ots`): OpenTimestamps.** `lib/pwx-ots.mjs` ports Band's `internal/ots` to
plain JS. Proofs are kept as trees, so a calendar's upgrade merges in and the result is a standard
`.ots` file (the OpenTimestamps client's example proofs round-trip byte for byte).

| Piece | What it does |
| --- | --- |
| `pwx-log.mjs anchor <dir>` | Submits SHA-256 of the newest FreeTSA stamp's TSTInfo to `a.pool` and `b.pool.opentimestamps.org`, once per stamp, and writes `stamps/<size>.tstinfo` and `stamps/<size>.ots`. On every run it asks the calendars (whitelisted hosts only) for the Bitcoin part of pending proofs. Since each FreeTSA stamp covers the one before, the newest Bitcoin proof anchors the whole chain. Anyone can check one with the standard client: `ots verify -f 1.tstinfo 1.ots`. |
| `pwx-log.mjs check-stamps <dir> [--offline]` | For monitors: every stamp, the chain between them, and each Bitcoin proof against block headers from two of three explorers (mempool.space, blockstream.info, mempool.emzy.de). Flags a block much older than its FreeTSA time. |
| `deploy-demo.sh` | Runs `anchor` after `stamp`; a failure is noted, not fatal. |
| `tools/install-anchor.sh` | An hourly systemd user timer that runs `anchor` and uploads only `stamps/` to the live site, so pending proofs finish without a deploy. Written, **not installed** (needs Altru's go-ahead: it's a standing job that writes to the live site). |

Header checks: the header hashes to its block hash, meets its own target, the target is at least
difficulty 5e13 (2025-era work, so a fake header costs about a real block), and heights below
880,000 are refused. Explorers: one 429 is retried after 4 s; Node's default user agent gets 429
from mempool.emzy.de, so requests name `pwx`. From the VPS, blockstream.info answers 429 (its
hourly cap per IP), so two of three today means mempool.space and mempool.emzy.de agreeing. A
header needs two explorers giving the same bytes; one that disagrees can't block two that agree.

**Separate-session review (2026-12-01):** no way for a calendar or explorer to get a fake anchor
counted. Fixed from its findings: a merged proof is written only if it still parses within the
limits (two answers fine alone could together break every later run); `anchor` keeps asking
each calendar until its own branch reaches Bitcoin, so one calendar's bogus Bitcoin attestation
can't stop the others; `check-stamps` tells a wrong proof (too low a block, path misses the merkle
root: exit 1) from explorers not answering (exit 3), and names every reason; one dishonest
explorer of three can no longer block the answer; at most 4 block heights are looked up per
proof; each stamp file is checked on its own, against what FreeTSA signed; temporary files start
with a dot so a crash leftover is never uploaded.

**Evidence (2026-12-01, VPS):** a copy of the live log's stamp was submitted to both real
calendars (pending proofs written, `check-stamps` reports "pending"); the 2025 proof from Band's
test data was confirmed online against block 912,095 by two explorers; every single-bit change to
that proof fails to reach the block; the CLI against a fake calendar goes submit → pending →
Bitcoin.

**Next laps:**
1. The loader shows the Bitcoin anchor offline: receipts carry the `.ots` proof and the block's
   80-byte header, checked for proof of work against the floor.
2. Monitors flag a `loggedAt` later than the stamp of the first checkpoint that contains it.
3. The witness service stamps the checkpoints it co-signs.

## Decisions (Altru, 2026-11-30)

1. Bring Band's code into PWX under Apache-2.0: **yes** (Altru holds the copyright).
2. **Port to JS** (option A), so loaders can check stamps in the browser.
3. **Both** FreeTSA and OpenTimestamps; FreeTSA first.
4. Receipts **carry the checkpoint's stamp**, so loaders can show "existed by" offline.
5. Roadmap: built now, as part of M4.

### The questions as asked

1. Bring the code into PWX under Apache-2.0 (you hold the copyright)? Yes or no.
2. Port to JS (option A), or use the Go code server-side and only show stamps in the loader
   (option B)?
3. Which time services: FreeTSA only, OpenTimestamps only, or both (Band uses both)?
4. Should receipts carry the checkpoint's stamp, so loaders can show "existed by" offline?
5. Where it sits in the roadmap: with M4's "second, independent witness" step (it adds an outside
   clock but doesn't replace that witness), or after Quarantine.
