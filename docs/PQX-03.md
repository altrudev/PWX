# PQX-03: hybrid package and publisher lineage

**Project owner:** Valentyn Rukhaylo  
**Date:** 2026-12-07  
**Status:** **approved 2026-12-07**: Q1 = B (three slices), Q2 = B (`pwx1:` history names). All three slices built and independently reviewed (see [Progress](#progress)); release 0.5.21, signed, not deployed. One open question for the owner: revoking v1 releases (below).  
**Scope (PQX-MIGRATION.md section 10):** a versioned hybrid package envelope, dual-signature
verification over one canonical statement, the signed policy binding, and publisher key events
(genesis, v0-to-hybrid upgrade, hybrid rotation, recovery), wired into the packer and the loader.
**Builds on:** the PQX-02 provider (`spike/lib/pqx/`), decisions D1-D4, D6-D10, D12 in
[`PQX-DECISIONS.md`](PQX-DECISIONS.md), and M4's key history ([`M4.md`](M4.md) section 4,
`spike/lib/pwx-keys.mjs`).

## Goal

A publisher can sign a release with Ed25519 **and** ML-DSA-65 over the same statement, move an
existing v0 key history to hybrid without losing it, rotate and recover hybrid keys, and a loader
that has seen a hybrid release (or upgrade) from a publisher refuses anything weaker from them
again: online, offline, and on first install, with honest wording when it couldn't check the log.

## What the person sees

- **Installing a hybrid app:** App facts say "Signed with Ed25519 + ML-DSA-65 (post-quantum
  hybrid)". First install with no log check keeps D8's wording: "first time on this device; not
  checked against the public log".
- **An older-style package from a publisher that has moved to hybrid:** refused, with "This
  publisher now signs with post-quantum keys; this package uses the older format, so PWX won't
  open it."
- **v0 apps from publishers that haven't moved:** keep working, shown as "Classical signature
  (Ed25519)". Nothing about them changes in PQX-03.
- **During a v0-to-hybrid upgrade's 7-day wait:** the publisher's monitor and App facts show the
  pending upgrade; v0 releases still install until it takes effect (D6).

## Design

### Package statement (signed) and envelope (transport)

The signed **statement** is v1 canonical JSON (`lib/pqx/canonical.mjs`, D1 + the 1 MiB limit):

```json
{
  "v": 1,
  "type": "package-release",
  "policy": "v1-hybrid",
  "publisher": "pwx1:… (new publishers) or ed25519:… (upgraded v0 histories)",
  "lineage": { "seq": 3, "head": "<base64url SHA-256 of key event 3's canonical bytes>" },
  "keys": [ { "alg": "ed25519", "kid": "ed25519:…" }, { "alg": "ml-dsa-65", "kid": "ml-dsa-65:…" } ],
  "app": { "id": "…", "name": "…", "version": "…", "entry": "…", "capabilities": { … } },
  "files": { "app/main.js": "<sha256>", … }
}
```

- Domain `pwx:pqx:v1:package-release` (D2). Both signatures cover these exact bytes; the statement
  names the policy, algorithms and key IDs, so dropping or swapping either signature breaks the
  other (D4).
- `lineage` binds the release to the key-history state the signer used: a release can't be
  replayed into a different or forked history.

The **envelope** carries unsigned transport only; nothing in it selects a policy:

```json
{
  "format": "pwx/1",
  "statement": "<statement text>",
  "sigs": [ { "alg": "ed25519", "kid": "…", "sig": "…" }, { "alg": "ml-dsa-65", "kid": "…", "sig": "…" } ],
  "files": { "app/main.js": "<base64>" },
  "lineage": [ <key events with their receipts, ≤ 256 KiB (D10)> ],
  "receipt": { … }
}
```

Public keys come from the key events in `lineage` (checked on their own), never from the
envelope's `sigs`. Exactly one signature per algorithm in `keys`; duplicates, extras and unknown
algorithms are refused (D4, D10: at most 4).

### Publisher key events (v1)

Domain `pwx:pqx:v1:publisher-key-event`. Every event is a v1 statement with `publisher`, `seq`
(0, 1, 2 … no gaps), `prev` (hash of the previous event, `null` for seq 0), `op`, the new key set,
`recovery` (key ID of the committed **SLH-DSA-SHA2-128s** recovery key, D7) and `policy`. They're
logged like today's key events and reach the loader the same two ways: in the release status list
online, in the package's `lineage` bundle offline.

| Op | Signed by | Takes effect |
| --- | --- | --- |
| `genesis` | the new Ed25519 and ML-DSA-65 keys (both) | when logged |
| `v0-to-hybrid-upgrade` | an active v0 Ed25519 key of the existing history **and** the new ML-DSA-65 key (proof of possession) (D6) | 7 days after logging; the v0 history's committed recovery key can cancel it during the wait |
| `hybrid-rotation` | the active Ed25519 + ML-DSA-65 pair, and the new keys (proof of possession) | 7 days after logging; recovery can cancel |
| `recovery` | the committed SLH-DSA recovery key | at once; cancels pending events, cuts keys off from `compromisedSince`, commits a new recovery key |

- A key cut off by recovery can't sign any later event, including an upgrade (section 11).
- `keyState` keeps M4's rules (7-day wait, the review rule that a retired key can't publish
  later); v1 events extend the same history rather than starting a second one.
- **Gotcha:** a v0 history's recovery key is an Ed25519 key. It stays the canceller during the
  upgrade's wait; the upgrade commits the new SLH-DSA recovery key, which takes over when the
  upgrade takes effect.

### Policy on the device: highest seen, never lower

The loader keeps, per publisher, the highest policy it has seen proven (`v0` < `v1-hybrid` <
`v1-pqc`) and the highest key-event `seq`/`head`. It rises from an installed hybrid release, a
verified key event in the status list, or a package's `lineage` bundle; it never falls.
Capabilities never lower it: no ML-DSA verifier means **refuse**, not "classical only".
`v1-pqc` (ML-DSA alone) is recognised and refused as unsupported in PQX-03; enabling it waits
for D11's two witnesses.

### Compatibility

v0 packages, signatures and key events stay byte-for-byte as they are (section 12). `verifyPackage`
dispatches on the envelope: no `format` → v0 path unchanged; `"pwx/1"` → v1 path; anything else →
`PQX_ERR_MALFORMED_PAYLOAD`, unknown policies too (the ten PQX-02 codes stay as they are). Receipts stay in soft mode (D12).

## Owner choices

### Q1. How to slice the work: **B, approved 2026-12-07**

- **A. One piece.** Envelope, lineage and loader in one branch and one review. Fewest PRs; the
  longest wait before anything is checkable, and one very large crypto diff to review.
- **B. Three slices, each reviewed and merged on its own (recommended).**
  - **3a Package envelope:** `lib/pqx/package.mjs` (build and check statements against given
    keys), `tools/pack.mjs pack-v1`, statement vectors and every package rejection in section 11.
    The loader is untouched.
  - **3b Lineage:** v1 key events in `lib/pqx/lineage.mjs`, joined to the v0 history in
    `pwx-keys.mjs`; the log tools accept them; upgrade, rotation, recovery, wait and cancel tests.
  - **3c Loader:** dispatch, the highest-policy pin, App facts and refusal wording, a hybrid
    Notes test package, all suites and the audit in three engines, release 0.6.0 signed. Deploy
    to the demo only on your go.
  Each slice is small enough for a separate-session review, and 3a's vectors pin the format before
  the loader depends on it.
- **C. Lineage first (3b, 3a, 3c).** Settles the trust model before the format. Same total work as
  B; nothing visible until the end.

### Q2. Publisher identity for new hybrid publishers: **B, approved 2026-12-07**

Existing v0 publishers keep their `ed25519:<key>` identity through the upgrade either way (installed
apps are keyed by it).

- **A. Keep the Ed25519 form** for new publishers too: `ed25519:<key of the genesis Ed25519 key>`.
  No new identity format; but a post-quantum publisher is named by a classical key forever, and
  that name means nothing once the key rotates.
- **B. Name the history, not a key (recommended):** `pwx1:<base64url SHA-256 of the genesis event's
  canonical bytes>`. Self-certifying (the genesis event proves the name), independent of any one
  algorithm or key, survives every rotation. Costs one more identity form in the loader and UI.

## Acceptance checks

Run from `spike/` on the VPS; each must pass in Node and in Chromium, Firefox and WebKit.

- [ ] `npm test` green, including new `pqx-package`, `pqx-lineage` tests.
- [ ] Statement vectors (`tests/vectors/pqx/package/`, `…/key-event/`): canonical bytes, hashes,
      domain-tagged messages and signatures agree byte for byte between Node and all three engines.
- [ ] Rejections, each with its exact `PQX_ERR_*` code (section 11): Ed25519-only and ML-DSA-only
      where hybrid is required; valid + invalid signature pairs both ways; signatures over another
      statement, publisher, domain or app; algorithm substitution; duplicate signatures or key IDs;
      unknown algorithm or policy; v0 after hybrid; recovered or retired key authorising an upgrade;
      replay across app ID, version, publisher or lineage head; broken `seq`/`prev`; oversized
      lineage bundle; missing ML-DSA capability.
- [ ] Lineage: v0 → upgrade → (wait) → hybrid release accepted; v0 release after that refused;
      upgrade cancelled by the recovery key; rotation with wait; recovery cutting keys off.
- [ ] First install offline from the `lineage` bundle shows D8's wording and pins the policy.
- [ ] Every existing suite (`tests/run_all.sh`) exits 0: v0 behaviour unchanged.
- [ ] `audit/run.sh`: exploited 0 in each engine, with new hosted attacks for downgrade and
      signature stripping.
- [ ] `safeaudit.sh` on a clean export: HIGH=0.
- [ ] Separate-session review of each slice's diff against this spec, findings fixed.

## Out of scope

Device approvals and quorum (PQX-04); hybrid log checkpoints and witness receipts (PQX-05);
turning on `v1-pqc`; required receipts (D12); changing the live demo or `main` without the owner's
go; loader self-verification (D15).

## Progress

### 3a Package envelope (2026-12-07)

| Part | File |
| --- | --- |
| Statement rules, signing, verification | `spike/lib/pqx/package.mjs` (`checkStatement`, `statementBytes`, `signPackage`, `verifyPackageV1`) |
| Packer | `spike/tools/pack.mjs keygen-v1 <keydir>`, `pack-v1 <appdir> <template> <keydir> <out>` (needs `identity.json` until 3b writes it) |
| Vectors | `spike/tests/vectors/pqx/package.json`, made by `spike/tools/pqx-package-vectors.mjs` (`--check` reproduces it): the Notes app signed with the fixed PQX test keys, ML-DSA-65 deterministic and cross-checked against OpenSSL, and 57 rejections with exact codes |
| Tests | `spike/tests/pqx-package.test.mjs` (Node), the package section of `spike/tests/pqx-browser.html` (Chromium, Firefox, WebKit) |

Rules as built:

- The statement travels as its own canonical text, so the signed bytes are exactly the bytes shipped.
- `keys` lists the policy's algorithms in a fixed order (`ed25519`, then `ml-dsa-65`); each
  signature must be named there, one per algorithm, at most four in all.
- Public keys come only from the caller's `resolveKey({ kid, alg, publisher, seq, head })`, which
  answers for that publisher's history at that point, and must hash to the key ID. A resolver error is
  `PQX_ERR_REVOKED_OR_UNTRUSTED`; a `PqxError` it throws passes through.
- Policy floor, publisher, app ID and rollback are checked before any signature work.
- App fields, paths and hashes go through the v0 rules (`validateManifest`), and v1 is stricter on
  top: only the capabilities the loader implements (`network` with only `connect`/`webrtc`, `storage`,
  `camera`, `microphone`, `location`, `notifications`), and app names without control, format or
  separator characters. Pure 32-byte names (`pwx1:`, heads, key IDs) must be canonical base64url.
- Device inputs (installed version, expected publisher and app ID, policy floor) are checked as
  strictly as the package, so a bad one can't switch a check off.
- `pack-v1` refuses symlinks and special files, a key folder inside the app folder, and key files
  readable by others; `keygen-v1` never overwrites keys.
- The v0 path (`verifyPackage`) refuses a v1 envelope as an unknown field; the loader isn't changed.

Error codes for the package rejections: a missing or bad classical signature is
`PQX_ERR_CLASSICAL_SIG_INVALID`, a missing or bad ML-DSA-65 one `PQX_ERR_PQC_SIG_INVALID`, a weaker
policy than the device has seen or a rollback `PQX_ERR_DOWNGRADE_FORBIDDEN`, a key the history doesn't
give or that doesn't match its ID (and a changed publisher) `PQX_ERR_REVOKED_OR_UNTRUSTED`, a file
that doesn't match `PQX_ERR_HASH_MISMATCH`, a statement of another type `PQX_ERR_DOMAIN_MISMATCH`,
`v1-pqc` `PQX_ERR_PQC_UNSUPPORTED`, everything else `PQX_ERR_MALFORMED_PAYLOAD`.

Separate-session review (2026-12-07): a reviewer given only the spec, the decisions and the diff found no
way to get a false accept from the envelope alone, and ten issues around it, all fixed and re-checked
by the same reviewer: keys resolved without the publisher (a key of publisher A could sign for B),
a malformed installed version switching the rollback check off, `pack-v1` packing a key folder or
symlinked files placed in the app, the lineage cap, resolver errors, non-canonical base64url names,
loose v1 capabilities and spoofable names, key-file handling, test gaps, and a double read of the key.

Evidence (2026-12-07, VPS, Node v24, Chromium 159, Firefox 159, WebKit 27.2; logs in
[`evidence/pqx03a-2026-12-07/`](evidence/pqx03a-2026-12-07/)): `npm test` 97 of 97; package vectors
1 valid and 57 rejections, exact codes in Node and all three engines; `tests/run_all.sh` exit 0 (the
matrix's baseline WebRTC leaks without Guard or hardening are the known ones in AUDIT.md, same as
PQX-01); `audit/run.sh` exploited 0 of 10 in each engine; `safeaudit.sh` on a clean export HIGH=0, MED=0.

**Carried to 3b:** the 3a test resolver checks only the publisher. 3b's resolver must answer for the
exact `seq`/`head`, with a vector where a key retired at a later key event is refused for a release
bound to that later point.

### 3b Publisher lineage (2026-12-07)

| Part | File |
| --- | --- |
| Key events, history, key lookup, offline bundles | `spike/lib/pqx/lineage.mjs` (`parseKeyEvent`, `buildLineage`, `resolveFrom` / `resolverFor`, `policyAt`, `pendingUpgrade`, `checkLineageBundle`, `signKeyEvent`) |
| Status list | `spike/lib/pwx-status.mjs` also returns `pqxKeyEvents` (the log's entry signature checked; everything else in `lineage.mjs`) |
| Publisher tools | `spike/tools/pqx-lineage.mjs keygen-recovery`, `genesis`, `upgrade`, `rotate`, `recover`: each writes a log entry for `pwx-log.mjs append` and `identity.json` for `pack-v1` |
| Vectors | `spike/tests/vectors/pqx/key-events.json` from `spike/tools/pqx-lineage-vectors.mjs`: genesis, rotation and recovery from fixed keys, ML-DSA-65 and SLH-DSA signatures deterministic and equal to OpenSSL's; expected histories, key lookups and rejections |
| Tests | `spike/tests/pqx-lineage.test.mjs`; the lineage section of `spike/tests/pqx-browser.html` |

Rules as built (the design section above, made exact):

- A log entry `{ type: "pqx-key-event", signer, statement, sigs }`. The log's own entry signature (by
  `signer`, which must be one of the event's signers) only gets it into the log; trust comes from `sigs`.
- Every event carries the full key pair and the recovery commitment. Exactly the required keys
  sign (a key named twice signs once); any other signature drops the event.
- A rotation can't change the recovery commitment: only a recovery does, so a thief with the
  everyday keys can't take over the recovery key, even after the 7-day wait.
- A recovery cancels every event still waiting and cuts all earlier keys off from `compromisedSince`
  (at most its own log time), including keys a thief's rotation brought in.
- A v0 upgrade needs a v0 key the v0 history trusts when it's logged *and* still trusts now: a v0
  recovery that cuts the key off from before the upgrade takes the upgrade away. A v0 recovery
  during the wait cancels it; the history may then start again at seq 0.
- A second, properly authorised event for a seq already taken marks the history as forked
  (`PQX_ERR_LINEAGE_BROKEN` for every lookup). A stranger's event for that seq is just dropped.
- A release bound to `{ seq, head }` at time t gets a key only if that event is in the history with
  that head, wasn't cancelled, was in effect at t, lists the key, and the key hadn't ended by t (a
  later event in effect that leaves it out, or a recovery's cut-off). A seq the device hasn't seen is
  `PQX_ERR_OFFLINE_PROOF_MISSING`.
- Offline, `envelope.lineage` items are `{ leaf, index, proof, checkpoint }`, each proven to be in a
  witnessed state of a log this loader trusts. A bundle proves what was logged, not that nothing
  came after (D9 freshness is 3c's, with the existing 30-day rule).
- Who logs each event (the entry's own signature, checked by `buildLineage` too): genesis and
  recovery the new Ed25519 key, an upgrade its v0 key, a rotation the Ed25519 key in effect. So a
  stranger's entries naming a publisher are dropped after one cheap Ed25519 check.
- An upgrade is judged only by the v0 events logged before it takes effect; after that the v0
  history, including its recovery key, has no say.
- A fork counts only if its signers were still trusted when it was logged as far as the history
  now knows (not rotated out, not cut off, no v0 key after the upgrade took effect) and the history
  wouldn't cancel it anyway. A recovery outranks events still waiting at its seq: they're cancelled
  and it takes their place, so the owner can recover from their own last known point.
- `pqx-lineage.mjs` writes `identity.pending.json`; `confirm` makes it `identity.json` once the entry
  is logged. `--seq`/`--prev` chain after events the owner didn't make.
- Release 0.5.12 (signed, not deployed) covers the `lib/` changes (0.5.10 for 3a, 0.5.11 for the
  first 3b commit).

Separate-session review (2026-12-07): one false accept, fixed: someone holding an old v0 recovery key
could, months after an upgrade took effect, "recover" the v0 history from before it, undo the upgrade
and upgrade to their own keys. Also fixed: retired or cut-off keys (or the v0 author key after the
upgrade) could mark a history forked for good; the owner's recovery against a thief's waiting
rotation came out as a fork; a stranger's 256 junk events could break any publisher; a `sed` slip in
`run_all.sh` truncated a test file on every run; error codes, future v0 events, test gaps, seeds not
wiped, identity written before logging.

Second round (same reviewer): no false accept. Fixed: a thief's own fork (two rotations with the
stolen pair) stayed "broken" even after the owner's recovery cut the thief off, because forks were
judged as events arrived; they're now judged once the whole history is known. A recovery outranking
waiting events must name the event before them. Junk events are dropped by a cheap first look
(publisher, op, expected log signer) before any key decoding: 2,000 in under 3 seconds.

Third round: no false accept, nothing new.

Evidence (release 0.5.13; logs in [`evidence/pqx03b-2026-12-07/`](evidence/pqx03b-2026-12-07/)):
`npm test` 122 of 122 (lineage 25); key-event vectors (3 events, 10 lookups, 7 rejections,
4 histories) the same in Node, Chromium 159, Firefox 159 and WebKit 27.2; ML-DSA-65 and SLH-DSA
signatures equal OpenSSL's; `tests/run_all.sh` exit 0 (the leak matrix identical to PQX-01's
baseline); `audit/run.sh` exploited 0 of 10 in each engine; `safeaudit.sh` HIGH=0, MED=0.

**Known limit (D6):** a v0 publisher with no v0 key history has no v0 recovery key. If someone else
holds the v0 key and logs a second upgrade during the owner's 7-day wait, the history is marked
forked and stays so; nothing can cancel either upgrade. Publishers should start a v0 key history
(with its recovery key) before upgrading.

**Carried to 3c:** a package's lineage bundle is chosen by its author and can leave out a later
rotation or recovery, so the loader keeps the highest seq/head it has seen per publisher, never goes
below it, and shows how fresh its view is (D9).

### 3c Loader (2026-12-08)

App origins and v1 packages: decision **D17** (owner, 2026-12-08), pin the key IDs.

| Part | File |
| --- | --- |
| Loader rules (pure, tested in Node) | `spike/lib/pqx/load.mjs`: `checkV1`, `checkV0Policy`, `mergePin`, `packageFormat`, `manifestView` |
| Loader | `spike/loader/loader.mjs`: one `verifyAny` for both formats, the per-publisher pin (`pwx-pqx-pins`), App facts and refusal wording, the status list keeps `pqxKeyEvents` |
| App origins | `spike/app-origin/bootstrap.js` checks v1 itself with the keys the loader hands over and pins publisher + key IDs; `spike/lib/pwx-origin-lib.mjs` lists the code an origin serves at `/__pwx/lib/` (pinned in `app-origin/sw.js`; served by `serve.mjs`, `pwx-local`, `build-site`) |
| Loader file list | `spike/loader/shell.json` lists the import closure of the loader's `/lib` imports (a test checks it) |
| Test fixtures | `spike/tools/pqx-dev.mjs` (dev hybrid publisher, genesis and upgrade events, a package's key-event proof); packages `notes-pq`, `hello-pq`, `hello`, `hello-up`, `notes-pq-stripped`, `hello-pq-thief`; `make_status` steps `pqgenesis`, `upgrade` |
| Tests | `spike/tests/pqx-load.test.mjs`, `spike/tests/origin-lib.test.mjs`, `spike/tests/pqx_loader_test.py` (`run_pqx_loader.sh`), two new audit attacks |

Rules as built:

- **Pin per publisher** `{ policy, seq, head }`, kept in the loader's storage and only ever raised: by
  every v1 package this device verifies, and by a v0 package whose publisher's status-list history
  has a hybrid genesis or upgrade in effect. A v0 package from a publisher pinned at `v1-hybrid` is
  refused ("this publisher now signs with post-quantum keys…"), offline too.
- **Key events** come from the status list and the package's own bundle together. A bundle that
  stops before the pinned seq is refused until the device can check online; a pinned head the
  history doesn't have is refused, unless a recovery replaced that (waiting) event.
- **Release time**: a v1 release has no log receipt yet (D12), so it counts as signed when this
  device first verified it (`verifiedAt`). An installed app keeps working after a rotation; one
  installed after a recovery's `compromisedSince` stops.
- **App facts**: "Signed with Ed25519 + ML-DSA-65 (post-quantum hybrid)." then either "Its
  publisher's key history was checked against the public log." or D8's "First time on this device;
  not checked against the public log."; a v0 app says "Classical signature (Ed25519)." and, during a
  publisher's upgrade wait, when PWX will accept only their new-format packages. The library marks
  post-quantum apps.
- **App origins (D17)**: the origin verifies both signatures with the two public keys the loader
  resolved (each must hash to the key ID the signed statement names) and pins publisher + key IDs.
  Later packages need the same keys; a v0 pin moves to v1 only when the v1 Ed25519 key is the pinned
  v0 key; once v1, an older-format package can't replace it. The loader checks the same rule before
  changing its library, so a refused update leaves the installed version in place.
- **Not in 3c**: v1 release receipts and their log entries (D12 keeps receipts soft); a key change
  reaching a Standard origin (as for v0); `v1-pqc`.

Independent review (2026-12-08, two rounds): no false accept found: no v1 package, and no v0
package from a publisher that moved to hybrid, got installed, launched or kept running when it
shouldn't, at the loader or at an app origin (including a hijacked loader handing an origin wrong
keys, another publisher's package or an older format). Fixed: a pin that a recovery replaced was
kept by max(seq), an offline denial of service against the legitimate owner; the app origin's v1
refusals had no tests (now `tests/bootstrap_trust_test.py`, 18/18 per engine); a same-version re-sign
kept the old release time; a running v0 app wasn't stopped when its publisher's upgrade took effect;
D8/D9 wording; an installed v1 app now refuses its publisher's v0 packages even if the pins are lost;
a status list can't silently replace a conflicting pin. And one of mine: `bootstrap.js` had cut v0
refusals down to their code (caught by `run_trust`).

Evidence (logs in [`evidence/pqx03c-2026-12-08/`](evidence/pqx03c-2026-12-08/)): `tests/run_all.sh` exit 0 on
0.5.20 (leak matrix identical to the baseline); on 0.5.21, after three small review fixes: `npm test`,
`run_trust`, `run_pqx_loader` (17/17 per engine), `run_local`, `run_loader_update` and `audit/run.sh`
(0 of 12 per engine, two new post-quantum attacks).

**Open: revoking v1 releases (needs the owner's decision).** Withdraw/revoke entries in the public log
are still checked against v0 key histories only (`lib/pwx-status.mjs`). So a `pwx1:` publisher can't
withdraw or revoke a release yet, and for an upgraded `ed25519:` publisher the old v0 key still can,
even after a v1 recovery cut it off (a thief with it could stop the owner's v1 apps from starting; data
stays on the device). Options: v1 revoke entries signed by the hybrid keys in effect (a new log entry
type, its own slice); meanwhile, ignore v0-key revocations of v1 releases once an upgrade is in effect.
A v1 revocation would name the release by the SHA-256 of its exact statement (what the loader stores).

