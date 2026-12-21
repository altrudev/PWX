# PQX-02: crypto provider and ML-DSA-65

**Project owner:** Valentyn Rukhaylo  
**Date:** 2026-12-05  
**Status:** **done**, 2026-12-05, after a separate-session review (all findings fixed; see below). Release 0.5.9 is signed with the new files; it isn't deployed because the loader doesn't use the provider yet.  
**Scope (PQX-MIGRATION.md section 10):** provider facade and primitive modules, capability flags,
deterministic key IDs, stable error codes, the selected ML-DSA-65 implementation, provenance and a
reproducible vendoring process. Nothing here changes what the loader accepts: the provider is wired
into package verification in PQX-03.

## What was built

| Part | File | What it does |
| --- | --- | --- |
| Vendored library | `spike/lib/vendor/noble/` | The 13 audited noble files ([audit](audits/noble-post-quantum-0.7.1.md)), MIT licenses, `PROVENANCE.json` |
| Vendoring tool | `spike/tools/vendor-noble.mjs` | Checks each npm tarball against its registry integrity hash and each file against the audit's SHA-256, rewrites only bare `@noble/…` imports in code (comments untouched) to relative paths, records both hashes; `--check` reproduces the folder exactly |
| Error codes | `spike/lib/pqx/errors.mjs` | The ten `PQX_ERR_*` codes (section 8); messages carry no key, signature or message bytes |
| v1 canonical bytes | `spike/lib/pqx/canonical.mjs` | D1 plus the v1 rules: only JSON values, no lone surrogates, statement size limit; reads every value once into a snapshot so a getter or Proxy can't change what gets signed |
| Registries | `spike/lib/pqx/registry.mjs` | Algorithms with exact sizes (D10), the six domains (D2), limits (D10), the classical message `len(tag) ‖ tag ‖ bytes` (D2), v1 key IDs and exact-match checks (D3), byte inputs copied once at entry, and canonical key and signature encodings |
| Provider | `spike/lib/pqx/provider.mjs` | `capabilities()`, `verify()`, `sign()`, `publicKeyFromSeed()` |

### Provider rules (audit conditions 1-7)

- **Pure mode with a fixed domain, always.** Only the six registered domains are accepted; for
  ML-DSA-65 and SLH-DSA the domain is the FIPS 204/205 context, for Ed25519 and P-256 the
  length-prefixed message. No pre-hash, internal or external-μ mode is exposed.
- **Inputs copied once.** Only the options object's own properties are read, once. Byte inputs must
  be genuine `Uint8Array`s (judged by internal slots, so subclasses and Proxies can't lie about their
  length) and are copied into fresh buffers at entry; only the copies are used, so a caller changing
  a buffer during an `await` changes nothing.
- **Sizes and encodings first.** Exact key and signature lengths, the statement size limit, and
  canonical encodings are checked before any signature work: P-256 keys only in the uncompressed
  `0x04` form (one key, one key ID); Ed25519 keys and `R` canonical and not small-order, `S` below
  the group order. These checks run in PWX's own code, so Chromium, Firefox and WebKit give the
  same answer whatever their native Ed25519 does.
- **Strict success, fail closed.** `verify()` returns `true` or throws a `PqxError`. Only a primitive's
  exact `true` counts; any other error, from a primitive or from odd input, becomes
  `PQX_ERR_MALFORMED_PAYLOAD`.
- **Same answer in every engine.** ML-DSA-65 and SLH-DSA always verify with the vendored, audited
  code.
- **Signing.** Hedged (fresh randomness), never deterministic. Ed25519 and P-256 take a WebCrypto key
  pair; the private key is never exported, so it can stay non-extractable. ML-DSA-65 and SLH-DSA take
  a seed. ML-DSA-65 signs with the browser's native implementation only after a self-check shows it
  agrees with the portable code in both directions; otherwise portably. Every signature is verified
  before it's returned (native ML-DSA ones by the portable code). The caller's seed is never
  modified; the internal seed copy and derived secret keys are wiped (best effort in JavaScript).
- **Capabilities report, never decide.** `capabilities()` says what this realm can do; it never
  lowers what a statement requires.

### D10 amendment (approved by the project owner, 2026-12-07)

`LIMITS.statementBytes` = 1 MiB caps statement text (`parseV1`), canonical bytes and what `verify()`
and `sign()` will process. D10 doesn't name this limit; it's a protective default (about 10,000 file
entries, far above any real statement) and can be raised in a later policy version. Approved 2026-12-07 and
added to the D10 table in [`PQX-DECISIONS.md`](PQX-DECISIONS.md).

### Deferred

CPU and concurrency budgets (PQX-MIGRATION.md section 9) beyond per-call size limits: the loader
verifies one package at a time today; budgets come with the loader integration in PQX-03.

## Evidence

Raw logs: [`evidence/pqx02-2026-12-05/`](evidence/pqx02-2026-12-05/). Node v24.22.2; Chromium 159.0.8154.6,
Firefox 159.0, WebKit 27.2.

| Check | Result |
| --- | --- |
| Unit tests (all of `npm test`, including `pqx-vectors`, `pqx-provider`, `pqx-kat`) | 87 of 87 |
| Provider in Chromium, Firefox and WebKit (`tests/pqx_browser_test.py`) | pass in all three: 24 vector signatures, 11 rejections with exact codes, v1 canonical accept 14 / reject 11, signing for all four algorithms, P-256 and Ed25519 encoding refusals, the same provider in a module worker, ACVP ML-DSA-65 keyGen 25 / sigGen 30 / sigVer 15, ACVP SLH-DSA sigVer 14, Wycheproof ML-DSA-65 verify 210 |
| Native ML-DSA-65 | Chromium: self-check passes, signs natively; 20 native→noble and 20 noble→native cross-verifications. Firefox and WebKit: no native ML-DSA, portable signing |
| Official vectors in Node | ACVP ML-DSA-65 and SLH-DSA-SHA2-128s keyGen, sigGen (deterministic and hedged), sigVer; Wycheproof ML-DSA-65 verify and sign (393 cases) |
| Cross-implementation | noble re-makes every OpenSSL-made deterministic signature in the PWX vectors byte for byte |
| Vendoring | `vendor-noble.mjs --check` matches; undoing the 11 recorded import rewrites gives back the 13 published files' SHA-256 (hashes kept in the test, not read from PROVENANCE.json) |
| Regression, every existing suite | strict, notes, app install, offline, local, loader update, iPhone guide, trust, receipt, release status, log, static log, Signer, upgrades: all exit 0 |
| Security audit | 0 of 10 exploits in each engine |

**Audit harness fix found on the way.** The first full run's audit printed "exploited 0 of 5":
an orphaned test server from an earlier suite was holding the test ports, the hosted attacks never ran,
and `audit/exploits.py` reported its own harness error as "blocked" and exited 0. It always exited 0,
even if an attack had worked. Fixed in this change: a harness error is printed as `HARNESS ERROR`
and fails the run, any exploit fails the run, and `audit/run.sh` refuses to start if its ports are
taken and exits non-zero on any failure. Checked: a normal run exits 0 (0 of 10 in each engine); an
occupied port stops it (exit 2); scenarios that can't reach their servers fail (exit 1). The masked log
is kept as `audit-masked-by-orphan-server.log`.

### Separate-session review

A separate reviewer, given only the requirements, the diff and read access, found no way to get a
false "valid" for a fixed input, and listed issues that are all fixed here:

| Finding | Fix |
| --- | --- |
| P-256 accepted the hybrid `0x06`/`0x07` key encoding (one key, two key IDs) | only `0x04`; refused in every engine |
| Signed release manifest older than the last edits | re-signed after the final change |
| No test for signatures made with no or an empty context, or in pre-hash mode | added for ML-DSA-65 and SLH-DSA |
| Odd inputs could throw non-PQX errors | every entry point maps them to `PQX_ERR_MALFORMED_PAYLOAD` |
| Inputs read after an `await`; subclasses or Proxies could lie about length | inputs copied once at entry, judged by internal slots |
| Classical signing exported the private key and skipped the self-check for non-extractable keys | takes a key pair, never exports the private key, always self-checks |
| Seed copies not wiped | wiped |
| Native ML-DSA test could pass silently if the self-check regressed; no explicit browser differential | must match what the platform claims; Chromium differential added |
| Vendor test compared files with a file in the same tree | published hashes kept in the test; rewrites undone exactly |
| Vendoring's comment skip could miss an import between comment-like strings | raw-text safety net; temp folder always removed |
| Statement size limit not applied to parsing | applied to text and bytes; proposed as a D10 amendment |
| Ed25519 edge cases left to each engine | canonical, small-order and S-range checks in PWX's own code |
| Nits (capability probe, own-property options, docstrings, minimum counts) | fixed |

## Exit criteria (PQX-MIGRATION.md section 10)

| Criterion | Where |
| --- | --- |
| FIPS 204 KAT vectors | NIST ACVP ML-DSA-65 keyGen, sigGen, sigVer and Wycheproof ML-DSA-65, in Node and three browsers (`tests/pqx-kat.test.mjs`, `tests/pqx_browser_test.py`); SLH-DSA-SHA2-128s ACVP too |
| Unit and malformed-input tests | `tests/pqx-provider.test.mjs`: wrong types, sizes, algorithms, domains, oversize messages, non-JSON values, lone surrogates, random mutations, error-message hygiene |
| Resource bounds | exact sizes before work; statement size guard; nesting depth 64 |
| Cross-implementation checks | noble re-derives PWX's OpenSSL-made vectors byte for byte; native (Chromium, Node) and portable ML-DSA-65 cross-verify |
| Fail-closed unsupported behavior | unknown algorithm → `PQX_ERR_PQC_UNSUPPORTED`; no WebCrypto → unsupported; nothing falls back to success |
| Pinned artifact digest and supply-chain record | `lib/vendor/noble/PROVENANCE.json`, checked by `tests/pqx-provider.test.mjs`; `tools/vendor-noble.mjs --check` |

## Not in PQX-02

Hybrid package envelopes, signed policy binding and publisher key events (PQX-03); device approvals
(PQX-04); log, witness and offline proofs (PQX-05); the loader using any of this (PQX-03 onward).
