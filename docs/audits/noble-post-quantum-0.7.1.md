# Audit: @noble/post-quantum 0.7.1 for PWX

**Project owner:** Valentyn Rukhaylo  
**Date:** 2026-12-05 (revised the same day after a separate-session review)  
**Scope:** ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in `@noble/post-quantum` 0.7.1, plus the
dependency files they load from `@noble/hashes` 2.4.0 and `@noble/curves` 2.4.0. ML-KEM, Falcon,
the hybrids and the WebCrypto wrapper are **out of scope**: PWX doesn't need them (PQX-MIGRATION.md
section 2) and must not vendor them.  
**Decision it serves:** D5 in [`../PQX-DECISIONS.md`](../PQX-DECISIONS.md).  
**Evidence:** [`../evidence/noble-audit-2026-12-05/`](../evidence/noble-audit-2026-12-05/)
(harness code, raw results).

## Verdict

**ML-DSA-65: fit for PWX's use, with the conditions below.** The published code is exactly the
signed source; every official NIST and Wycheproof vector for the modes PWX would use passes in Node,
Chromium, Firefox and WebKit; and two independent implementations, Chromium's built-in ML-DSA and
OpenSSL 3.5, agree with it on every one of 111,000 differential checks, including byte-identical
deterministic signatures.

**SLH-DSA-SHA2-128s (the likely D7 root-key set): fit, with the same conditions.** Official
signing and verifying vectors pass, and OpenSSL 3.5 agrees with it on every check, again with
byte-identical deterministic signatures. Its official verify vectors include few valid cases
(section 3), so the OpenSSL cross-check carries most of the weight; keep it permanently.

Nothing found is a correctness or security bug in the library.

**What this audit is not:** a formal third-party cryptographic audit, a side-channel evaluation
or a FIPS validation. The library itself says it hasn't had an independent audit; its author
self-audited 0.6.1 in April 2026. That's why PWX's design keeps Ed25519 alongside ML-DSA (D4):
a flaw in either alone doesn't let a forgery through.

## Conditions for use

1. **Pure mode only.** Use `sign` and `verify` of ML-DSA-65 and the chosen SLH-DSA set. Don't
   use `prehash`, `internal` or `externalMu`.
2. **Fixed context tags, always.** The library treats a missing context as an empty one, so if
   signer and verifier both forget it, signatures still verify. PWX must pass the fixed tag for each
   statement type (PQX-MIGRATION.md section 3.2) on every call, and its tests must show that a
   signature made with no context, an empty context or another statement type's tag is refused.
3. **Strict success.** Only a return value of exactly `true` counts as valid. Anything else, and
   any thrown error, is a refusal.
4. **Wrap every call and check sizes first.** `verify` returns `false` for a bad signature but
   **throws** for a wrong-length key, non-byte input, a context over 255 bytes or an unknown option.
   PWX checks exact lengths before calling (D10: ML-DSA-65 key 1,952 and signature 3,309 bytes;
   SLH-DSA-SHA2-128s key 32 and signature 7,856 bytes), catches everything and maps it to
   `PQX_ERR_MALFORMED_PAYLOAD`.
5. **Trust comes from the key ID, not from key checks.** Neither scheme can validate a public key
   (an all-zero key simply returns `false`). A key is trusted only through PWX's key ID over its
   exact bytes and the publisher lineage (D3, D6).
6. **Signatures aren't unique.** Hedged ML-DSA and SLH-DSA signatures differ every time. PWX never
   uses signature bytes as an identifier, cache key, or replay or deduplication key; it uses the
   statement's hash.
7. **Signing on the author's device.**
   - The code isn't constant-time (F2): sign only on the author's own device, with the default
     hedged signing (never `extraEntropy: false` for real keys).
   - Prefer the browser's native ML-DSA for signing where `SubtleCrypto.supports('sign',
     'ML-DSA-65')` is true and the vectors pass.
   - **Sign, then verify before publishing,** with the other implementation where one exists
     (native ↔ noble), to catch faults and bugs.
   - The raw secret key is a `Uint8Array` in JS memory while signing. Keep it encrypted at rest
     (the Signer's passphrase-locked storage), decrypt it only to sign, and wipe it after; wiping in
     JS is best effort.
8. **Vendor exactly the 13 files** listed below. Rewriting their bare `@noble/…` imports to
   relative paths (service workers don't support import maps) changes their bytes, so the rewrite
   must be a scripted, repeatable step that records the SHA-256 of each file both before (matching
   this audit) and after (what PWX pins). Never vendor ML-KEM, Falcon, `hybrid.js`, `webcrypto.js`
   or `legacy.js`.
9. **Keep the cross-checks in PWX's test suite, in every target engine:** the vector harness
   (Node, Chromium, Firefox, WebKit; green only when every result matches, including the exact
   expected pre-hash refusals), the Chromium native differential, and the OpenSSL cross-check for
   ML-DSA-65 and the chosen SLH-DSA set.
10. **Updates are deliberate:** a new version means repeating sections 1–5 before the pinned
    hashes change.

## 1. Provenance and supply chain — pass

Raw log: [`results/provenance.txt`](../evidence/noble-audit-2026-12-05/results/provenance.txt).

| Check | Result |
| --- | --- |
| `npm audit signatures` | all 4 packages: **verified registry signatures** and **verified attestations** (npm checks the Sigstore bundles cryptographically) |
| npm tarball SHA-512 | `f8ff7df3…e967f9`, equals the subject digest of the SLSA v1 provenance attestation |
| Provenance builder | GitHub-hosted runner, workflow `.github/workflows/release.yml` at `refs/tags/0.7.1` |
| Source commit | `a23736036d4d5b34dd3a9e0ee312fd43d00154ac`; GitHub reports the commit and tag signatures **valid** |
| Published `src/` vs git tag | identical |
| Rebuild from tag | `tsc` 6.0.3 with the pinned `@paulmillr/jsbt` 0.7.1 config, sandboxed with no network: all 9 published `.js` files **byte-identical** (hashes in the log) |
| Install scripts | none |
| Dependencies | `@noble/hashes`, `@noble/curves`, `@noble/ciphers` pinned at exactly 2.4.0; hashes and curves source commits signed and **valid**; every vendored dependency file rebuilds **byte-identically** |

Prior external audits cover earlier versions of the dependencies (noble-hashes, noble-curves), not
`@noble/post-quantum`.

## 2. Code review — no defects found

Read against FIPS 204 and FIPS 205: `ml-dsa.ts` (881 lines), `_crystals.ts` (314), the relevant
parts of `utils.ts` and `slh-dsa.ts`.

**ML-DSA verify (FIPS 204 Algorithm 8):** signature length checked before decoding (wrong length
returns `false`); hint decoding enforces per-row counts ≤ ω, strictly increasing indices and zero
padding (Algorithm 21); z decodes to [−(γ1−1), γ1] and ‖z‖∞ < γ1 − β is checked; the public key
must be exactly the right length, and every 10-bit t1 value is valid per the standard; c̃ is
compared with a constant-time byte comparison; `SampleInBall` uses the whole c̃, as the final
standard requires.

**ML-DSA sign (Algorithm 7):** hedged by default (32 fresh random bytes); `extraEntropy: false`
gives the standard's deterministic variant; all rejection conditions present (‖z‖∞, ‖r0‖∞, ‖ct0‖∞,
hint count). Secret intermediates are wiped on most paths; a few from the final accepted round
(`cs2`, `r0`, `ct0`) aren't. Wiping in JS is best effort either way.

**Message formatting:** M′ = 0x00 ‖ |ctx| ‖ ctx ‖ M; contexts over 255 bytes are refused on both
sign and verify.

**Arithmetic:** coefficient products stay within 46 bits, inside JavaScript's exact 53-bit range;
bit-packing accumulators stay within 32 bits (checked at construction); matrix and mask expansion
use the standard's byte order (Algorithms 32–34).

**SLH-DSA verify (FIPS 205 Algorithm 20):** wrong-length signature returns `false`; FORS roots and
WOTS+ chains rebuilt; the tree index uses BigInt masked to h − h′ bits and the leaf index to h′
bits (a classic bug spot); final root compared in constant time.

**Randomness:** `crypto.getRandomValues`, failing hard if absent; no userspace generator.

**Changes since the author's self-audit (0.6.1 → 0.7.1):** about 600 changed lines in the
in-scope files: hardening (wiping secrets, refusing unknown options, stricter input checks) and
pre-hash XOF lengths. The tests below cover the current code.

## 3. Official test vectors — pass in Node, Chromium, Firefox and WebKit

Own harness ([`harness/vectors-core.mjs`](../evidence/noble-audit-2026-12-05/harness/vectors-core.mjs))
against the **published npm files**, vectors fetched directly from NIST and C2SP (not the library's
own mirror). Node runs had no network and no access to the machine's files or keys. The same harness
ran in all three browser engines with identical results
([`results/vectors-node.txt`](../evidence/noble-audit-2026-12-05/results/vectors-node.txt),
[`results/vectors-browsers.txt`](../evidence/noble-audit-2026-12-05/results/vectors-browsers.txt)).

| Source | Suite | Result |
| --- | --- | --- |
| NIST ACVP-Server `c719d09` | ML-DSA keyGen | 75/75 |
| | ML-DSA sigGen (pure, internal, external-μ; deterministic and hedged) | 270/270 |
| | ML-DSA sigVer (pure, internal, external-μ) | 135/135 |
| | SLH-DSA keyGen (all 12 sets) | 120/120 |
| | SLH-DSA sigVer (pure, internal; 48 of the 336 are valid signatures) | 336/336 |
| | SLH-DSA sigGen, SHA2-128s (pure, internal) | 28/28 (Node) |
| | SLH-DSA sigGen, all 12 sets (pure, internal) | 336/336, and 0 wrong answers in pre-hash (see below) |
| | SLH-DSA sigGen, run per set with the new harness | SHA2-128s/128f/192f/256f, SHAKE-128f/192f/256f: 28/28 each, refusals as predicted |
| C2SP Wycheproof `c0cfeee` | ML-DSA-44/65/87 verify | 180/180, 210/210, 241/241 |
| | ML-DSA sign from seed and from expanded key | all pass (86+73, 105+78, 96+69) |
| | seed → public key, including groups with invalid seeds | 28/28, 42/42, 42/42 |
| Library's own suite | 235 tests | all pass |

**Pre-hash groups are counted separately** and never as passes when the library refuses: it
refuses hashes weaker than the parameter set's security level (F3). Results: ML-DSA sigGen 41 pass,
49 refused; ML-DSA sigVer 20 pass, 25 refused; SLH-DSA sigVer 80 pass, 88 refused; **0 wrong
answers** (checked case by case in `prehash-mldsa.txt` and `prehash-slhdsa.txt`). The harness
holds the exact refusal counts as expected values, so it's green when nothing changed and red when
anything did.

**All-sets SLH-DSA signing:** the full run (`vectors-slh-sign.txt`, written by the first harness,
which counted every refusal as a failure) matched 472 of 624 signatures. The remaining 152 are
exactly the number of pre-hash cases whose hash is weaker than the set's security level, predicted
from the vector metadata alone (`slh-siggen-refusals.py`), with per-set counts (6, 14, 18) that match
the per-set runs. So every pure and internal signature in all 12 sets is correct, and so is every
pre-hash signature the library agrees to make.

**SLH-DSA verify coverage is thin:** only 48 of the 336 official verify vectors are valid
signatures (2 for SHA2-128s pure mode), and Wycheproof has no SLH-DSA files. Section 4b fills
that gap with OpenSSL.

## 4. Differential tests against independent implementations — pass

### 4a. Chromium's native ML-DSA (BoringSSL)

For each of ML-DSA-44, -65 and -87: 300 random keys and 33,000 mutated inputs (bit flips,
corrupted c̃, z set to random and maximum values, hint counts, order, padding and duplicates,
truncation, extension, all-zero signatures, flipped message, context and key bytes), with random
messages and random contexts of 0–255 bytes.

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| Same seed → same public key | 300/300 | 300/300 | 300/300 |
| Native signs, noble verifies | 300/300 | 300/300 | 300/300 |
| Noble's hedged signature verifies natively | 300/300 | 300/300 | 300/300 |
| Noble's deterministic signature verifies natively | 300/300 | 300/300 | 300/300 |
| Mutated inputs, same answer | 33,000/33,000 | 33,000/33,000 | 33,000/33,000 |
| Changed signature accepted by either | 0 | 0 | 0 |
| 256-byte context | both refuse | both refuse | both refuse |

The mutated inputs that both accepted (970, 1,333 and 1,067) were all byte-identical to the
original, for example two zero padding bytes swapped. No changed signature was accepted: no
malleability was observed. Raw: `results/diff.json`, summary `results/diff.txt`.

### 4b. OpenSSL 3.5.5

OpenSSL's own ML-DSA and SLH-DSA, driven from the command line; noble sandboxed. For each key:
same seed → same public key; OpenSSL's hedged signature verified by noble; **OpenSSL's
deterministic signature compared byte for byte with noble's**; noble's hedged signature verified by
OpenSSL; and 40 mutated copies of OpenSSL's signature judged by both (bit flips, random bytes,
truncation, extension, zeroed runs, corrupted R or c̃). Messages 1–200 bytes (OpenSSL's tool can't
sign an empty one), random contexts 0–255 bytes. Raw: `results/ossl-*.json`.

| | ML-DSA-65 | SLH-DSA-SHA2-128s | SLH-DSA-SHA2-128f | SLH-DSA-SHAKE-128s |
| --- | --- | --- | --- | --- |
| Keys | 300 | 100 | 100 | 25 |
| Same seed → same public key | 300/300 | 100/100 | 100/100 | 25/25 |
| OpenSSL signs, noble verifies | 300/300 | 100/100 | 100/100 | 25/25 |
| **Deterministic signatures byte-identical** | 300/300 | 100/100 | 100/100 | 25/25 |
| Noble signs, OpenSSL verifies | 300/300 | 100/100 | 100/100 | 25/25 |
| Mutated signatures, same answer | 12,000/12,000 | 4,000/4,000 | 4,000/4,000 | 1,000/1,000 |
| Changed signature accepted by either | 0 | 0 | 0 | 0 |

Byte-identical deterministic signatures from two independent implementations show that noble's
signing computes exactly what the standard specifies, not just something that verifies.

## 5. Behavior PWX must handle

[`results/edge.json`](../evidence/noble-audit-2026-12-05/results/edge.json)

| Input | ML-DSA-65 and SLH-DSA-SHA2-128s |
| --- | --- |
| Valid signature | `true` |
| Wrong context, missing context, signature one byte short or long, all-zero public key | `false` |
| Flipped public-key bytes | `false` (section 4) |
| Wrong-length public or secret key | throws `RangeError` |
| Signature not a `Uint8Array` | throws `TypeError` |
| Context of 256 bytes | throws `RangeError` |
| Unknown option key | throws `TypeError` |
| Empty message | works |
| Inputs after `verify` | unchanged |
| Signature passed as an offset view of a larger buffer | works |
| 10 MiB message (ML-DSA-65) | sign + verify in ~1.2 s (Node) |

## 6. Speed (pure JS, VPS)

| Engine | ML-DSA-65 sign / verify | SLH-DSA-SHA2-128s sign / verify | SLH-DSA-SHAKE-128s sign / verify |
| --- | --- | --- | --- |
| Chromium 159 | 9 ms / 2.8 ms | 4.7 s / 5.5 ms | 18.8 s / 23 ms |
| Firefox 159 | 25 ms / 6.7 ms | 6.8 s / 9.6 ms | 42.9 s / 45 ms |
| WebKit 27.2 | 26 ms / 3.8 ms | 2.4 s / 4.8 ms | 13.7 s / 14 ms |

These are timings only; correctness in each engine comes from section 3. SLH-DSA-SHA2-128s
signatures are 7,856 bytes. The SHA2 sets sign 4.0–6.3× and verify 2.8–4.7× faster than SHAKE.

## Findings

| ID | Severity for PWX | Finding | Handling |
| --- | --- | --- | --- |
| F1 | Medium | No independent third-party audit of `@noble/post-quantum`; only the author's self-audit of 0.6.1, with ~600 in-scope lines changed since | This audit, the permanent cross-checks (condition 9), and hybrid Ed25519 + ML-DSA (D4) so one flawed implementation can't let a forgery through. Revisit if an independent audit is published |
| F2 | Medium (signing only) | Not constant-time: signing uses rejection loops, early-exit norm checks and conditional arithmetic, as the README states. Verification only touches public data and isn't affected | Condition 7 |
| F3 | Low (interop) | Pre-hash modes refuse hashes weaker than the parameter set's security level (e.g. SHA-256 with ML-DSA-65), which the standard allows and NIST's vectors include, so some valid third-party pre-hash signatures can't be verified | Condition 1 |
| F4 | Low (integration) | A missing context is accepted as an empty one, and malformed keys, non-byte inputs, long contexts and unknown options throw instead of returning `false` | Conditions 2–4 |
| F5 | Info | Bare `@noble/…` imports need an import map, which service workers don't support | Condition 8 |
| F6 | Info | SLH-DSA SHAKE sets take 14–43 s to sign in browsers | Prefer SHA2 sets for D7 |
| F7 | Info | SLH-DSA has few positive official verify vectors and no browser-native implementation to compare with | OpenSSL cross-check (section 4b, condition 9) |

## Files to vendor (13, 273,751 bytes before rewriting imports)

All byte-identical to sandboxed rebuilds from signed source commits; SHA-256 of each in
`results/provenance.txt`. Found by tracing every static import from `ml-dsa.js` and `slh-dsa.js`.

```
@noble/post-quantum 0.7.1: ml-dsa.js  slh-dsa.js  _crystals.js  utils.js
@noble/hashes 2.4.0:       sha3.js  sha2.js  hmac.js  _md.js  _u64.js  utils.js
@noble/curves 2.4.0:       utils.js  abstract/fft.js  abstract/modular.js
```

## Method, environment and review

Library code ran only inside a bubblewrap sandbox (no network, no home folder, no keys) or inside
browser pages served from 127.0.0.1. Node v24.22.2; Chromium 159.0.8154.6, Firefox 159.0,
WebKit 27.2 (Playwright 1.65.2); OpenSSL 3.5.5. Harness code and raw output are in the evidence
folder; the vectors come from NIST ACVP-Server and C2SP Wycheproof at the commits above.

A separate-session reviewer, given only this report, the evidence and the source, checked the tables
against the raw files, re-read both verify paths against the standards and probed the harness. It
confirmed the ML-DSA conclusions and found no library bug. Its corrections are in this revision:
the SLH-DSA signing evidence (then missing), `legacy.js` removed from the vendor list, pre-hash
refusals no longer counted as passes, an allow-list so the harness can be green, vector runs in
Firefox and WebKit, the OpenSSL cross-check for SLH-DSA, provenance logs, and conditions 2–8.
