# PQX-01 evidence: cryptographic inventory scan

**Project owner:** Valentyn Rukhaylo  
**Date:** 2026-12-05  
**PWX commit scanned:** `5dc8f215472d87a43d185334ba3f9e6a397e58bf` (branch `spike`, tree `b42bf9f65c78c5a4e5610b474f5d2cc8507dd476`)  
**Scanner:** pqcheck 0.1.0 from [`altrudev/PostQuantum`](https://github.com/altrudev/PostQuantum) at `2f66405`  
**Raw report:** [`evidence/pqx-01-pqcheck-2026-12-05.json`](evidence/pqx-01-pqcheck-2026-12-05.json)  
**Command:** `PYTHONPATH=src python3 -m pqcheck scan <PWX>/spike --output report.json`

## What this is, and isn't

A lexical scan: it finds lines that name a cryptographic algorithm. A match is `detected`, not
proof the code runs. This scan checks the hand-made inventory in
[`PQX-01-BASELINE-AUDIT.md`](PQX-01-BASELINE-AUDIT.md) section 3 against the actual source, so
nothing is missed. It doesn't replace that audit's enforcement mapping.

Before this scan, pqcheck skipped `.mjs` files, which hold all of PWX's signing code. That was
fixed in PostQuantum PR #1, with a regression test. An earlier scan that reported 96 findings and
none in the signing code shouldn't be used.

## Totals

142 files, 326 findings: SHA family 173, EdDSA 104, ECDSA 19, RSA 17, AES 13. Of these, 43 are
hash strings in JSON (release manifests, packages) and 71 are in `tests/` and `audit/`. No
ML-KEM, ML-DSA or SLH-DSA anywhere, which matches the audit.

## Shipped code, by file

| File | Found | Role |
| --- | --- | --- |
| `tools/pack.mjs` | EdDSA, SHA | Signs packages (Ed25519 over the canonical manifest), file hashes |
| `lib/pwx-verify.mjs` | EdDSA, SHA | Verifies packages |
| `lib/pwx-keys.mjs` | EdDSA, SHA | Key IDs (SHA-256 of the canonical key) |
| `lib/pwx-note.mjs` | EdDSA, SHA | Signed notes (C2SP checkpoint format) |
| `lib/pwx-status.mjs` | EdDSA | Release status list |
| `lib/pwx-receipt.mjs` | EdDSA, ECDSA P-256, SHA | Offline receipts; P-256 for authors' hardware keys |
| `lib/pwx-merkle.mjs`, `log/tiles.mjs` | SHA | Merkle tree and log tiles |
| `log/log.mjs` | EdDSA, ECDSA P-256, SHA | Log entries and checkpoints |
| `log/witness-service.mjs`, `log/devlog.mjs` | EdDSA | Witness cosignatures, dev log |
| `tools/make-release.mjs`, `tools/pwx-log.mjs`, `tools/build-packages.mjs`, `tools/install-witness.sh` | EdDSA, SHA | Loader release signing, log tool, test packages, witness key |
| `tools/pin-runtime.mjs` | SHA | Runtime hash pins |
| `loader/sw.js`, `local/pwx-local.mjs`, `server/serve.mjs`, `extension/guard.js` | EdDSA, SHA | Loader release checks (hosted, local, dev server, Guard) |
| `app-origin/sw.js`, `app-origin/bootstrap.js`, `loader/loader.mjs`, `loader/sealed.mjs`, `lib/pwx-sealed-csp.mjs` | SHA | Runtime pins and file hashes |
| `loader/vault.mjs` | AES, SHA (+ PBKDF2, HKDF, WebAuthn PRF, by hand) | Sealed-app data encryption |
| `signer/approval.mjs` | EdDSA, ECDSA P-256, SHA | Device approvals |
| `signer/device.mjs` | AES, EdDSA, SHA (+ PBKDF2, by hand) | Passphrase-locked device keys |
| `lib/pwx-tsa.mjs` | RSA, ECDSA, SHA | FreeTSA RFC 3161 tokens (FreeTSA's key is RSA-4096) |
| `lib/pwx-stamp.mjs`, `lib/pwx-ots.mjs` | SHA (+ RSA/ECDSA names) | Time stamps; OpenTimestamps is hash-based |

## Found by hand (pqcheck has no rule for these yet)

- **PBKDF2-SHA-256, 600,000 iterations**, random salt: `loader/vault.mjs` (`PBKDF2_ITER`) and
  `signer/device.mjs` (`ITER`). Iterations are stored per record, so they can be raised later.
- **HKDF and the WebAuthn PRF extension**: `loader/vault.mjs` (unlock by the device's passkey).
- **`crypto.getRandomValues`**: `loader/vault.mjs`, `signer/device.mjs`, `lib/pwx-tsa.mjs`.
- No X25519, ECDH or RSA key exchange: PWX doesn't establish shared secrets, so ML-KEM isn't
  needed (matches PQX-MIGRATION.md section 2).

## Additions to the audit's inventory

1. **FreeTSA tokens are RSA-signed.** They're quantum-vulnerable evidence and should be labelled
   legacy, as the migration plan already says.
2. **OpenTimestamps evidence is hash-based** (SHA-256 commitments anchored in Bitcoin's
   proof-of-work chain). It doesn't depend on Ed25519 or RSA, so a release that's logged and
   anchored before large quantum computers exist stays provably existing at that time afterwards.
   This should be recorded as durable time evidence in the decision register.
3. **The Guard extension and dev server** (`extension/guard.js`, `server/serve.mjs`) also verify
   Ed25519 loader releases. They're outside the hosted path but must move with the loader policy.

## Known scanner gaps (PostQuantum backlog)

No rules for PBKDF2, HKDF, Argon2 or random sources; hash strings in JSON are counted as
findings; no call-path correlation. They're recorded here so the scan isn't over-trusted.
