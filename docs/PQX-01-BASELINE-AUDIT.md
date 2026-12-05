# PQX-01 Baseline Audit

**Project owner:** Valentyn Rukhaylo  
**Repository:** `altrudev/PWX`  
**Branch reviewed:** `spike`  
**Reviewed commit:** `83fd1930fa3f5ad18b92c8bfe41fe28348226fd4`  
**Tree:** `ff1b3b9541b8211ed876bc2f4aaf177030bf2379`  
**Review date:** 2026-12-04  
**Review type:** GitHub source/tree inspection; not a local checkout or execution of the test suite  
**Gate status:** **CLOSED 2026-12-05** — every checklist item below is done and signed off by the project owner. PQX-02 is authorized.

## 1. Executive result

The current spike is substantially beyond the early demo described in parts of the repository documentation. It has a classical Ed25519 package signer/verifier, a publisher key-history implementation, a whole-log status list with Merkle and witness checks, offline receipt verification, timestamp evidence, a separate two-device Signer prototype, and both hosted and local loader-integrity mechanisms.

Those systems are not equivalent to the proposed PQX architecture. The reviewed implementation remains classical:
- Package, publisher key-history, log, witness, loader-release, and local-release signatures are Ed25519.
- Device approval supports Ed25519 and an ECDSA P-256 hardware-key format; the documented native hardware integration is not built.
- The Signer prototype is not integrated into the loader's package-acceptance path.
- Package receipts are checked but remain in soft mode: missing or invalid receipts are displayed and do not block installation.
- Hosted loader integrity retains a documented service-worker replacement boundary.
- No ML-DSA-65 provider, PQC package envelope, PQC lineage, PQC log/witness format, or PQC loader verification was found in the reviewed source tree.

The proposal's first principle—verify existing enforcement before adding PQC—is therefore essential. The next engineering task is to complete the local reproducibility and test-evidence portion of PQX-01, then freeze the protocol decisions. Do not start PQX-02 implementation until that gate is signed off.

## 2. Baseline identity and repository discrepancies

The reviewed GitHub branch resolves to commit `83fd1930fa3f5ad18b92c8bfe41fe28348226fd4`, whose parent is `0b385dd3cf6c794b9b4dc7452be6009ee6008fb0`. The reviewed tree contains 247 entries and includes the application loader, app-origin bootstrap, local loader, signer, log, library, and test suites.

| Evidence | Observed value | Finding |
| --- | --- | --- |
| `spike/VERSION` | `0.5.7` | Version file agrees with the handover |
| `spike/local/release.json` | release `0.5.7`, kernel 1 | Signed local release manifest declares 0.5.7 |
| `docs/HANDOVER.md` | last updated 2026-12-02; spike 0.5.7 | Current handover identifies the reviewed baseline |
| Root `README.md` | says spike release 0.4.10 | Stale status statement; must be reconciled |
| `docs/SPEC.md` | says draft describes code at commit `25b2621` | Historical baseline statement; must be reconciled or clearly labelled |
| Proposal path `tools/pack.mjs` | not present at repository root | Actual packer is `spike/tools/pack.mjs` |
| `docs/AUDIT.md` | references older audit commits and 2026-11-15 status | Historical audit record, not a complete 0.5.7 PQX baseline |

The repository layout and version discrepancies are recorded rather than silently corrected. PQX-01 must identify the canonical source paths and release baseline before implementation. In particular, all references to the packer in the PQX work must use `spike/tools/pack.mjs` unless the project deliberately changes the layout.

## 3. Cryptographic inventory: observed implementation

| Surface | Observed implementation | PQX gap / required work |
| --- | --- | --- |
| Package creation | `spike/tools/pack.mjs` imports an Ed25519 JWK, hashes package files with SHA-256, canonicalizes the manifest, and signs it with Ed25519 | No hybrid envelope, ML-DSA-65 signature, algorithm agility, or PQC proof |
| Package verification | `spike/lib/pwx-verify.mjs` accepts `sig.alg === "ed25519"`, checks publisher/key equality, verifies the canonical manifest, validates file hashes and installed-version rollback | No versioned v1 policy state machine or PQC fail-closed branch |
| Canonicalization | Strict parser rejects duplicate keys, limits nesting to 64 and text to 64 MiB, accepts safe integers only; canonicalizer sorts object keys using JavaScript UTF-16 ordering | Existing rules are useful groundwork but are not yet a complete signed-transcript specification for all PQX object types; define Unicode, paths, ordering, schema versions, exact signed bytes, and domain separation |
| Key identifiers | `spike/lib/pwx-keys.mjs` hashes canonicalized public-key objects with SHA-256 | Differs from proposal's algorithm-ID + separator + raw-public-key derivation; migrate only under a versioned protocol with vectors |
| Publisher lineage | `create`, `rotate`, and `recover` events in the witnessed log; Ed25519 keys; seven-day rotation wait and committed recovery key | No ML-DSA lineage, no PQ proof of possession, and v0-to-hybrid authorization rules are not defined in code |
| Device approvals | `spike/signer/approval.mjs` supports Ed25519 and P-256; approvals bind author, app, version, and manifest hash; threshold counts distinct devices | Separate Signer prototype; loader acceptance does not require these approvals. P-256 is a supported signature format, not proof that the key is hardware-backed |
| Hardware integration | Signer documentation/tests use a non-extractable P-256 WebCrypto key as a stand-in; native chip access is documented as not built | Do not label the existing test stand-in hardware-backed; define evidence tiers and implement actual native platform integration separately |
| Log and witnesses | `spike/log/log.mjs` signs entries/checkpoints with Ed25519; witnesses use Ed25519 cosignatures and consistency proofs | No hybrid/PQC checkpoints or witness receipts |
| Witness trust | `spike/loader/log-trust.mjs` pins one ALTRU witness with quorum 1 | Not an independent multi-operator witness quorum; establish independence, quorum, rotation, and failure policy |
| Receipts | `spike/lib/pwx-receipt.mjs` verifies offline receipt binding, inclusion, checkpoint and witness trust | Loader explicitly treats receipt absence/failure as soft status, not install refusal |
| Release status | `spike/lib/pwx-status.mjs` checks the whole log against the witnessed root and prior root; loader cross-checks host and mirror when both are available | Offline clients cannot learn revocations newer than their last trusted checkpoint; freshness and first-install policy need explicit status semantics |
| Timestamps | Existing receipt path supports FreeTSA RFC 3161 stamps; handover also records OpenTimestamps anchoring | Existing external time evidence is not PQ-verified; specify witness checkpoint time bounds and legacy TSA treatment |
| Loader release | Hosted worker verifies an Ed25519-signed release and file hashes; the worker itself is a host-delivered trust boundary | A compromised host can replace the worker; the docs acknowledge this. A digest checked only by the replaced loader is not an independent bootstrap anchor |
| Local loader | `spike/local/pwx-local.mjs` verifies the local release with a pinned Ed25519 public key before serving the bundle | Stronger local trust boundary, but still classical; document how the local executable and pinned key are independently authenticated |
| Symmetric/storage crypto | SHA-256 and AES-GCM are present in current system; PBKDF2 and browser credential mechanisms are used in related key/storage paths | Retain only after inventorying exact parameters, use sites, and key-wrapping semantics; do not infer all storage paths from the package signer |

## 4. Existing controls and enforcement classification

| Control | Current classification | Evidence / qualification |
| --- | --- | --- |
| Strict package parsing and duplicate-key rejection | Implemented in source | `spike/lib/pwx-verify.mjs` |
| Ed25519 package signature verification | Implemented in source | Packer and verifier; no PQC |
| Package file integrity | Implemented in source | SHA-256 hashes checked against manifest |
| Installed package rollback prevention | Implemented in source | Version and same-version content checks in loader |
| Publisher key history | Implemented in loader path | Whole status list and key events checked; current event scheme is classical |
| Revocation/withdrawal | Implemented in loader path | Whole-log status list; freshness is limited by last successful check |
| Transparency receipts | Implemented, **soft mode** | Checked offline; absence or invalidity does not block installation |
| Witness consistency | Implemented in source | Merkle consistency proofs; current configured production trust has one ALTRU witness and quorum 1 |
| Two-device Signer | Prototype and tests exist; not wired into loader acceptance | Handover and Signer spike documentation explicitly state it is not used by loader |
| Hardware-backed approval | Not implemented end-to-end | Native TPM/Secure Enclave/Android Keystore access is documented as not built |
| Hosted loader self-integrity | Partially implemented with known host boundary | Signed loader release and pinned file hashes; host can replace the service worker |
| Local loader self-integrity | Implemented as a classical signed bundle check | Ed25519 release signature and pinned key |
| PQC provider / ML-DSA-65 | Absent in reviewed source | No PQC provider, signature envelope, key history, checkpoint, or KAT suite found |
| PQC fail-closed anti-downgrade | Absent | No PQC policy state exists yet |

## 5. Canonicalization and protocol observations

The existing package parser already rejects duplicate object keys, floating-point numbers, unsafe integers, excessive nesting, and oversized input. The current canonicalizer sorts object keys by JavaScript's UTF-16 ordering and serializes strings, safe integers, booleans, null, arrays, and objects.

That is a useful v0 baseline, but PQX must not simply reuse the current helper as an implicit protocol definition. PQX needs separately versioned canonical transcripts for package statements, publisher key events, device approvals, log checkpoints, witness receipts, and loader releases.

The current package signature covers the canonical manifest. The package receipt is attached after signing and checked independently. PQX must explicitly retain or revise that separation: the signed statement must bind the package identity, version, previous release digest, permissions, file digests, publisher identity, key identifiers, and lineage head. Proof metadata may be attached separately only where its exact binding and verification rules are specified.

The current `keyId` function hashes a canonicalized key object, not the proposal's algorithm-tagged raw-key derivation. Treat this as a protocol-version migration, not a silent replacement.

## 6. Trust and policy gaps that must be resolved before PQX-02

1. **First-install offline downgrade.** With no prior publisher state or trusted recent checkpoint, an offline verifier cannot know that the publisher has already established a hybrid policy. A warning alone does not prevent rollback. Define the required identity pin/checkpoint and how the UI reports unknown policy freshness.
2. **Offline revocation freshness.** A bundled proof establishes what was in the witnessed log at that checkpoint. It cannot reveal a later revocation. Define checkpoint age, persisted highest-seen state, historical validity, current trust, and no-sync behavior.
3. **v0-to-hybrid transition.** There is no old ML-DSA key. Define the event-specific authorization by the legacy key, new ML-DSA proof of possession, independent logging/witnessing, and recovery if the old key is compromised.
4. **Device assurance.** Keep the fact that a signature verifies separate from the claim that a key is hardware-protected or user-presence-gated. The current P-256 test stand-in is not hardware evidence.
5. **Loader trust anchor.** The hosted service-worker replacement boundary is documented. Define and validate an independent bootstrap trust anchor before claiming full loader integrity.
6. **Witness independence.** A quorum of one ALTRU-operated witness does not provide multi-operator independence. Specify witness diversity, quorum, key rotation, availability, and equivocation evidence.
7. **Receipt enforcement policy.** Current soft mode is an explicit gap relative to any future policy requiring logged releases. Decide versioned enforcement and migration behavior; do not flip the live policy as part of PQX-01.
8. **Crypto provider boundaries.** Separate signatures, KEM (only if introduced), hashing/Merkle, KDF/key wrapping, and protocol policy. The provider must report capabilities but must not choose a weaker policy.
9. **Implementation assurance.** FIPS 204 KATs are necessary test evidence, not proof of side-channel resistance, code audit, reproducible build, or FIPS validation. Specify provenance, reproducibility, malformed-input tests, resource bounds, and independent review.

## 7. Test and CI evidence

The repository contains dedicated test scripts for package verification, key history, Signer approvals, receipt verification, release status, witness/log behavior, offline operation, local loader behavior, bootstrap trust, and a Chromium/Firefox/WebKit matrix. The handover reports prior passing results, including a 47-unit-test count and cross-browser results. Those are repository-reported results, not results independently reproduced during this source review.

For the reviewed commit `83fd1930fa3f5ad18b92c8bfe41fe28348226fd4`, the GitHub Actions query returned one push workflow run:
- `safeaudit`: completed, conclusion `success`.

No full test-matrix run was returned for this commit. The branch metadata reports `protected: false`. The current audit therefore does not establish a passing PQX baseline test run or a protected release gate.

Before closing PQX-01, run and retain output from at least:
- `node --test tests/verify.test.mjs tests/capdiff.test.mjs tests/keys.test.mjs`
- `bash tests/run_signer.sh`
- `bash tests/run_log.sh`
- `bash tests/run_receipt.sh`
- `bash tests/run_release_status.sh`
- `bash tests/run_trust.sh`
- `bash tests/run_all.sh`
- `bash audit/run.sh`
- The repository's `safeaudit` workflow.

Tests that require the configured browser profiles, Go interop, or signing keys must run in the documented project environment. Do not copy private signing keys into GitHub or this audit record.

## 8. Exact source references reviewed

All paths below are from branch `spike` at reviewed commit `83fd1930fa3f5ad18b92c8bfe41fe28348226fd4`.

| File | Blob SHA |
| --- | --- |
| `spike/VERSION` | `d3532a107eeb1f4b738ab061f2388cdaf7d36391` |
| `spike/local/release.json` | `922accd74ceefada2a00dd28fd0447bc97098bd7` |
| `spike/tools/pack.mjs` | `2421140f572704ea964b7f7716e4afd4b0635f51` |
| `spike/lib/pwx-verify.mjs` | `9faef7ff0a24aa669247799680f705c5284afd86` |
| `spike/lib/pwx-keys.mjs` | `01a2ef5e20e2b62a9a306470f05a278e67ac8336` |
| `spike/lib/pwx-status.mjs` | `0b39e89648dce1331ebb68076b9e5d19107d24d1` |
| `spike/signer/approval.mjs` | `0c631e2a84e44a24397452a0336e339cf085cfd8` |
| `spike/log/log.mjs` | `a00f40d5d27f01fb278c179eb074cfa0c13b3b61` |
| `spike/loader/loader.mjs` | `28a3a3ab44abe5a44a7bc429225ab28a488f9396` |
| `spike/loader/sw.js` | `001a17dbb515253afdf883b4c5db9e34e3c4f515` |
| `spike/loader/log-trust.mjs` | `dc93fc6f4caad1d03d094b6200062e1993ef2d0f` |
| `spike/local/pwx-local.mjs` | `776807c6b2398b6d3ce3cd79ceac84b79c71a6fb` |
| `spike/tests/run_all.sh` | `a4b59778b4592d767f193130503a649a4c5d3993` |

## 9. PQX-01 closure checklist

- [x] Identify current `spike` branch head and repository tree.
- [x] Confirm version file and local release manifest.
- [x] Locate actual packer and loader entrypoints.
- [x] Map current package signing and verification.
- [x] Map publisher key history, device approval prototype, log, witness, receipt, status, and timestamp paths.
- [x] Identify documented hosted and local loader trust boundaries.
- [x] Record existing test entrypoints and CI evidence returned for the reviewed commit.
- [x] Verify the exact local checkout and working-tree cleanliness at the same commit. (2026-12-05: VPS checkout at `5dc8f21`, 0 tracked changes; see [`PQX-01-EVIDENCE-2026-12-05.md`](PQX-01-EVIDENCE-2026-12-05.md).)
- [x] Reconcile version/path discrepancies in the authoritative project documentation. (Done in [`PQX-01-FOLLOWUP-2026-12-04.md`](PQX-01-FOLLOWUP-2026-12-04.md).)
- [x] Execute the required baseline tests in the documented project environment and retain logs. (2026-12-05: every suite, all three engines; see [`PQX-01-EVIDENCE-2026-12-05.md`](PQX-01-EVIDENCE-2026-12-05.md).)
- [x] Finalize and approve the PQX protocol decision register and byte-for-byte test-vector plan. ([`PQX-DECISIONS.md`](PQX-DECISIONS.md), approved 2026-12-05.)
- [x] Project-owner sign-off that all existing enforcement gaps are mapped. (Valentyn Rukhaylo, 2026-12-05.)

**Decision:** PQX-01 source inspection has produced a concrete baseline map, but the milestone remains open. No PQC provider, package format, key format, loader policy, live demo, or production behavior has been changed. PQX-02 is blocked until the unchecked items above have evidence and approval.
