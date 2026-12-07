# PWX PQX: Post-Quantum Trust Architecture Roadmap

**Author and project owner:** Valentyn Rukhaylo  
**Status:** Pre-implementation specification and gated roadmap  
**Target branch:** `spike`  
**Target baseline:** `spike` release 0.5.7 (must be re-verified against the exact current tree before implementation)  
**Scope:** Package authenticity, publisher identity and lineage, device approvals, key rotation and recovery, transparency logs, witnesses, timestamps, offline verification, and loader/runtime integrity.

This document adopts the **PWX PQX: Post-Quantum Trust Architecture Proposal** as the governing roadmap. The six milestones, core principles, cryptographic inventory, target algorithms, state model, and cross-browser objectives below preserve that proposal. Additional security requirements are recorded as implementation gates where needed to make the proposal safe to implement.

This is a design and execution roadmap. It does **not** claim that PWX is post-quantum secure, and it does not authorize a package-format change or production rollout before the relevant gates pass.

## PQX-01 baseline audit

The source-level baseline review is recorded in [`PQX-01-BASELINE-AUDIT.md`](PQX-01-BASELINE-AUDIT.md), with the documentation-reconciliation and evidence update in [`PQX-01-FOLLOWUP-2026-12-04.md`](PQX-01-FOLLOWUP-2026-12-04.md). The README version and historical SPEC baseline have been clarified. On 2026-12-05 the local checkout was verified and every baseline suite was run in all three engines ([`PQX-01-EVIDENCE-2026-12-05.md`](PQX-01-EVIDENCE-2026-12-05.md)), and a source-level inventory scan was recorded ([`PQX-01-INVENTORY-SCAN.md`](PQX-01-INVENTORY-SCAN.md)). The project owner approved the protocol decision register ([`PQX-DECISIONS.md`](PQX-DECISIONS.md)) and the test-vector plan on 2026-12-05, after the ML-DSA/SLH-DSA library audit ([`audits/noble-post-quantum-0.7.1.md`](audits/noble-post-quantum-0.7.1.md)). **PQX-01 is closed.** PQX-02 (crypto provider and ML-DSA-65) was completed on 2026-12-05 ([`PQX-02.md`](PQX-02.md)); PQX-03 is next.

## 1. Objective and governing principles

Upgrade PWX from a classical signature model to a versioned hybrid-to-post-quantum trust architecture while preserving valid v0 package verification, offline verification, and Chromium, Firefox, and WebKit support.

The PQX roadmap hardens the complete trust chain:
- Package and release signatures.
- Publisher identity, key lineage, rotation, and recovery.
- Device approvals and privileged-event quorum.
- Transparency log checkpoints and witness receipts.
- Timestamp evidence and long-term verification.
- Loader/runtime integrity and the PQC implementation supply chain.

The five governing principles are:

1. **Enforce existing checks before layering PQC.** Confirm the actual enforcement of classical signatures, integrity, anti-downgrade, revocation, log, and receipt checks in the current loader.
2. **Cryptographic agility.** Route cryptographic operations through a stable provider boundary with explicit algorithm identifiers and capability reporting.
3. **Cryptographic lineage.** Preserve verifiable history across publisher keys, devices, releases, rotations, and recoveries, including v0 → v1-hybrid → v1-pqc.
4. **Long-term offline verification.** Make releases independently verifiable offline using self-contained lineage, inclusion, and witness proof bundles.
5. **Fail-closed anti-downgrade.** Never fall back silently from a required hybrid or PQC policy to classical-only verification when a PQC signature is missing, invalid, or unsupported.

## 2. Cryptographic inventory and target policy

This inventory reflects the proposal and prior source-level observations. It is **not** a verified statement about the current loader's enforcement. PQX-01 must map each primitive to its actual implementation, call sites, tests, and enforcement points.

| Surface | Current primitive (to verify) | Target policy |
| --- | --- | --- |
| Package and release signatures | Ed25519 | Hybrid Ed25519 + ML-DSA-65, then ML-DSA-65 under a separately versioned policy |
| Publisher identity and lineage | Ed25519 | Hybrid Ed25519 + ML-DSA-65; append-only key events |
| Device approvals | Ed25519 | WebAuthn/classical plus ML-DSA-65, with explicit assurance tiers |
| Hardware approval | ECDSA P-256 | Retain for the hardware/WebAuthn tier and pair with ML-DSA-65 |
| Transparency log and witnesses | Ed25519 | Hybrid / ML-DSA-65 checkpoints and witness receipts |
| External timestamps | RSA / ECDSA certificates | Witness-cosigned log checkpoints and a separately reviewed TSA policy |
| File and Merkle integrity | SHA-256 | Retain SHA-256 initially; standardize encodings and tree rules |
| Local data encryption | AES-256-GCM | Retain AES-256-GCM |
| Passphrase / key derivation | PBKDF2-SHA-256 | Retain with hardened parameters; evaluate Argon2id where consistently supported |
| Loader/runtime integrity | Host / loader verification | Signed loader release and pinned PQC WASM digest, rooted in an independent trust anchor |

ML-DSA-65 is the initial post-quantum signature profile. ML-KEM is not a signature replacement and is not part of package signing. Consider ML-KEM only if PWX adds a protocol that establishes shared secrets.

## 3. Canonical signing, domains, and key identifiers

### 3.1 Canonical statement

Use RFC 8785 JSON Canonicalization Scheme (JCS) over a detached statement payload, or a dedicated canonical byte format. The protocol must specify:
- Strict schema validation and rejection of duplicate JSON property names.
- UTF-8 handling and a single Unicode normalization policy.
- No floating-point values; define integer ranges and reject overflow.
- Deterministic array ordering where order is semantically irrelevant; preserve explicit order where it is meaningful.
- File path normalization, traversal rejection, and duplicate-path rejection.
- Exact bytes covered by each signature.
- Separation between signed statement fields and attached proof/transport metadata.

The `mode`, policy labels, algorithm list, and version fields that determine verification policy must themselves be authenticated by the signed statement or trusted identity policy. An unsigned envelope field must never select a weaker verification path.

### 3.2 Domain separation

Use the following protocol domains as the initial fixed registry:

- `pwx:pqx:v1:package-release`
- `pwx:pqx:v1:publisher-key-event`
- `pwx:pqx:v1:device-approval`
- `pwx:pqx:v1:log-checkpoint`
- `pwx:pqx:v1:witness-receipt`
- `pwx:pqx:v1:loader-release`

Pass the ASCII domain tag through the ML-DSA-65 FIPS 204 context parameter (maximum 255 bytes). Define one deterministic, reviewed domain-separation construction for Ed25519 and ECDSA P-256. Avoid accidental double-separation or inconsistent prehash behavior. Publish byte-for-byte test vectors for every signed object type.

### 3.3 Key identifiers

Use the proposal's deterministic derivation:

`<alg-prefix>:<base64url(SHA-256(utf8(algId) || 0x00 || rawPublicKeyBytes))>`

Algorithm identifiers, raw key encodings, and canonical base64url rules must be fixed by the protocol. Reject mismatched identifiers and non-canonical encodings.

## 4. Signature policy and publisher lineage

### 4.1 Versioned state machine

- **v0:** Accept only when the publisher's trusted policy permits legacy packages and no higher policy has been established. A first-time offline install with no pinned identity or trusted recent checkpoint is an explicit trust-on-first-use decision; it cannot establish that the package is the latest release or that no hybrid upgrade has occurred.
- **v1-hybrid:** Require both valid Ed25519 and ML-DSA-65 signatures over the exact same canonical statement, plus integrity, anti-downgrade, lineage, and proof checks.
- **v1-pqc:** Require ML-DSA-65 under the publisher's established PQC policy. Fail closed if the signature is absent/invalid or no supported PQC verifier is available.

Never downgrade from v1-hybrid or v1-pqc to v0. Feature detection reports capability; it does not authorize a weaker policy.

### 4.2 Key event chain

Preserve the proposal's append-only event types:
- `genesis`
- `v0-to-hybrid-upgrade`
- `hybrid-rotation`
- `recovery`

Each event must bind publisher identity, sequence number, previous-event hash, key set, policy, effective point, approvals, and log reference. Hybrid events require signatures from the applicable prior and new key material according to the event's authorization rules.

A v0-to-hybrid transition needs special treatment: no prior ML-DSA key exists to sign the transition. Define explicit legacy-key authorization, new ML-DSA proof of possession, independent log inclusion, witness quorum, and a recovery route if the old classical key is suspected compromised. A classical key must not be allowed to authorize its own recovery after compromise.

### 4.3 Recovery and revocation

Routine rotation and compromise recovery are distinct procedures. Recovery must use a pre-established recovery mechanism, an independently pinned trust anchor, or out-of-band identity re-establishment—not a compromised key's signature. Preserve historical verification while clearly distinguishing historical validity from current trust.

## 5. Device approvals and assurance tiers

Implement two-device quorum for privileged key events as specified in the proposal. Bind approvals to the canonical event statement, publisher identity, event type, sequence, and expiry/replay context.

Keep cryptographic assurance separate from device assurance:
- WebAuthn/ECDSA P-256 demonstrates the supported authenticator operation and its available attestation/user-presence properties.
- A software-held ML-DSA-65 key provides a PQ signature but is not thereby hardware-protected.
- Report hardware-backed status only when the platform supplies verifiable evidence for that property.
- Define storage/attestation tiers as trusted key metadata, not as claims supplied by the approval payload.

Test quorum, duplicate-device, wrong-key, replay, stale approval, device loss, rotation, and recovery paths.

## 6. Transparency, witnesses, timestamps, and offline proof

Version log leaves and checkpoints. Hybrid-sign PQX checkpoints and witness receipts; preserve inclusion and consistency proof semantics; bundle lineage references, Merkle inclusion proofs, and pinned witness quorum receipts for offline verification.

Define:
- Witness identity and quorum policy, including independence assumptions.
- Consistency proofs and split-view/equivocation detection.
- Checkpoint age/freshness limits and persisted highest-seen checkpoint state.
- Behavior when an offline verifier has no prior checkpoint or cannot establish whether a later revocation exists.
- Historical validity versus current trust status.
- Legacy TSA tokens as legacy evidence, not as PQ-verified timestamps.
- The role of witness-cosigned checkpoints as time bounds and the policy for any external TSA.

An offline proof establishes what was witnessed at its checkpoint; it cannot reveal a revocation that occurred after that checkpoint. The UI and verification result must expose this limitation rather than implying real-time revocation knowledge.

## 7. Loader and PQC implementation integrity

A signed loader release and pinned WASM digest are required, but a digest checked only by a host-controlled loader is not an independent trust anchor: an attacker who can replace both loader and expected digest can defeat the check.

PQX-01 must identify an independent bootstrap trust anchor, such as a separately installed/local verifier or another independently authenticated distribution path. The hosted demo's outer-loader trust boundary must be stated explicitly. Do not claim end-to-end loader integrity until the anchor and update process are verified.

Use a maintained, independently reviewed ML-DSA-65 implementation behind a portable JS/WASM provider. Pin exact versions, provenance, license, source revision, build instructions, reproducibility evidence, and update process. Validate with NIST FIPS 204 Known Answer Tests (KATs), but do not treat KAT success as proof of side-channel resistance, implementation security, or FIPS validation. Add malformed-input, memory-boundary, resource-exhaustion, and cross-implementation tests.

Target Chromium, Firefox, and WebKit independently. Native WebCrypto may be used only when its behavior is standardized and verified; otherwise use the pinned portable implementation. Missing capability must return an explicit unsupported result for PQX-required operations.

## 8. Provider architecture and deterministic errors

Provide one stable crypto-provider facade, but keep protocol concerns and primitive-specific implementations separated behind it. At minimum, define distinct internal interfaces or modules for:
- Digital signatures and key validation.
- KEM/key establishment (only if introduced).
- Hashing and Merkle operations.
- KDF and private-key wrapping.
- Canonicalization, domain separation, and protocol policy.

The provider performs primitive operations and capability reporting; protocol policy above it decides which algorithms are required. It must never decide to downgrade.

Adopt deterministic error identifiers from the proposal:
- `PQX_ERR_MALFORMED_PAYLOAD`
- `PQX_ERR_DOMAIN_MISMATCH`
- `PQX_ERR_HASH_MISMATCH`
- `PQX_ERR_CLASSICAL_SIG_INVALID`
- `PQX_ERR_PQC_SIG_INVALID`
- `PQX_ERR_PQC_UNSUPPORTED`
- `PQX_ERR_DOWNGRADE_FORBIDDEN`
- `PQX_ERR_LINEAGE_BROKEN`
- `PQX_ERR_REVOKED_OR_UNTRUSTED`
- `PQX_ERR_OFFLINE_PROOF_MISSING`

Specify stable triggers and ensure error mapping does not leak secret material.

## 9. Size and resource budgets

Use the standardized ML-DSA-65 encoding sizes as design inputs: public key approximately 1,952 bytes; signature approximately 3,309 bytes; private key approximately 4,032 bytes. Confirm against the selected implementation and encoding before freezing protocol limits.

Set explicit caps for key/signature sizes, keys and signatures per identity, lineage depth, transition size, log event/checkpoint size, witness receipt count, proof bundle size, verification concurrency, and CPU/memory work. Reject oversized inputs before expensive cryptographic operations. Include QR/device-pairing and offline package size in the budget.

Retain SHA-256 and AES-256-GCM initially. Harden PBKDF2 parameters and evaluate Argon2id where available without creating browser-dependent key-wrapping incompatibility. Specify safe wrapping, backup, and recovery for ML-DSA private keys.

## 10. Six-milestone implementation roadmap

All milestones execute on feature branches derived from the verified `spike` baseline. No production or `main` rollout occurs until PQX-06 and the release gate are complete.

| Milestone | Scope | Required exit evidence |
| --- | --- | --- |
| **PQX-01 — Baseline audit and specification** | Audit the exact local spike 0.5.7 tree; map package signer, `tools/pack.mjs`, loader entrypoints, publisher identity, key history, device approvals, log, witnesses, timestamps, revocation, `pwx-local`, and tests. Complete inventory, threat model, canonicalization/domains, state machine, error model, size budgets, and unresolved-decision register. | Exact commit and file map; each existing control mapped to implementation and tests; gaps and trust boundaries documented; agreed PQX specification; no unverified claims of enforcement. |
| **PQX-02 — Crypto provider and ML-DSA-65** | Implement provider facade and primitive modules, capability flags, deterministic key IDs, stable error codes, selected maintained JS/WASM ML-DSA-65 implementation, provenance and reproducible-build process. | FIPS 204 KAT vectors, unit and malformed-input tests, resource bounds, cross-implementation checks where available, fail-closed unsupported behavior, pinned artifact digest and supply-chain record. |
| **PQX-03 — Hybrid package and publisher lineage** | Extend `tools/pack.mjs` and loader with versioned hybrid envelope, canonical dual-signature verification, signed policy binding, and publisher key events (genesis, v0-to-hybrid-upgrade, hybrid rotation, recovery). | Positive/negative package vectors, exact statement-byte agreement, v0 compatibility under explicit legacy policy, no-downgrade tests, lineage and recovery tests. |
| **PQX-04 — Device approvals and recovery** | Implement two-device quorum, WebAuthn/classical plus ML-DSA-65 assurance tiers, key rotation, device lifecycle, and compromise recovery. | Quorum enforcement, device binding, replay/duplicate/stale approval rejection, loss/recovery tests, hardware assurance claims supported by platform evidence. |
| **PQX-05 — Transparency and offline trust** | Implement hybrid/PQC log checkpoints, witness quorum receipts, offline inclusion/consistency proofs, timestamp policy, freshness/highest-seen checkpoint rules, and independently anchored loader self-verification. | Offline verification without live network using bundled proofs; equivocation and stale-proof behavior tested; historical/current trust distinguished; loader anchor independently verified. |
| **PQX-06 — Cross-browser validation and release gate** | Run Chromium, Firefox, WebKit, offline and `pwx-local` suites; complete adversarial, integration, supply-chain, privacy, regression, and release-readiness reviews. | All positive and negative suites pass on each target engine with retained evidence; no silent downgrade; compatibility and migration documented; release gate signed off by the project owner. |

A milestone is not complete because code compiles or a happy-path test passes. Exit criteria require reproducible evidence and a documented threat-model delta.

## 11. Mandatory adversarial and integration tests

At minimum, prove rejection of:
- Ed25519-only where hybrid is required; ML-DSA-only where hybrid is required.
- A valid classical signature paired with an invalid PQ signature, and the inverse.
- Signatures over different statements, identities, domains, or package bindings.
- Algorithm substitution, duplicate signatures/key IDs, unknown critical algorithms, and unknown policy versions.
- Downgrade to v0 after hybrid/PQC policy has been established.
- First-time offline v0/TOFU presented as proof of latest publisher policy.
- A compromised, revoked, or recovered classical key attempting to authorize a PQ transition.
- Replay across app IDs, versions, publishers, devices, event sequences, or manifest digests.
- Duplicate JSON keys, non-canonical encodings, invalid Unicode/path forms, duplicate paths, integer overflow, malformed/truncated/oversized keys and signatures.
- Missing PQC runtime capability causing classical-only success.
- Broken lineage sequence/hash, missing quorum, stale checkpoints, missing offline proof, invalid witness quorum, log omission/reordering, conflicting mirror roots, and split views.
- Legacy TSA evidence displayed as PQ-verified.
- Replacement of both hosted loader and its local expected WASM digest without detection by the independent bootstrap trust anchor.

Integration tests must cover packer → package → loader → storage/sandbox boundaries, online and offline verification, `pwx-local`, browser-engine differences, legacy package behavior, key rotation, revocation, and recovery.

## 12. Compatibility, scope boundaries, and release policy

- Preserve original v0 package bytes and signatures; do not rewrite historic artifacts.
- Permit v0 only under an explicit legacy policy and show its status.
- Do not change the live demo, hosted loader policy, or `main` before the relevant spike evidence and release review pass.
- Do not replace SHA-256 or AES-256-GCM without a separate cryptographic and protocol review.
- Do not use ML-KEM as a signature algorithm.
- Do not claim the entire transport path is post-quantum because package signatures are hybrid.
- Do not automatically migrate publisher identities without an auditable transition.
- Do not claim PQC hardware protection for software-held ML-DSA keys.
- Do not describe offline proof as real-time revocation status.

## 13. Immediate execution order

1. Establish a local checkout of `altrudev/PWX` on `spike` and verify the exact commit, release label, tree, `SPEC.md`, `VISION.md`, `tools/pack.mjs`, loader entrypoints, and tests. The proposal's stated 0.5.7 baseline must be reconciled with repository documentation before implementation.
2. Trace every existing classical signature, package integrity, anti-downgrade, revocation, transparency, witness, timestamp, and loader check from producer through verifier. Mark each as enforced, partially enforced, prototype-only, or absent, with file and test evidence.
3. Complete PQX-01 exit evidence and resolve protocol decisions before PQX-02. Do not begin PQC provider integration until this gate is met.

## 14. Attribution and change control

**Project owner and sole project author: Valentyn Rukhaylo.**

Future PQX roadmap and implementation commits must not add AI-assistant co-author trailers, assistant session URLs, or assistant contributor claims. Commit authorship must remain associated with the project owner's GitHub identity. Existing historical commit metadata is a separate repository-history cleanup task and is not represented as corrected by this document.

---

**Implementation status:** PQX roadmap/specification only. No cryptographic implementation, package wire format, runtime policy, key material, live demo, or production release is changed by this document.
