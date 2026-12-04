# PQX: Post-Quantum Migration Plan

**Status:** Design baseline / implementation gate (PQX-01)  
**Target branch:** `spike`  
**Baseline inspected:** `8e35c40200d4d4acc50c4de037470e0fa0b3e969` (2026-12-02)  
**Scope:** package authenticity, publisher identity, author-device approvals, key history, transparency log, witnesses, recovery and timestamp trust.

This document defines a staged migration. It does **not** claim that PWX is post-quantum secure, and it does not change the existing v0 package format or trust policy.

## 1. Decision summary

PWX should move to a **versioned, hybrid signature architecture** before it moves to post-quantum-only signatures.

The first PQ signature candidate is **ML-DSA-65**, standardized in NIST FIPS 204. The transition policy for newly enrolled PQX identities should require both:
- the existing Ed25519 signature, to preserve compatibility with the current ecosystem during the transition; and
- an ML-DSA-65 signature, to provide a post-quantum signature path.

Both signatures must verify over the same canonical, domain-separated release statement. A verifier must reject a hybrid-required object if either required signature is absent, malformed, invalid, duplicated, or bound to a different identity or statement. It must never silently downgrade to Ed25519.

This is a transition design, not a claim that a hybrid construction automatically inherits the security of both algorithms. The wire format, key lifecycle and verifier policy must be reviewed before implementation.

## 2. Current cryptographic inventory (spike baseline)

The following is a source-level inventory, not an independent cryptographic audit.

| Surface | Current mechanism | PQX treatment |
| --- | --- | --- |
| Package publisher signature | Ed25519 over canonical manifest | Add hybrid signature envelope; later permit PQ-only under a new policy/version |
| Publisher identity / author key history | Ed25519 key identifiers and signed events | Version key identities and key events; require PQ proof for PQX identities |
| Author-device approval | Ed25519 browser key; ECDSA P-256 hardware approval | Add ML-DSA-65 approval key type; retain explicit legacy device policy |
| Transparency log and witnesses | Ed25519 signed checkpoints / witness signatures | Version checkpoint and witness signature formats; hybrid-sign PQX checkpoints |
| Package and Merkle hashing | SHA-256 | Retain initially; review separately rather than replacing reflexively |
| Local encryption | AES-256-GCM | Retain; symmetric cryptography is not replaced by a signature algorithm |
| Passphrase derivation | PBKDF2-HMAC-SHA-256 | Not a public-key quantum break; review cost and memory-hard alternatives separately |
| External timestamp token | RSA/ECDSA X.509 timestamp authority | Treat as a separate trust dependency; add PQ-capable timestamp validation or an independently verifiable alternative |

### Important distinction: signatures versus key establishment

ML-DSA is a digital-signature algorithm. It is relevant to package signing, publisher identity, device approvals, log checkpoints and witness attestations.

ML-KEM is a key-encapsulation mechanism. It is **not** a drop-in replacement for Ed25519 signatures and is not required merely to sign or verify a PWX package. Consider ML-KEM-768 only when PWX introduces a protocol that actually establishes shared secrets, such as encrypted device pairing or a future end-to-end encrypted channel. TLS migration is primarily a server/browser/network-stack concern and is not solved by changing package signatures.

## 3. Target trust model

### 3.1 Versioned identity and signature policy

Do not overload the current `ed25519:<base64>` publisher string or reinterpret the existing `sig` object. Introduce a new, explicitly versioned identity and signature representation.

The future representation must carry, at minimum:
- an identity-format version;
- a stable publisher/author identity identifier;
- one or more public-key records with explicit algorithm identifiers and key usage;
- a signature-policy identifier;
- signature records bound to the exact identity, package id, version, manifest digest and format version.

The exact schema is a PQX-02 deliverable. Algorithm identifiers must be fixed protocol identifiers, not arbitrary WebCrypto algorithm objects or caller-supplied names.

### 3.2 Hybrid release statement

Define one canonical release statement with an explicit domain separator, for example:

```text
PWX-PQX-RELEASE-V1\0
|| canonical(identity)
|| canonical(package_binding)
```

The package binding must include the package-format version, app id, release version and canonical manifest digest. It must not include mutable transport metadata such as a transparency receipt that is attached after signing.

The hybrid policy is logical **AND**: every required signature in the policy must validate. Do not accept “any one signature” for a hybrid-required release. Unknown critical algorithms, duplicate algorithm/key pairs, malformed encodings, oversized fields and unrecognized policy identifiers fail closed.

### 3.3 Explicit downgrade resistance

- A PQX-required identity or release must never be accepted under the v0 Ed25519-only verifier path.
- A v0 verifier must reject unknown future package formats rather than misinterpret them.
- A PQX verifier may accept v0 only under a named legacy policy, with a visible legacy status and an explicit compatibility boundary.
- The verifier must not choose a weaker algorithm because a stronger algorithm is unavailable.
- Feature detection is capability reporting, not permission to downgrade.
- Minimum verifier version and policy version must be bound into the signed statement or trusted identity policy.

### 3.4 Key transition and recovery

A classical key cannot securely authorize its own replacement if that classical key is already compromised. Therefore migration must distinguish:
1. **Routine migration:** current trusted identity authorizes a new PQ-capable identity through a transition object signed by the existing key and the new ML-DSA key, then recorded in the witnessed log.
2. **Compromise recovery:** the existing key is not trusted to authorize recovery. Recovery must use the already committed recovery mechanism, an independently pinned trust anchor, or an out-of-band identity re-establishment procedure.

A transition record must bind old identity, new identity, allowed algorithms, policy version, effective time / log position, and the scope of authority. Rotation and recovery must preserve the existing waiting-period and historical-verification semantics unless a reviewed change explicitly supersedes them.

### 3.5 Author-device approvals

The current approval protocol accepts Ed25519 and P-256. PQX must add ML-DSA-65 device approvals and bind them to the same release statement and author identity. A device's algorithm and hardware/software classification must come from the trusted key set, never from untrusted approval data.

Do not label a browser-held ML-DSA key as hardware-protected. Hardware-backed PQ keys are a separate platform capability and must be reported only when the platform proves that property.

### 3.6 Transparency log, witnesses and timestamps

A PQX publisher signature is insufficient if the key-history or revocation system remains vulnerable to forged classical checkpoints.

The log migration must specify:
- versioned leaf and checkpoint formats;
- hybrid checkpoint signatures and witness cosignatures;
- key-event authorization under the identity's current policy;
- consistency and inclusion proof compatibility;
- historical verification rules for pre-migration entries;
- recovery, revocation and key-rotation cutover semantics;
- mirror agreement and split-view handling.

RFC 3161 timestamp tokens currently rely on conventional X.509 signature chains. PQX must not treat a classical TSA token as a post-quantum proof. Timestamp validation should expose the algorithm and trust status, and the design must state whether the token is legacy evidence, PQ evidence, or an independent log-based time bound.

## 4. Cryptographic implementation boundary

### 4.1 Provider abstraction

Create a narrow provider interface before adding algorithm-specific calls to package, signer or log code. The interface should support:
- import / validate public keys;
- generate keys where permitted;
- sign and verify byte strings;
- canonical algorithm identifiers and key-size limits;
- capability discovery;
- deterministic error mapping and input validation.

Protocol policy belongs above the provider. A provider must not decide whether a classical fallback is acceptable.

### 4.2 Implementation choice

Use a maintained, independently reviewed ML-DSA implementation. Prefer a well-supported implementation that can run in both Node.js tests and browsers, with a WASM distribution where necessary. Pin exact versions and integrity hashes; document provenance, license, update process and known limitations.

Do not assume that WebCrypto ML-DSA is available in all supported browser engines. Node.js support does not establish browser interoperability. Test Chromium, Firefox and WebKit independently. A missing provider capability must produce a clear unsupported-algorithm result for PQX-required operations, not a classical-only success.

### 4.3 Size and resource limits

ML-DSA-65 has a 1,952-byte public key and a 3,309-byte signature in its standardized encoding. These are larger than Ed25519 and affect package size, log leaves, QR pairing, approval payloads and offline verification.

Set strict upper bounds for:
- key and signature byte lengths;
- number of signatures and keys per identity;
- total identity and transition-record size;
- log event and checkpoint size;
- verification concurrency and CPU work.

Reject oversized data before expensive cryptographic work. Do not use JavaScript spread syntax to convert arbitrarily large byte arrays into function arguments.

## 5. Migration stages and release gates

| Stage | Work | Exit evidence |
| --- | --- | --- |
| PQX-01 | Inventory, threat model and migration specification | This document reviewed; current trust surfaces mapped; unresolved decisions listed |
| PQX-02 | Versioned identity, signature envelope and crypto-provider interfaces | Schema tests, canonical transcript vectors, malformed-input tests, downgrade tests |
| PQX-03 | Hybrid package signing and verification | Ed25519 + ML-DSA-65 positive/negative vectors; v0 compatibility tests; package round trips |
| PQX-04 | PQ device approvals, key rotation and recovery | Threshold, duplicate-device, wrong-key, replay, transition and compromised-key tests |
| PQX-05 | Hybrid transparency log, witnesses and timestamp policy | Inclusion/consistency/split-view/revocation tests; historical verification vectors |
| PQX-06 | Cross-engine hardening and release gate | Full unit, integration, offline, adversarial and regression suites; Chromium, Firefox, WebKit evidence |

No stage is complete merely because code compiles. Every stage requires test evidence and a documented threat-model delta.

## 6. Required adversarial test matrix

At minimum, tests must prove rejection of:
- Ed25519-only signatures where hybrid is required;
- ML-DSA-only signatures where hybrid is required;
- a valid Ed25519 signature paired with an invalid ML-DSA signature, and vice versa;
- signatures over different canonical statements or different identity bindings;
- algorithm substitution, duplicate signatures and duplicate key identifiers;
- unknown critical algorithms and unknown policy versions;
- downgrade to v0 after a PQX identity or policy has been established;
- a classical key attempting to authorize a PQ transition after it has been revoked or recovered;
- replay of an approval across app ids, versions, publishers or manifest digests;
- malformed, truncated, oversized and non-canonical key/signature encodings;
- a transparency log omitting, reordering or rewriting a PQX key event;
- a mirror or witness presenting a conflicting checkpoint;
- legacy TSA evidence being displayed as PQ-verified;
- browser/provider capability absence causing any silent fallback.

Compatibility tests must also prove that valid historic v0 packages remain verifiable under the explicit legacy policy and that their original bytes and signatures are not rewritten.

## 7. Out of scope for the first implementation

- Replacing SHA-256 or the Merkle hash function without a separate cryptanalytic and protocol review.
- Replacing AES-256-GCM with a different symmetric cipher.
- Treating ML-KEM as a package-signature algorithm.
- Claiming the whole PWX transport path is post-quantum because package signatures are hybrid.
- Changing the live demo, hosted loader trust policy or `main` branch before spike tests and review pass.
- Automatically converting existing publisher identities without an auditable transition.

## 8. Open decisions before PQX-02

1. Should ML-DSA-65 be the sole initial PQ signature profile, or should the protocol reserve a second standardized signature profile for constrained / conservative deployments?
2. What is the authoritative PQX identity anchor for a publisher that has no established recovery key?
3. Which maintained ML-DSA implementation and WASM packaging can be used consistently across Node.js, Chromium, Firefox and WebKit?
4. What is the precise legacy-verification sunset policy, if any, and who controls it?
5. How will PQ-capable hardware devices be attested, if the platform exposes no standardized ML-DSA hardware key API?

These decisions must be recorded before changing the package wire format.

## 9. Source references

- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard: https://csrc.nist.gov/pubs/fips/204/final
- RFC 9964, ML-DSA key and signature encodings: https://www.rfc-editor.org/rfc/rfc9964/
- NIST Digital Signatures project: https://csrc.nist.gov/Projects/digital-signatures

---

**Implementation status:** PQX-01 design document only. No cryptographic code, package format, runtime policy, keys, live demo or existing release has been changed by this document.
