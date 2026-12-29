# PQX decision register

**Project owner:** Valentyn Rukhaylo  
**Status:** **approved** by the project owner, Valentyn Rukhaylo, on 2026-12-05: D5 and D7 with
the choices recorded under them, and every other decision as recommended, together with the
test-vector plan. This closes the decision part of PQX-01.

Each item has options, a recommendation and the reason. Approve, change or reject each one.

## Measured on 2026-12-05 (VPS, Playwright, localhost page)

| Engine | Native WebCrypto ML-DSA-44/65/87 | `SubtleCrypto.supports` | Ed25519 |
| --- | --- | --- | --- |
| Chromium 159.0.8154.6 | yes: sign and verify work; ML-DSA-65 signature 3,309 bytes; `context` accepted | yes | yes |
| Firefox 159.0 | no (`NotSupportedError`) | no | yes |
| WebKit 27.2 | no (`NotSupportedError`) | no | yes |

So PWX can't rely on native ML-DSA yet; it needs a portable implementation in every engine. In
Chromium, the native implementation is a free, independent second verifier for tests.

## D1. Canonical bytes

**Approved as recommended, 2026-12-05.**

- **Recommendation: keep `canonicalize` in `lib/pwx-verify.mjs` and name it an RFC 8785 (JCS)
  subset.** It already accepts only strings, safe integers, booleans and null, sorts keys by
  UTF-16 code units and escapes strings like `JSON.stringify`, which is what JCS specifies for
  those types. Duplicate keys are already rejected by the strict parser.
- Add for v1: a written rule set (no floats, NFC not applied: strings are signed as given, paths
  ASCII only as today), and vectors proving byte equality with an independent JCS implementation.
- Alternative: a new binary format. Rejected: more code, no gain.

## D2. Domain separation

**Approved as recommended, 2026-12-05.**

- **ML-DSA:** the domain tag is the FIPS 204 `context` (Chromium accepts it natively, tested above).
  The message is the canonical statement bytes.
- **Ed25519 and P-256:** they have no context parameter, so the signed message is
  `len(tag) as one byte || tag || canonical bytes`, the same length-prefixed header Chrome's
  WebCrypto guidance uses for classical fallbacks.
- One construction per algorithm, never both. Tags as in PQX-MIGRATION.md section 3.2.
- **v0 stays as it is** (no tag). Tags apply from v1 statements only.

## D3. Key identifiers

**Approved as recommended, 2026-12-05.**

- **Recommendation:** v1 keys use the migration plan's derivation,
  `<alg>:<base64url(SHA-256(utf8(algId) || 0x00 || rawPublicKey))>`. v0 key IDs
  (`lib/pwx-keys.mjs`: SHA-256 of the canonical key object) stay valid for v0 data.
- Vectors give both IDs for the same Ed25519 key, so the mapping is checkable.

## D4. Hybrid signature binding

**Approved as recommended, 2026-12-05.**

- **Recommendation:** both signatures cover the **same** statement, and the statement itself lists
  the policy (`v1-hybrid`), the algorithms and the key IDs. Removing either signature, or
  changing the list, breaks the other. An unsigned envelope field never chooses the policy.
- Envelope: `"sigs": [{ "alg": "ed25519", "kid": "…", "sig": "…" }, { "alg": "ml-dsa-65", … }]`,
  exactly one per required algorithm, duplicates rejected.
- Reason: published analysis argues an Ed25519 + ML-DSA double signature stays far safer than
  ML-DSA alone for years, since implementation flaws in new ML-DSA code are the likelier failure.

## D5. ML-DSA implementation

**Approved by Valentyn Rukhaylo, 2026-12-05:** `@noble/post-quantum` 0.7.1 under the conditions in
[`audits/noble-post-quantum-0.7.1.md`](audits/noble-post-quantum-0.7.1.md).


- **Audited 2026-12-05:** [`audits/noble-post-quantum-0.7.1.md`](audits/noble-post-quantum-0.7.1.md) — fit for
  PWX's use under the conditions listed there (pure mode only, fixed context tags, 13 pinned
  files, wrapped calls, signing rules, permanent cross-checks, deliberate updates).
- **Recommendation: `@noble/post-quantum`**, a small, auditable pure-JS library (ML-DSA, SLH-DSA),
  vendored as the 13 files the audit lists, each pinned by SHA-256, no npm at runtime, matching PWX's no-build rule.
- Use native WebCrypto ML-DSA only where `SubtleCrypto.supports` says yes **and** the vectors
  pass; otherwise the vendored file. Both paths must produce identical verify results.
- PQX-02 must record the exact version, source commit, any independent audit and its scope, and
  run FIPS 204 test vectors, malformed-input tests and the Chromium native cross-check.
  Recent research found specification bugs in other ML-DSA libraries, so KATs plus
  cross-implementation checks are required, not optional.
- Alternative: a WASM build of PQClean or liboqs. Heavier and adds a build step; keep as fallback.

## D6. v0 → hybrid upgrade event

**Approved as recommended, 2026-12-05.**

There's no old ML-DSA key to sign the switch. **Recommendation:** reuse M4's rules.

1. The current Ed25519 key signs the `v0-to-hybrid-upgrade` event, which carries the new ML-DSA
   public key.
2. The new ML-DSA key signs the same event (proof of possession).
3. The event is logged and witnessed, and takes effect after M4's **7-day wait**, during which the
   committed recovery key can cancel it.
4. After it takes effect, v0 packages from that publisher are refused.

A stolen Ed25519 key can try to upgrade, but the 7-day wait and the recovery key stop it, as for
rotations today.

## D7. Recovery and release root keys

**Approved by Valentyn Rukhaylo, 2026-12-05:** Option B with **SLH-DSA-SHA2-128s** for the root keys
(recovery key, loader release key) and ML-DSA-65 for everyday signing. The SHA2 set is chosen over
SHAKE for speed in browsers (audit section 6); the QR test for the printed recovery key is still due.


- **Option A:** ML-DSA-65 for everything.
- **Option B (recommended): SLH-DSA for the few root keys** (recovery key, loader release key),
  ML-DSA-65 for everyday signing. SLH-DSA relies only on hash functions, the most conservative
  choice; its larger, slower signatures don't matter for keys used a few times a year. Needs the
  size check in D10 and a QR test for the printed recovery key.

## D8. First install with no history (offline)

**Approved as recommended, 2026-12-05.**

- **Recommendation:** a first install pins the publisher's policy from the package's bundled
  receipt and checkpoint, and the install screen says plainly when it couldn't check the public
  log ("first time on this device; not checked against the public log").
- It never claims the package is the latest release or that no upgrade happened.

## D9. Freshness of offline proofs

**Approved as recommended, 2026-12-05.**

- **Recommendation:** reuse the existing 30-day rule (0.4.12's "last checked" prompt). Keep the
  highest checkpoint seen; never accept an older one. Show "known good as of <date>" for
  offline checks, never "not revoked".

## D10. Size and work limits

**Approved as recommended, 2026-12-05.**

Proposed caps, all checked before any signature work:

| Item | Cap |
| --- | --- |
| ML-DSA-65 public key / signature | exactly 1,952 / 3,309 bytes |
| Ed25519 public key / signature | exactly 32 / 64 bytes |
| SLH-DSA-SHA2-128s public key / signature (D7) | exactly 32 / 7,856 bytes |
| Signatures per statement | 4 |
| Key events per publisher held offline | 256 |
| Proof bundle in a package | 256 KiB |
| Witness cosignatures per checkpoint | 16 |
| Statement text and canonical bytes (`LIMITS.statementBytes`) | 1 MiB (amendment approved 2026-12-07) |

## D11. Witnesses

**Approved as recommended, 2026-12-05.**

- **Recommendation:** required PQX policy (`v1-pqc` required anywhere) waits for at least two
  witnesses, one run by someone other than ALTRU. Until then the loader keeps saying "one witness".

## D12. Receipt enforcement

**Approved as recommended, 2026-12-05.**

- **Recommendation:** receipts stay in soft mode through PQX-03. Required mode follows M4's rollout
  and isn't flipped by PQX work.

## D13. Time evidence

**Approved as recommended, 2026-12-05.**

- **FreeTSA tokens** are RSA-signed: legacy evidence, never shown as quantum-safe.
- **OpenTimestamps** anchors are hash-based: record them as **durable** time evidence. A release
  logged and anchored before large quantum computers exist stays provably existing at that time.

## D14. Passphrase key derivation

**Approved as recommended, 2026-12-05.**

- **Recommendation:** keep PBKDF2-SHA-256 at 600,000 iterations (already stored per record, so it
  can be raised). Argon2id isn't in WebCrypto in any of the three engines; revisit when it is.

## D15. Loader trust anchor

**Approved as recommended, 2026-12-05.**

- **Recommendation:** `pwx-local` (and later ALTRU OS) is the independent anchor. The hosted tier
  is documented as **not** independently anchored, and the loader's PQ check isn't claimed as
  end-to-end loader integrity there.

## Test-vector plan

**Approved, 2026-12-05.** Building starts with the primitive vectors (canonical bytes, domain
tags, key IDs, signatures); full statement vectors follow each object type's schema in PQX-03 to PQX-05.

**Primitive vectors built 2026-12-05:** [`spike/tests/vectors/pqx/`](../spike/tests/vectors/pqx/README.md), checked three
independent ways. They found one gap that D1's rules already cover: v0 `strictParse` accepts lone
UTF-16 surrogates, which UTF-8 turns into U+FFFD, so two different strings could sign the same bytes.
**v1 parsing must reject lone surrogates** (recorded as rejection vectors).

For each signed object type (package release, publisher key event, device approval, log
checkpoint, witness receipt, loader release):

1. Statement JSON and its canonical bytes (hex), SHA-256.
2. Domain-tagged message bytes for Ed25519 and P-256; the ML-DSA context.
3. Signatures with fixed test keys: Ed25519 from RFC 8032; ML-DSA-65 from a fixed seed with
   deterministic signing; P-256 as verify-only vectors (WebCrypto ECDSA signatures are random).
4. v0 and v1 key IDs for each test key.
5. Negative vectors: every rejection in PQX-MIGRATION.md section 11, each with its expected
   `PQX_ERR_*` code.

Vectors live in `spike/tests/vectors/pqx/` and are checked in all three engines and in Node.

## D16. PQX-03 delivery and publisher names

**Approved by Valentyn Rukhaylo, 2026-12-07** ([`PQX-03.md`](PQX-03.md)).

- PQX-03 ships as three slices, each reviewed and merged on its own: 3a package envelope, 3b lineage, 3c loader.
- New hybrid publishers are named by their history: `pwx1:<base64url SHA-256 of the genesis event's canonical bytes>`. Existing v0 publishers keep their `ed25519:` name through the upgrade.

## D17. App origins and v1 packages

**Approved by Valentyn Rukhaylo, 2026-12-08** ([`PQX-03.md`](PQX-03.md), slice 3c).

- A Standard app's own origin keeps checking every package itself. For a v1 package the loader
  resolves the keys from the publisher's key history and hands them over; the origin checks both
  signatures with them and, on first install, pins the publisher and the two key IDs. Later updates
  must use the same keys (as for v0 today: a key change can't reach a Standard origin yet).
- An origin pinned to a v0 key accepts a v1 package only if its Ed25519 key is that same key, so the
  key the origin already trusts vouches for the switch.
- The origin's runtime gains the PQX package code and the vendored noble files (about 340 KB), pinned
  in its service worker like the rest of the runtime.
- Alternatives not taken: v1 for Strict apps only (most apps are Standard); the full key history on
  every origin (more code and network on every origin than PQX-03 planned).

