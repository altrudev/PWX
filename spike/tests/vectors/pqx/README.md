# PQX primitive test vectors

`primitives.json` pins down, byte for byte, the building blocks approved in
[`docs/PQX-DECISIONS.md`](../../../../docs/PQX-DECISIONS.md):

| Part | Decision | What's in the file |
| --- | --- | --- |
| Canonical bytes | D1 | 14 inputs with their canonical text, bytes and SHA-256; 11 inputs that must be rejected |
| Domain separation | D2 | the six domain tags; for Ed25519 and P-256 the message `len(tag) ‖ tag ‖ bytes`, for ML-DSA and SLH-DSA the tag as FIPS 204/205 `context` |
| Key IDs | D3 | v1 IDs for all four algorithms, the unchanged v0 ID for Ed25519, and 6 malformed IDs |
| Hybrid statements | D4 | one statement per domain that names its own policy, algorithms and key IDs, signed by Ed25519, ML-DSA-65, SLH-DSA-SHA2-128s and P-256 |
| Sizes | D10 | exact key and signature lengths per algorithm |
| Rejections | §11 | 11 signature cases (wrong domain, no context, missing prefix, flipped bit, wrong length, wrong algorithm), each with its `PQX_ERR_*` code |

The statements' `body` fields are illustrative. Each object type's real schema is fixed in PQX-03
to PQX-05, and full statement vectors follow then.

## Keys

All keys come from published seeds, so anyone can regenerate them:

- Ed25519: RFC 8032 section 7.1, TEST 1.
- ML-DSA-65: seed = SHA-256(`pwx:pqx:v1:test-vector:ml-dsa-65`).
- SLH-DSA-SHA2-128s: seed = first 48 bytes of SHA-512(`pwx:pqx:v1:test-vector:slh-dsa-sha2-128s`).
- P-256: d = SHA-256(`pwx:pqx:v1:test-vector:ecdsa-p256`).

**Test keys only.** Never use them for anything real.

Ed25519, ML-DSA-65 and SLH-DSA signatures are deterministic. P-256 signatures from WebCrypto are
random, so they're verify-only vectors; the generator keeps them as long as they still verify.

## Commands

From `spike/`:

```bash
node tools/pqx-vectors.mjs              # regenerate (needs OpenSSL 3.5+ for ML-DSA and SLH-DSA)
node tools/pqx-vectors.mjs --check      # fail if a fresh generation differs from the file
node --test tests/pqx-vectors.test.mjs  # verify every vector (part of the unit tests)
python3 tools/pqx-canon-check.py tests/vectors/pqx/primitives.json   # second canonicalizer
```

## How they were checked (2026-12-05)

Three independent paths agree on every vector:

1. **Generation:** PWX's own canonicalizer and key-ID code, Node's WebCrypto (Ed25519, P-256),
   OpenSSL 3.5.5 (ML-DSA-65, SLH-DSA). `--check` reproduces the file exactly.
2. **Repository test** (`tests/pqx-vectors.test.mjs`): recomputes canonical bytes, domain
   messages and key IDs; derives the Ed25519 and ML-DSA-65 public keys from their seeds; verifies
   all 24 statement signatures; and checks every rejection fails with the expected kind of error.
3. **Independent re-derivation:**
   - a second canonicalizer written from the rules in Python (`tools/pqx-canon-check.py`):
     51 of 51 checks;
   - noble (`@noble/post-quantum`, `@noble/curves`), sandboxed, with no OpenSSL or Node crypto:
     every public key from its seed, and **every Ed25519, ML-DSA-65 and SLH-DSA signature re-made
     byte for byte**, P-256 verified, every rejection refused: 49 of 49 checks
     (`docs/evidence/pqx-vectors-2026-12-05/`).

Since PQX-02 the noble re-derivation is a repository test (`tests/pqx-kat.test.mjs`), and each
rejection also records `providerError`, the exact code `lib/pqx/provider.mjs` gives (it sees one
domain at a time, so a signature made for another domain is reported as an invalid signature).

The `keyIdReject` entries carry an `error` code for the protocol layer; `keyIdMatches()` in
`lib/pqx/registry.mjs` only answers yes or no, so the tests check that each one is refused.

## Known gap the vectors record

PWX's v0 `strictParse` **accepts lone UTF-16 surrogates** (for example `"\ud800"`). UTF-8 can't
encode them, so `TextEncoder` turns them into U+FFFD, and `"\ud800"` and `"�"` would sign the
same bytes. The three lone-surrogate rejections are marked `v0Accepts: true`; the repository test
asserts today's behavior so the gap stays visible. **v1 parsing rejects them** since PQX-02
(`lib/pqx/canonical.mjs`, checked in `tests/pqx-provider.test.mjs`); v0 parsing is left as it is so
existing packages keep verifying the same way.
