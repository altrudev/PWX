# PQX-01 Follow-up — Documentation Reconciliation and Evidence Status

**Project owner:** Valentyn Rukhaylo  
**Repository:** `altrudev/PWX`  
**Branch:** `spike`  
**Follow-up date:** 2026-12-04  
**Follow-up commit:** `7395c0b95f94e92f92c1037906d076c319fcb31a`  
**Status:** **PQX-01 remains OPEN. PQX-02 remains BLOCKED.**

## 1. Scope

This follow-up records work completed after the source-level baseline review in
[`PQX-01-BASELINE-AUDIT.md`](PQX-01-BASELINE-AUDIT.md). It does not replace that audit and does
not claim local reproducibility or a fresh execution of the test suites.

## 2. Branch and source identity

The GitHub branch `spike` was re-read after the documentation updates. Its head is
`7395c0b95f94e92f92c1037906d076c319fcb31a`, with tree
`1f6bc68e5baaae1f94d7924738a7c04761afc852`.

The current source layout is confirmed as:
- Version file: `spike/VERSION` — `0.5.7`.
- Local release manifest: `spike/local/release.json` — release `0.5.7`, kernel `1`.
- Packer path: `spike/tools/pack.mjs` (not root-level `tools/pack.mjs`).
- Implementation and test project root: `spike/`.

The root README, version file, release manifest, and handover now consistently describe the
spike as 0.5.7. The v0 specification is explicitly labelled as a historical snapshot rather than
a complete account of the later 0.5.7 implementation.

## 3. Documentation changes committed

- Root `README.md`: corrected the spike version from 0.4.10 to 0.5.7; linked the PQX baseline
  audit; clarified that previous cross-browser test results are historical and have not yet been
  rerun for PQX-01.
- `docs/SPEC.md`: clarified that the document is a historical v0 snapshot originally written
  against commit `25b2621`, and pointed readers to the current handover and PQX baseline audit.

These are documentation-only changes. No cryptographic implementation, package format, loader
policy, release manifest, or production behavior was changed.

## 4. CI evidence

For commit `54587a42db9743b97384e2efebf4a3607f43ce77`, GitHub Actions reported the
`safeaudit` workflow as completed successfully. Its job steps included:
- repository checkout;
- `safeaudit`;
- Gitleaks secret scanning;
- Trivy vulnerability, misconfiguration, and secret scanning.

This is useful CI evidence, but it is **not** evidence that the complete project test matrix passed.
The run did not execute the full Node, Signer, log, receipt, trust, browser, or interop test
sequence required for PQX-01. It also predates the two documentation-only commits recorded above.

## 5. Remaining PQX-01 blockers

The following items remain open:

1. Verify the exact local checkout is at the reviewed branch head and that its working tree is
   clean. A local project environment was not connected during this follow-up, so this cannot be
   truthfully marked complete.
2. Run the documented baseline test suites in the project's actual environment and retain raw
   logs, exit codes, runtime versions, and browser versions.
3. Confirm the full test matrix, including Chromium, Firefox, WebKit, Signer, log, receipt,
   release-status, trust, local-loader, bootstrap, and interop checks as applicable.
4. Finalize the PQX protocol decision register and byte-for-byte canonicalization/signature test
   vectors against the verified implementation baseline.
5. Obtain project-owner approval of the baseline and decision register.

## 6. Gate decision

**PQX-01: OPEN.** Documentation discrepancies have been reconciled, and the current GitHub source
identity and a limited CI run have been verified. Local checkout identity and the complete
baseline test evidence are still missing.

**PQX-02: BLOCKED.** Do not add an ML-DSA provider, alter package envelopes, change signing policy,
or modify production loader behavior until PQX-01 is closed with reproducible evidence and
project-owner sign-off.

---
**Authorship:** Valentyn Rukhaylo  
**Contributor attribution:** No assistant co-author or session attribution is to be added to future
project commits.
