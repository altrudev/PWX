# PQX-01 evidence: local checkout and full baseline test run

**Project owner:** Valentyn Rukhaylo  
**Date:** 2026-12-05  
**Status:** closes PQX-01 checklist items "verify the local checkout" and "execute the baseline
tests". **PQX-01 stays OPEN** until the decision register ([`PQX-DECISIONS.md`](PQX-DECISIONS.md))
and the test-vector plan are approved. **PQX-02 stays BLOCKED.**

## Checkout identity

| Item | Value |
| --- | --- |
| Machine | ALTRU VPS (the documented project environment: browsers, Go and the venv) |
| Branch | `spike` |
| Commit | `5dc8f215472d87a43d185334ba3f9e6a397e58bf` |
| Tree | `b42bf9f65c78c5a4e5610b474f5d2cc8507dd476` |
| Tracked changes in the working tree | 0 |
| `spike/VERSION` | 0.5.7 |

## Environment

Node v24.22.2 · Go 1.26.8 · Python 3.14.4 · Playwright 1.65.2 · Chromium 159.0.8154.6 ·
Firefox 159.0 · WebKit 27.2 · Linux 7.0.0-43. Full record:
[`evidence/pqx-01-tests-2026-12-05/environment.txt`](evidence/pqx-01-tests-2026-12-05/environment.txt).

## Results

Every suite ran with its raw log and exit code kept, using
[`run-baseline.sh`](evidence/pqx-01-tests-2026-12-05/run-baseline.sh). It runs everything in
`tests/run_all.sh` **plus** the Signer, static-log and upgrade suites and the security audit,
which `run_all.sh` leaves out, and it records exit codes, which `run_all.sh` doesn't.

| Suite | Exit | Seconds | Covers |
| --- | --- | --- | --- |
| unit (`verify`, `capdiff`, `keys`) | 0 | <1 | 62 of 62 pass |
| `run_strict` | 0 | 94 | Strict runtime, all engines |
| `run_notes` | 0 | 51 | Sealed Notes, vault, all engines |
| `run_app_install` | 0 | 25 | Installs, home-screen addresses |
| `run_offline` | 0 | 24 | Offline launch |
| `run_local` | 0 | 14 | `pwx-local` (Verified tier) |
| `run_loader_update` | 0 | 32 | Signed loader updates |
| `run_a2hs` | 0 | 21 | iPhone Add to Home Screen guide |
| `run_trust` | 0 | 56 | Key history in the loader (0.5.6) |
| `run_receipt` | 0 | 18 | Log receipts, soft mode |
| `run_release_status` | 0 | 61 | Withdrawn/revoked releases, mirror cross-check (0.5.7) |
| `run_log` | 0 | 79 | Log units, browsers, Go interop |
| `run_static_log` | 0 | 7 | Static C2SP log files |
| `run_signer` | 0 | 47 | Two-device approvals, copied-profile probe |
| `run_upgrades` | 0 | 104 | 0.4.x → 0.5.x data moves |
| `run_matrix` | 0 | 1200 | Leak matrix, 36 vectors × 4 configs × 3 engines |
| `guard_ext` | 0 | 10 | PWX Guard extension, Chromium: 10/10 |
| `audit/run.sh` | 0 | 233 | Exploits: **0 of 10** in Chromium, Firefox and WebKit |

No log contains a test failure.

### Leak matrix

Same as the documented result in [`AUDIT.md`](AUDIT.md) (blocked / leaked):

| Config | Chromium | Firefox | WebKit |
| --- | --- | --- | --- |
| baseline | 31 / 2 | 30 / 2 | 30 / 4 |
| `--guard` | 32 / 1 | 31 / 1 | 32 / 2 |
| `--hardened` | 33 / 0 | 32 / 0 | no switches |
| `--guard --hardened` | 33 / 0 | 32 / 0 | no switches |

The matrix prints `FAIL: leaked via …` for the baseline and Guard-only configs. Those are the known
browser limits for the **Standard** runtime (WebRTC in every engine, link preconnect in WebKit),
unchanged and recorded in AUDIT.md. Strict apps aren't affected.

## What this doesn't show

- It's the classical baseline. Nothing post-quantum exists yet, as the baseline audit says.
- Passing tests don't change the enforcement gaps the audit lists (receipts in soft mode, one
  witness, the Signer outside the loader path, the hosted worker boundary).
- CI runs only `safeaudit`; this full run is local evidence, kept here with its raw logs.

## Related evidence the same day

- Source inventory scan: [`PQX-01-INVENTORY-SCAN.md`](PQX-01-INVENTORY-SCAN.md).
- Native ML-DSA in each engine (measured): see [`PQX-DECISIONS.md`](PQX-DECISIONS.md).
