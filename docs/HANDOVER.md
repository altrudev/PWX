# PWX handover

For the next person (or chat) picking up PWX. Last updated 2026-12-05, at spike release **0.5.9** (PQX-02 crypto provider, signed, not deployed; the live demo is 0.5.8).
Read [`../README.md`](../README.md) for what PWX is, [`SPEC.md`](SPEC.md) for how it works and
[`AUDIT.md`](AUDIT.md) for the security record, [`VISION.md`](VISION.md) for where PWX is going,
[`M4.md`](M4.md) for the approved signing and log design, [`SIGNER-SPIKE.md`](SIGNER-SPIKE.md) for
its first spike, [`TIME-STAMPS.md`](TIME-STAMPS.md) for outside time stamps (handover from Lullwire Band), [`CAPABILITIES.md`](CAPABILITIES.md) for the capability manifest roadmap, and [`QUARANTINE.md`](QUARANTINE.md) for the Quarantine work (its results so far are on branch `q/part1`). This file covers where things are, how to work on
them, and what's next.

## Where things stand

- **Stage:** early design, with a working spike, security-audited by its author (see AUDIT.md, "How reviews are done"). Not ready for production.
- **Security audit:** 0 of 10 exploits work in Chromium 159, Firefox 159 and WebKit 27.2.
- **Tests:** all suites pass in all three engines (47 unit tests; app installs, the iPhone guide and the log and Signer spikes have their own suites); the PWX Guard extension spike passes in Chromium. The leak matrix is unchanged:
  without the extra protections, the Standard runtime leaks WebRTC in every engine, plus link
  preconnect in WebKit, which has no switch to stop either. That's a browser limit (see AUDIT.md).
- **Hosted tier, honestly:** a compromised host can still swap a service worker. The loader locks
  down, app origins accept only genuine packages, and erasing needs the user's click. A swapped
  *app-origin* worker can still read that app's data. The PWX Guard extension blocks a swapped
  loader worker, in Chromium only. `pwx-local` has none of these gaps.
- **Direction (decided 2026-11-16, [`VISION.md`](VISION.md)):** PWX is an open, signed app format
  and runtime that runs on everything, not a builder or a store. Hosted is the front door.
- **M4 (approved design, [`M4.md`](M4.md)):** stop stolen keys with device keys and two-device
  approval, then a witnessed public log, receipts, revocation, automatic key rotation and update
  policies. **Built so far:** the Signer spike, the log spike, and (0.4.10) the log as static
  files in the public C2SP formats, checked by Go's own transparency-log code, plus receipts inside
  packages that the loader checks offline in **soft mode** (shown, not refused). See
  [`LOG-SPIKE.md`](LOG-SPIKE.md) and SPEC.md section 4.1. The loader doesn't yet refuse unlogged
  releases, check key history or revocations, and the witnesses aren't independent, so a
  publisher whose key is stolen still can't be stopped.
- **Signer spike ([`SIGNER-SPIKE.md`](SIGNER-SPIKE.md), `spike/signer/`):** passphrase-locked
  browser keys, ECDSA P-256 format for hardware keys, two-device approval; 20/20 in all three
  engines, and a copied browser profile can't sign. Not built: chip access in `pwx-local` /
  ALTRU OS (the VPS has no TPM). Not used by the loader yet.

**Quarantine (release 0.5.2, 2026-11-30):** Parts 1–3 of
[`QUARANTINE.md`](QUARANTINE.md) are built and pass every suite, the leak matrix and the audit:

1. Strict apps run in sealed frames.
2. The loader's `sw.js` is a kernel that never changes; any new worker locks the loader.
3. Sealed apps' data is encrypted, unlocked by this device's passkey (WebAuthn PRF) or a
   passphrase.

Phones on 0.4.x move their Notes data in from the app origin after a click in that origin's own
frame (`tests/run_upgrades.sh`). Step B (decided 2026-11-30): Standard apps stay on app origins
for now.

**Live demo:** [pwx.altru.dev](https://pwx.altru.dev), release **0.5.8** (since 2026-12-05: the updated How it works page, with
what PWX replaces, sealed and encrypted apps, the public record and the roadmap; live demo test 13/13 in all three engines). 0.5.7 (since 2026-12-02) added the mirror below. Publisher key history is checked on the device (0.5.6), and the
status list is cross-checked against its public mirror, `github.com/altrudev/pwx-log-mirror` (0.5.7;
`deploy-demo.sh` pushes it from `~/pwx-log-mirror`). Updates that ask for more access show only what's new and
need their own yes (0.5.5). The public log's checkpoint is time-stamped by FreeTSA
(`/log/stamps/`) and anchored in Bitcoin through OpenTimestamps (0.5.4; the hourly `pwx-anchor`
timer finishes pending proofs, remove with `systemctl --user disable --now pwx-anchor.timer`), and Notes shows "Existed by …, by an outside clock". Notes runs sealed and its data is encrypted on the device. It shows Notes as "In the public log": the **public log**
is served at <https://pwx.altru.dev/log/> (origin `pwx.altru.dev/log`) and co-signed by ALTRU's
witness `witness-1.altru.dev`. Deploy with `bash tools/deploy-demo.sh`. Earlier sites are backed
up on WHC as `~/pwx-backup-0.4.7.tgz`, `~/pwx-backup-0.4.9.tgz` and `~/pwx-backup-0.4.12.tgz` `~/pwx-backup-0.5.2.tgz`, `~/pwx-backup-0.5.3.tgz` to `~/pwx-backup-0.5.7.tgz` (rollback to 0.5.7: `ssh whc 'cd ~ && rm -rf pwx.altru.dev pwx-apps.altru.dev && tar xzf pwx-backup-0.5.7.tgz'`). Installable since 0.4.5: the library at `/library/`, and each app
at its own home address `/app/<id>/`.

## Where everything lives

| What | Where |
| --- | --- |
| Code, spec, audit, tests | branch `spike` (all active work) |
| Project overview, LICENSE, NOTICE, SECURITY.md, CI | branch `main` (also on `spike`) |
| Working copy | VPS: `~/PWX`, checked out on `spike`, clean |
| Signing keys | VPS only: `~/.config/pwx-dev/dev-key.json` and `release-key.json` (never in the repo) |
| Dev log keys | VPS only, same folder: `log-key.json`, `witness-w1.dev.pwx.altru.dev.json`, `witness-w2.dev.pwx.altru.dev.json` (made 2026-11-18; dev only: losing them only invalidates dev receipts) |
| Dev log files | `spike/devlog/` (written by `build-packages.mjs`, not committed) |
| Public log | VPS: `~/pwx-log/www` (the master copy; `~/pwx-log/www.witnesses.json` remembers each witness's size); key `~/.config/pwx-dev/public-log-key.json`; served copy on WHC at `~/pwx.altru.dev/log/` |
| Witness | VPS: systemd user service `pwx-witness` on 127.0.0.1:8190 (`systemctl --user status pwx-witness`); key `~/.config/pwx-witness/witness-1.json`; state and evidence `~/.local/share/pwx-witness/`; its own copy of the code in `~/.local/share/pwx-witness/app` (reinstall with `tools/install-witness.sh`) |
| Python venv with Playwright and browsers | VPS: `~/PWX/spike/.venv` (gitignored) |
| Prometheus | nothing PWX-related |
| Live demo | WHC cPanel (`ssh whc` from the VPS): `~/pwx.altru.dev` (loader, pwx.altru.dev) and `~/pwx-apps.altru.dev` (shared by app1-app4.pwx.altru.dev, one private storage area per app) |

Browser tests and anything that signs must run on the VPS: it has the browsers and the keys.

## How to work on it

All commands run from `spike/` on the VPS.

```bash
node --test tests/verify.test.mjs   # unit tests (any machine with Node)
bash tests/run_all.sh                # every suite, all engines (~25 min); exits 1 and lists every problem if anything fails
bash audit/run.sh                    # security audit: every exploit must print "blocked"
bash tests/run_signer.sh             # Signer spike: two-device approval + copied-profile probe
bash tests/run_log.sh                # log: units, browsers, static log + Go interop (needs Go)
bash tests/run_receipt.sh            # receipts in packages, loader soft mode, all engines
../safeaudit.sh ..                   # static scan, same as CI
```

### Changing the runtime or loader: re-pin and re-sign

Files in `app-origin/`, `loader/` and `lib/` are pinned by hash and covered by the signed release.
After changing any of them:

```bash
echo 0.4.11 > VERSION                # bump the release version
node tools/pin-runtime.mjs           # re-pins runtime hashes, the release key, and the log keys (loader/log-trust.mjs)
node tools/build-packages.mjs        # rebuilds the test packages, logs them, adds receipts
node tools/make-release.mjs          # signs local/release.json with the release key
```

Commit `VERSION`, `app-origin/sw.js`, `loader/sw.js`, `loader/log-trust.mjs` and `local/release.json` together with the change. Docs,
tests and `package.json` aren't pinned, so they can change freely.

`pin-runtime.mjs` and `make-release.mjs` refuse to run when the release key is missing or isn't the
key pinned in `loader/sw.js`; neither creates a key. Rotating the release key is a separate,
deliberate step, because every installed loader trusts the pinned key:

```bash
node tools/new-release-key.mjs                       # refuses to overwrite an existing key
PWX_ROTATE_RELEASE_KEY=1 node tools/pin-runtime.mjs  # pins the new key
node tools/make-release.mjs
```

The leak matrix fails on purpose where a browser can't stop a leak. `tests/matrix-expected.tsv`
records the expected result of every row (it matches the table in AUDIT.md), and
`tests/check-matrix.mjs` fails `run_all.sh` on any difference, including a leak that disappears.

### Updating the live demo

After a new signed release:

```bash
node tools/build-site.mjs https://pwx.altru.dev /tmp/pwx-site
rsync -a --delete /tmp/pwx-site/loader/ whc:pwx.altru.dev/
rsync -a --delete /tmp/pwx-site/apps/ whc:pwx-apps.altru.dev/
.venv/bin/python tests/live_demo_test.py --browser chromium   # then firefox, webkit
```

`build-site.mjs` writes the `.htaccess` files that give the same headers as `server/serve.mjs`
(CSP, frame-only pages refused as a tab, keys and hidden files refused). App hosts follow from
the loader's address (`app1`-`app4` + its host), so the signed files are the same everywhere.

### Git and GitHub

- Work on a branch, open a PR into `spike` (or `main` for overview docs), and wait for the
  `audit` CI check (safeaudit) to pass before merging.
- **No attribution footers** in commits, PRs, issues or messages: no "Generated with ..." lines,
  links to AI chat sessions, or trailers naming an AI assistant. See `AGENTS.md`.
- Commits made on the VPS use the identity `Altru.dev`
  `<266135212+altrudev@users.noreply.github.com>`.
- The VPS can push to GitHub. AI sessions can't force-push or delete branches (refused every time),
  so add new commits rather than rewriting history, and leave branch deletion to Altru.
- **Contributor License Agreement (since 2026-11-18):** outside contributors must accept
  [`CLA.md`](../CLA.md) by ticking the box in the pull request template; the
  `contributor-agreement` check enforces it (Altru's own PRs are exempt). They keep copyright and
  license their work to the project, including for other license terms later, as with Lullwire.
  Contributions made before the CLA (#23, Ismail Duran) are under Apache-2.0 only.
- **Outside contributors:** pull requests from forks need Altru to approve the CI run on GitHub
  ("Approve and run"). Contributors can't sign, so anything touching `lib/`, `loader/` or
  `app-origin/` must be re-pinned and re-signed here: cherry-pick their commit onto a branch (it
  keeps their authorship), sign on the VPS, run the suites, merge, then close their PR with a
  link. That's how #23 landed.

## Gotchas

- **Use saved browser profiles in tests that measure network traffic.** Playwright's temporary
  WebKit profile doesn't keep scripts in its HTTP cache and ignores `updateViaCache`, which looked
  like a WebKit leak until 0.4.1. `tests/offline_test.py` uses `launch_persistent_context`.
- **The once-a-day update check is real** in every browser: the host can see which apps were opened
  that day (one `sw.js` request per origin). It's accepted and recorded in AUDIT.md. The Verified
  tier (`pwx-local`) avoids it.
- **safeaudit skips its own files** (`safeaudit.sh`, `CHECKS.md`); otherwise it reports its own
  patterns. Run it on a clean checkout: untracked files on the VPS (the venv, generated test
  certificate) produce HIGH findings that CI never sees.
- **The audit's test HTTPS certificate** (`audit/attacker/key.pem`) is generated on first run and
  gitignored. Never commit it.
- **Don't edit scripts with `sed` replacements that contain `&`:** sed puts the matched text there
  (`2>&1` became `2>tests/…mjs 2>&11` once and truncated a test file on every run). Use an editor or Python.
- **Don't change `lib/`, `loader/` or `app-origin/` while suites run.** `pwx-local` refuses to start when
  those files don't match the signed release, so a suite running at the time fails with "connection
  refused". Re-sign (bump `VERSION`, `pin-runtime`, `build-packages`, `make-release`) before testing.
- **Strict apps get storage only when declared** (`"storage": { "local": true }`, since 0.4.1).
  Test apps that need storage must declare it.

## Recent work (Nov 15–18, 2026)

| PR | Change |
| --- | --- |
| #1 | safeaudit CI on `main`, with its self-scan fix |
| #2, #3 | Apache-2.0 LICENSE, NOTICE with copyright, README purpose and about sections |
| #4, #5 | Audit setup moved into `spike/audit/`, SECURITY.md, CI on `spike` |
| #6 | Strict apps get `PwxUI.store` only when the manifest declares storage (release 0.4.1) |
| #7 | Offline test on a saved profile; the WebKit `sw.js` item was a test-setup artifact |
| #9 | Erasing an app needs the user's click on the app's own origin (release 0.4.2); PWX Guard extension spike (`spike/extension/`, Chromium) |
| #10 | `QUARANTINE.md`: proposal for quarantine without an extension, in every browser; this handover |
| #11 | `VISION.md`: what PWX is for; ownership, earned results, opening .pwx files |
| #12 | `M4.md`: approved design for the log, revocation, rotation, update policies and the PWX Signer |
| #13 | Signer spike: two-device approval, passphrase-locked keys, hardware key format (`SIGNER-SPIKE.md`) |
| #15 | Log spike: witnessed append-only log, receipts, key history with a 7-day rotation wait (`LOG-SPIKE.md`) |
| #16 | Live demo at pwx.altru.dev (0.4.3) and site redesign (0.4.4) |
| #25 | Installable demo, per-app home-screen installs, immediate loader worker updates (0.4.5–0.4.7, merged 2026-11-18; had been live but unmerged) |
| #26 | iPhone Add to Home Screen guide by Ismail Duran (from #23), fitted to the 0.4.5 install hints; `make-release.mjs` writes `/` paths on Windows too (0.4.8) |
| #27, #28 | Contributor License Agreement, trademark note, CI check for the CLA box |
| #29 | Home screen saves only the app: a running app's page becomes the app's own (address, manifest, icon, name) and shows the app alone (0.4.9) |
| #30 | 0.4.9 deployed to pwx.altru.dev (live demo test 8/8 in all three engines) |
| #31 | M4 log in C2SP formats as static files, `tools/pwx-log.mjs`, Go interop check; receipts inside packages, loader soft mode (0.4.10) |
| #34 | Release status (M4 5a): withdrawn or revoked releases, "last checked" in App facts, the 30-day prompt; the test Jason McGill suggested; 0.4.12 |
| #32 | Witness service (tlog-witness, clock check; issue #22); the public log at pwx.altru.dev/log/ with ALTRU's witness; 0.4.11 deployed |

Closed without merging: #24 (icons), which 0.4.5 had already shipped.

## Waiting on Altru

1. **Delete the merged branches** on GitHub (AI sessions aren't allowed to): `docs/handover-nov16`,
   `docs/m4-design`, `docs/vision`, `exp/hosted-demo`, `exp/log`, `exp/signer`,
   `contrib/a2hs-guide`, `docs/cla`, `docs/cla-main`, `fix/app-only-home`, `docs/deploy-049`, `m4/static-log`,
   `m4/witness`.
2. **Back up the new keys:** `public-log-key.json` (the public log; losing it means starting a new
   log) and `~/.config/pwx-witness/witness-1.json` (the witness), plus the dev log keys.
3. **Check 0.4.9 on a real iPhone and Android phone** (deployed 2026-11-18): add Notes to the
   home screen from a running Notes page and confirm the icon is Notes and it opens full screen.
4. A second copy of the key backup off the phone is still recommended.

Done on 2026-11-17: the signing keys are backed up (an encrypted `pwx-keys.asc` on Altru's phone;
restore with `gpg -d pwx-keys.asc | tar -xz -C ~/.config`), and private vulnerability reporting
is on.

## Contributors

- **Ismail Duran** (GitHub `P1LOTRX`): iPhone guide (#23, landed via #26), icons (#24, superseded).
  Careful PRs with tests and honest notes on what wasn't run. Works on Adım, an Android habit app
  (adimapp.me). Open issues #18, #20–#22 are good next contributions.

## What's next

**Priority (Valentyn Rukhaylo, 2026-12-05): PQX first.** See [`PQX-MIGRATION.md`](PQX-MIGRATION.md). **PQX-01 closed on 2026-12-05**: evidence in [`PQX-01-EVIDENCE-2026-12-05.md`](PQX-01-EVIDENCE-2026-12-05.md), all decisions approved in [`PQX-DECISIONS.md`](PQX-DECISIONS.md), library audited in [`audits/noble-post-quantum-0.7.1.md`](audits/noble-post-quantum-0.7.1.md). Primitive test vectors done (`spike/tests/vectors/pqx/`, in the unit tests). **PQX-02 done on 2026-12-05** ([`PQX-02.md`](PQX-02.md)): `spike/lib/pqx/` (provider, v1 canonical bytes, registries, error codes) over the 13 vendored, audited noble files (`spike/lib/vendor/noble/`, `tools/vendor-noble.mjs`), independently reviewed; release 0.5.9 is signed but not deployed (the loader doesn't use the provider yet). The 1 MiB statement size limit was approved as a D10 amendment on 2026-12-07. **PQX-03 built on 2026-12-07/08** ([`PQX-03.md`](PQX-03.md)): 3a hybrid package format and packer, 3b publisher key history (genesis, v0-to-hybrid upgrade, rotation, recovery; `tools/pqx-lineage.mjs`), 3c loader and app origins (D17), each independently reviewed; release 0.5.21 signed, not deployed (the live demo is 0.5.8). Open for the owner: revoking v1 releases. Next: deploy 0.5.21 to the demo on the owner's go; then PQX-04 (device approvals).

Decided on 2026-11-16: the vision ([`VISION.md`](VISION.md)), the M4 design with its decisions
([`M4.md`](M4.md), end of file), and option 3 for signing keys ([`SIGNER-SPIKE.md`](SIGNER-SPIKE.md)).
QUARANTINE.md: on 2026-11-19 Altru approved a spike of Part 1; on 2026-11-26 Altru approved
**Parts 2 and 3** too, with **unlock by the device's own unlock (passkey with the WebAuthn PRF
extension: fingerprint, face or PIN) where the browser supports it, and a passphrase as backup**.
Part 4 still needs approval. Part 1 step A is built on branch `q/part1` (release 0.5.0, branch
only; every suite and the audit pass): Strict apps run in a sealed frame and their data lives on
the loader's origin. Rule recorded there: **don't ship Part 1 without Parts 2 and 3.**

1. **Quarantine (done 2026-11-30, release 0.5.2):** Parts 1–3 are built, reviewed independently
   and merged. Step B was decided on 2026-11-30: Standard apps stay on app origins for now. Sealing
   them would break apps that use `localStorage` or IndexedDB directly, so it comes back later as
   its own design (see QUARANTINE.md).
2. **M4, next steps:** key history in the loader is done (0.5.6: `author` in the manifest,
   `pwx-log key create|rotate|recover`, key events in the release status list, SPEC.md 4.2).
   Withdrawn and revoked releases are done in 0.4.12. **One history without depending on witnesses**
   (decided 2026-12-02, [`ONE-HISTORY.md`](ONE-HISTORY.md)): devices remember the log (0.5.6) and
   cross-check a public mirror (0.5.7); next, Bitcoin anchor checks and a fork monitor; witnesses
   are extras. Still to do: the Signer's two-device
   approvals in release entries; a second, independent witness (decided 2026-12-02: ask the public
   witness network first, which Altru emails himself, and/or a trusted person on their own
   hardware) and an HTTPS address for ours; then required mode. Part 4 (a verifying gateway) goes with this.
   **Outside time stamps for checkpoints** close LOG-SPIKE.md point 6 with a clock ALTRU doesn't
   run. Decided 2026-11-30: FreeTSA + OpenTimestamps, ported to JS, stamps in receipts. FreeTSA
   stamping of checkpoints is built (`lib/pwx-tsa.mjs`, `pwx-log.mjs stamp`, run by
   `deploy-demo.sh`), and since 0.5.3 receipts carry the stamp and the loader shows "Existed by
   <time>, by an outside clock (FreeTSA time stamp)". OpenTimestamps is done too (0.5.4). Details in [`TIME-STAMPS.md`](TIME-STAMPS.md).
3. **Hardware keys:** a small native helper for `pwx-local` (TPM on Windows/Linux, Secure Enclave
   on macOS) and ALTRU OS (Android Keystore), signing ECDSA P-256 approvals in the Signer spike's
   format. Must be tested on real machines (Prometheus, a Mac, an Android phone), not the VPS.
4. **PWX Signer app:** turn the spike into the real screen: pairing by QR code, approval card,
   alerts from the log, one-tap revoke. Then loaders require two-device approvals and a log
   receipt (soft mode first, then required), as in M4.md's rollout.
5. **VISION.md design items:** lineage and blessings, licenses and ownership transfers, earned
   credentials, the packer web page (issue #21), signed folders (issue #20), the self-opening
   .pwx; a second Strict demo app (issue #18).
5a. **Payments (proposal, 2026-12-02, [`PAYMENTS.md`](PAYMENTS.md)):** a `payments` block in the
   manifest, a rail-agnostic handshake run by the loader, and device-bound licences signed by
   keys the manifest names and stamped by FreeTSA. Rails: card, USDC, zk credits, staked
   allowance, HTTP 402. Nothing built; 12 open questions, including a Canadian legal review.
6. **Smaller items:** PWX Guard extension (likely not needed after Quarantine); erase
   confirmation in Firefox and WebKit; binary package format; `storage.persistent`,
   Standard-app storage limits, and the `files`, `clipboard` and `sync` capabilities (validated only).
7. **Capability manifest (proposal, 2026-12-02, [`CAPABILITIES.md`](CAPABILITIES.md)):** updates
   that show which capabilities are new, optional capabilities, grants the user can see and take
   back, one broker for every capability in Strict apps, an agent profile for AI agents, and
   capability alerts from the log. Phase 1 (update diff) is built in 0.5.5; phases 2–6 need Altru's approval.
8. Merge `spike` into `main` once the M4 log works and the spec is stable.

## Side thread, not PWX work

Altru built an email and bookings PWA and reports that an in-app button installed it on a
friend's iPhone with one confirmation. Public sources say Safari has no install prompt, so the
mechanism is unknown. `mindgrowthvalley.com` is the public site only (no manifest, no service
worker); the app's address or code hasn't been shared. If it turns out to be a real one-tap
iPhone install, it matters for PWX's hosted tier on iOS.
