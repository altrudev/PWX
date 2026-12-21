# Quarantine without an extension: design proposal

**Status: proposal, 2026-11-16. Nothing here is built or tested.** Each part lists the spike that
has to pass in Chromium, Firefox and WebKit before it's relied on. Background: AUDIT.md,
"Surviving a compromised host" and "PWX Guard".

## The problem

In the hosted tier the browser fetches `sw.js` from the host and installs it. No page, and no
running worker, can veto that. The PWX Guard extension can (Chromium spike, 10/10), but an
extension isn't available in every browser, and people have to install it.

**What can't be done:** make every browser refuse a swapped worker using page code alone. No
web API pins a service worker to a hash or a signature.

**What can be done in every browser:** make the swap exactly detectable, make a swapped worker
find nothing it can read, and stop an unsigned worker before it reaches the browser. Four parts,
each useful alone.

## Part 1: one origin instead of twenty-one

Today every app has its own origin, each with its own service worker. Each is another worker the
host can swap, and those origins hold the app data.

**Change:** run each app in a sandboxed frame the loader creates from verified bytes (`srcdoc`
or `blob:`, `sandbox` without `allow-same-origin`). Such a frame has an opaque origin: no
storage, no access to the loader, isolated from every other app. Storage already reaches Strict
apps as a capability over messages; the loader would now serve it from its own storage, keyed
by app id. CSP goes in the frame's own `<meta>` tag, written by the loader from the manifest.

**Result:** app origins, their service workers and their bootstrap disappear. One origin and one
worker are left to protect. Hosted mode no longer needs a subdomain per app.

**Cost:** all app data sits behind the loader origin, and apps can't have origin-bound features
of their own (their own service worker, push, cookies).

**Spike:** rerun the 36-vector leak matrix and the audit exploits with apps in sandboxed opaque
frames. Open questions: does `<meta>` CSP hold for every vector (it can't carry
`frame-ancestors` or `sandbox`); do `data:` workers start inside an opaque sandboxed frame in
all three engines; does WebRTC behave the same there.

## Part 2: a frozen kernel

Today a new `sw.js` may be legitimate (a signed release) or an attack, and the page can only
guess by fetching the file again, which a careful host can answer differently.

**Change:** make the loader's `sw.js` a small kernel that never changes. It only verifies and
serves files from signed releases; everything that can change lives in those releases, which it
already checks. A kernel fix means moving to a new origin with the user's consent, like a key
rotation.

**Result:** any new worker at all is an attack. Detection is exact: the verified page sees
`updatefound` and locks, with no hash comparison to fool. The verified page always loads before
a new worker takes over, because the browser serves the page from the old worker first.

**Spike:** confirm in all three engines that the page sees `updatefound` before the new worker
controls it, including when the new worker calls `skipWaiting()` and `clients.claim()`.

## Part 3: data locked at rest

A swapped worker runs on the loader origin and can read that origin's storage directly, as soon
as it starts installing. Detection alone is too late for data stored in the clear.

**Change:** encrypt app data. The data key is never stored unwrapped. It's wrapped by something
only the user can supply, in a page, with a gesture: a passkey (WebAuthn PRF) or a passphrase.
The unwrapped key lives only in the memory of the verified page for that session.

**Result: this is the quarantine.** A swapped worker gets only ciphertext. On the launch where
the swap happens, the verified page (Part 2) drops the key and locks. After that the attacker's
page has to get the user to unlock again, after they've been warned. Silent theft becomes
theft that needs the user's active help.

**Limit:** a user who unlocks for the replaced loader loses that data. Nothing on the page can
tell them apart at that point.

**Spike:** WebAuthn PRF support and behaviour in Chromium, Firefox and WebKit (desktop and
mobile); a passphrase fallback; cost of encrypting the storage capability.

## Part 4: a verifying gateway in front of the host

The extension's job (refuse an unsigned `sw.js`) can also be done on the network, for every
browser, with nothing to install.

**Change:** put a small gateway in front of the hosting, run under separate credentials from the
publishing pipeline. It pins the release public key and serves a loader file only if it matches
a signed release. The release key stays offline.

**Result:** someone who takes over the web server or the deploy pipeline can't get an unsigned
worker to any browser. They'd also need the gateway account or the release key.

**Limit:** the gateway (and DNS and TLS for the domain) is now the thing to trust. It's much
smaller and changes rarely. The transparency log in M4 adds outside monitors that fetch the
loader from many places and raise an alarm on anything unsigned.

**Spike:** a gateway as an edge function in front of the test server; the hostile-host tests
must show the unsigned `sw.js` never arrives.

## Optional: a loader with no host

With Part 1 the loader needs no app origins, so it could be one self-contained HTML file that
people save and open from disk. There's no host, so there's nothing to swap. This likely works
on desktop browsers only, and storage for local files differs by browser. **Spike:** storage and
sandboxed frames from a local file in each desktop browser.

## What each tier gives after this

| Tier | A swapped worker is | App data |
| --- | --- | --- |
| Hosted, as today | installed; page locks if it notices | readable through the app origins' workers |
| Hosted + Parts 1–3 | installed, always noticed | ciphertext unless the user unlocks again |
| Hosted + Part 4 | not delivered unless the gateway or key is also taken | as above |
| PWX Guard extension | blocked (Chromium spike; timing gap) | protected for covered workers |
| `pwx-local`, or a local loader file | not possible: no host | on the device only |

## Suggested order

1. Part 1 spike (it decides the architecture, and removes the per-app subdomain problem).
2. Part 2 (small once Part 1 is in).
3. Part 3 spike (PRF support decides the design).
4. Part 4 alongside the M4 transparency log.

## Part 1 probe results (2026-11-24, branch `q/part1`)

Probe: `spike/tests/q1/` (`server.mjs`, `probe.js`, `frame.js`, `run.py`). The loader-like page
creates a sandboxed frame (`sandbox="allow-scripts"`, no `allow-same-origin`) and reports what the
frame and a `data:` worker inside it can reach. A canary records HTTP, WebSocket, TCP and STUN.

| Check | Chromium 159 | Firefox 159 | WebKit 27.2 |
| --- | --- | --- | --- |
| Frame origin is opaque (`null`) | yes | yes | yes |
| localStorage, IndexedDB, CacheStorage, cookies, parent DOM | all blocked | all blocked | all blocked (cookie write is a no-op) |
| `data:` worker starts in the frame | yes | yes | yes |
| `RTCPeerConnection` in that worker | absent | absent | absent |
| HTTP/WebSocket requests reaching the canary (fetch, img, script, beacon, EventSource, prefetch, iframe, popup, WebSocket, importScripts) | 0 | 0 | 0 |
| Works offline: runtime code in `srcdoc` from the loader origin | no | no | no |
| Works offline: runtime code inline, its sha256 pinned in the loader CSP and the frame's meta CSP | **yes** | **yes** | **yes** |
| `blob:` frame instead of `srcdoc` | works | works | no report |

Findings:

- **Sealed frames aren't controlled by the loader's service worker** in any engine, so an
  external script can't be served offline. Inline the runtime and pin its hash in the loader's
  CSP (`script-src 'self' 'sha256-…'`). The loader page's CSP is served by the signed loader
  release, so the pinned hash is covered by the release signature. Use `srcdoc`, not `blob:`.
- The loader CSP needs `worker-src 'self' data:` so a frame can start the app's `data:` worker
  (frames inherit the loader's policy as well as their own meta CSP; both must allow a request).
- **WebKit:** the `data:` worker has a CacheStorage, but it is empty and separate: a cache the
  loader wrote ("LOADER-SECRET") isn't visible from it.
- **Known browser limits carry over unchanged:** the frame *document* still has
  `RTCPeerConnection` (STUN reached the canary in Chromium and WebKit, not Firefox) and WebKit
  still opens a TCP connection for `link rel=preconnect`. No app code runs in the Strict
  renderer document; Standard apps keep today's documented WebRTC and preconnect behaviour.

Next: run the Strict renderer in the sealed frame, serve `PwxUI.store` from the loader's storage
keyed by app id, and rerun the 36-vector leak matrix, the audit and every app test in all three
engines before adopting anything.

## Part 1, step A built (2026-11-25, branch `q/part1`, release 0.5.0 on the branch only)

Strict apps (Notes) run in a sealed frame; Standard apps still use app origins (step B).
Full suite in Chromium, Firefox and WebKit: Notes 12/12, Strict leak test (every vector blocked,
undeclared storage refused), app install, offline, pwx-local 6/6, loader update, a2hs, bootstrap
trust 9/9, receipts, log, leak matrix unchanged; **audit 0 of 10 exploited** in each engine.

Audit changes for the sealed design (no attack dropped): the bootstrap hijack targets an app
origin anyway and must find no Notes data there; the thief app now also declares storage and
asks the loader for everything, and gets only its own (empty) data; the pwx-local CSRF check
counts a missing origin list as zero, because sealed apps get no origins.

**Trade-off (recorded before anything ships):** with step A alone, Strict app data lives on the
loader origin. Code running *inside the loader page* (for example an injected script) could read
it, where today an app origin refuses anything but a genuine package. Against a compromised host
the two are equal (a host can swap app-origin workers too). Parts 2 and 3 close the gap: a frozen
kernel makes any worker swap exactly detectable, and encrypted app data leaves a hijacked loader
only ciphertext. **Decision: don't ship Part 1 without Parts 2 and 3.**

## Part 2 built (2026-11-30, branch `q/part1`, release 0.5.2 on the branch only)

The hosted loader's `sw.js` is now a kernel (`KERNEL = 1`) that never changes. It holds only the
pinned release key, the signature check, and the code that serves and installs releases. What it
serves moved into the signed release: `loader/shell.json` gives the file list, content types and
page CSP template, and `tools/make-release.mjs` writes them into the release as `kernel`,
`shell`, `types` and `csp` (the sealed runtime's hashes filled in). The kernel refuses a release
for another kernel number and any file path outside a plain relative path. Status replies carry
`kernel: 1`.

The loader page treats any new worker as an attack once the device runs on the kernel, signed
release or not. It notes this in localStorage (a worker can't read or clear it) and watches three
ways: `updatefound`, a worker already installing or waiting when the page starts, and
`controllerchange` after the page started under a worker. A device on an older loader moves onto
the kernel through the usual signed update, checked against the release as before.

Tests:

- `loader_update_test.py` (19 checks per engine) adds: a release with a bad path or for
  another kernel is refused; an unsigned sw.js change locks; a sw.js change that a newer signed
  release names locks; and a change that arrives as the page reloads locks.
- `worker_upgrade_test.py` upgrades 0.5.1 to 0.5.2 in all three engines. WebKit fetches the new
  `sw.js` on navigation regardless of `updateViaCache`, so it moves onto the kernel without the
  click. The kernel fetches and verifies the new release itself, and the page's sw.js check
  agrees.

**Limit:** detection runs in the verified page, so it needs a verified page to be open, or to
load, while the swap happens. Usually it is, because the browser checks for a new worker when a
page loads and serves that page from the old worker. If the swap finishes while no PWX page is
open, the next page comes from the swapped worker and nothing on it can be trusted to warn. The
extension (and Part 4's gateway) stop delivery; Part 3 keeps the data unreadable. Fixing the kernel
itself would mean a new kernel number and a move the user agrees to, like a key rotation.

## Part 3 built (2026-11-30, branch `q/part1`, release 0.5.2 on the branch only)

Sealed apps' data (`loader/vault.mjs`) is encrypted at rest on the loader origin.

- **Keys.** A random 32-byte data key gives, through HKDF, an AES-256-GCM key for values and an
  HMAC key for key names. Each value is stored as `{iv, ct}`, with the app id as associated data,
  under `[appId, HMAC(name)]`. Values, note titles and key names never appear in the clear.
- **Wrapping.** The data key is stored only wrapped (AES-GCM):
  - by a passphrase, through PBKDF2-SHA256 at 600,000 iterations, with at least 10 characters;
    this is the backup and is always set;
  - optionally by this device's unlock: a platform passkey made for the loader, whose WebAuthn
    PRF output goes through HKDF to the wrapping key. The passkey is evaluated with a `get()`
    after it's made, because PRF on `create()` isn't everywhere yet.
- **In memory only.** The keys live only in the loader page's memory, as non-extractable
  CryptoKeys. A lockdown (Part 2) drops them and removes the app frames at once.
- **Unlocking.** The card is in the loader page, never in an app frame. It appears when an app
  first asks for its data. The app waits out of sight until the user unlocks, and gets nothing
  before that.
- **Forgot the passphrase:** erase all app data and start over, with a click held off for a second.
- **Moving in.** Data a sealed loader kept in the clear (branch builds 0.5.0–0.5.1) moves in,
  encrypted, at setup. The plaintext database is then deleted.

Browser support checked 2026-11-30: PRF on platform passkeys in Chrome 116+, Safari 18+ (iOS
18.4+ for reliable results) and Firefox 139+ (macOS) / 148+ (Windows Hello).

Tests:

- `notes_test.py`, 16 checks in each engine: setup, ciphertext only, locked after reload, wrong
  passphrase refused, unlock, remove.
- `vault_device_test.py`, 10 checks in Chromium with a virtual authenticator doing PRF: device
  setup and unlock, passphrase backup, a lost passkey, lockdown drops the keys, and reset.
- `worker_upgrade_test.py`: a note written on 0.5.1 moves into the encrypted store with no
  plaintext left.
- Every other suite answers the card.
- Audit: 0 of 10 in each engine.

**Moving in from app origins (0.4.x phones).** Live 0.4.x keeps Notes' data on Notes' own app
origin. After the update, the first unlock frames that origin's bootstrap. It offers, in its own
frame, to hand the data over. Only a real click there releases it, and only for the app pinned
to that origin. The data goes straight into the encrypted store, the origin erases its copy, and
the library forgets the origin.

"Not now" leaves everything and asks again next time. Browsers keep an origin's worker script
for up to a day, so an origin may still run the older bootstrap, which doesn't answer. The page
then says the data is still on the device and will be offered within a day. Removing an app that
never moved in also erases the old origin, after that origin's own confirmation.

Tested in `legacy_move_test.py`, 10/10 in Chromium. It stands in for the day passing by clearing
the HTTP cache. `tests/run_upgrades.sh` runs both upgrade tests from git worktrees.

### Separate-session review (2026-11-30) and what changed

A separate review of the Part 2 and Part 3 code, given only this document and the diff, found no
break in the cryptography. It did find these, all fixed before anything shipped:

- **The origin could be erased without a click.** With nothing to export, a replaced loader
  could still make an app origin erase itself without a click. Fixed: only a move the user
  approved erases anything. The erase then covers only the moved store; the pin stays, and the
  origin stays reserved.
- **One click could approve two actions.** "Erase" and "Move it" shared one confirmation.
  Fixed: one box at a time, each for its own action; a second request is refused.
- **A failed move still erased the source.** Fixed: the move is all or nothing; if any entry
  can't be kept, the earlier copy stays as it is.
- **Values could change type silently.** Values are now refused unless they're plain data, so a
  Map can't come back as `{}`.
- **A value could be moved to another key.** The associated data now binds each value to its app
  *and* key name, and the key is checked on read. A record that doesn't decrypt is skipped, so it
  can't block the rest.
- **Kernel hardening:** `//host` paths are refused, `types` must be an object, and types are
  looked up with `Object.hasOwn`.

`legacy_move_test.py` (now 12 checks) plays the replaced loader for the first two fixes, and
`vault_device_test.py` (11 checks) moves a record to another key.

Accepted, recorded here:

- Plaintext rows from branch builds 0.5.0–0.5.1 are imported as they are. Someone who could
  write to the loader origin's storage before setup could plant data; those builds never shipped.
- The kernel has no lowest-allowed version. Code running on the loader origin could point it at
  an older kernel-1 release it once had. Such code can already do worse, and the page compares
  versions when it checks for updates.

## Step B decision (2026-11-30)

Standard apps stay on their app origins for now. Sealing them would mean no `localStorage` or
IndexedDB of their own, and every extra file inlined or turned into a `blob:` URL, which breaks
ordinary web apps. It comes back as its own design: a storage stand-in backed by the encrypted
store, or Standard apps limited to the PWX store. Until then, Standard apps keep today's model,
including the WebRTC and preconnect limits recorded in AUDIT.md.
