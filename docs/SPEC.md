# PWX Specification v0 (Draft)

**PWX (Progressive Web eXecutable)** is a signed, self-contained app package. It runs offline in
any modern browser and can do only what its manifest declares. Anyone can check the code, and the
runtime enforces the declared limits instead of trusting the publisher's promise.

Goals: privacy, no data loss, and users who own their data.

This is a **historical v0 specification snapshot**, originally written against branch `spike` at
`25b2621`. It is not a complete description of the later 0.5.7 spike. Treat implementation details
and feature status here as historical unless confirmed by the current source and handover. The
current implementation status is in [`HANDOVER.md`](HANDOVER.md); historical security findings are
in [`AUDIT.md`](AUDIT.md), and the PQX source-level baseline review is in
[`PQX-01-BASELINE-AUDIT.md`](PQX-01-BASELINE-AUDIT.md).

## 1. Package

A package is one JSON file (`.pwx` / `.pwx.json`) with three fields, and optionally a fourth:

```json
{
  "manifest": "<the manifest, as JSON text>",
  "sig": { "alg": "ed25519", "key": "<base64 raw public key>", "sig": "<base64 signature>" },
  "files": { "app/index.html": "<base64 bytes>", "...": "..." },
  "receipt": { "leaf": {}, "index": 0, "proof": [], "checkpoint": "<signed note>" }
}
```

- Any other field rejects the package.
- `receipt` (optional, since 0.4.10) proves the release is in the public log (section 4.1). It's
  added after signing, so the signature doesn't cover it; it's checked on its own.
- `manifest` is carried as text. The signature covers the **canonical JSON** of the parsed
  manifest (sorted keys, no whitespace), so formatting can't change what was signed.
- Every package is parsed with the **strict JSON parser**: duplicate keys rejected, at most 64
  levels of nesting, at most 64 MiB.

## 2. Manifest

```json
{
  "pwx": "0",
  "id": "org.example.notes",
  "name": "Notes",
  "version": "1.0.0",
  "publisher": "ed25519:<base64 public key>",
  "runtime": "strict",
  "entry": "app/main.js",
  "capabilities": {
    "network": { "connect": [], "webrtc": "none" },
    "storage": { "local": true, "persistent": true }
  },
  "files": { "app/main.js": "sha256-<base64>" }
}
```

| Field | Rule |
| --- | --- |
| `pwx` | `"0"` |
| `id` | reverse-DNS: lowercase, at least two labels |
| `version` | `MAJOR.MINOR.PATCH`, each part 1–9 digits |
| `publisher` | `ed25519:` + the public key; it must equal `sig.key` |
| `author` | optional (0.5.6): `ed25519:` + the key that began the publisher's key history (section 4.2). Absent means the publisher key is its own author |
| `runtime` | `standard` (default) or `strict` |
| `entry` | a listed file. Strict: a `.js` worker script |
| `files` | every file with its SRI hash (`sha256-…`). Paths start with `app/`, and `..` isn't allowed |
| `capabilities` | only the keys listed in section 3; an unknown key rejects the manifest |

## 3. Capabilities

Capabilities compile into fixed response headers (`buildHeaders` in `lib/pwx-verify.mjs`). Headers
come from a template and are never joined from raw input.

| Capability | Values | Enforced as |
| --- | --- | --- |
| `network.connect` | list of `https://` / `wss://` origins | CSP `connect-src`; an empty list becomes `'none'` |
| `network.webrtc` | `none` (default) · `peer-only` · `any` | `none` adds CSP `webrtc 'block'`; Strict apps never have WebRTC |
| `camera`, `microphone`, `location` | boolean | Permissions-Policy `(self)` or `()` |
| `notifications` | boolean | validated only; **not implemented** |
| `storage` | `{ local, persistent }` booleans | Strict: `local` gates `PwxUI.store` (6.3). `persistent` and Standard apps: **not implemented** |
| `files`, `clipboard`, `sync` | object | validated only; **not implemented** |

`network.connect` rejects IP literals, `localhost` and private-use names (`.local`, `.lan`,
`.internal`, `.home.arpa`, `.localhost`). An app can't reach the user's machine, home network or
cloud metadata. LAN access would need its own, separately granted capability, which isn't
designed yet.

Every app also gets: `default-src 'self'`, no frames, no objects, no forms, no `<base>`, no web
manifest, COOP `same-origin`, `nosniff` and `no-referrer`. USB, serial, HID, Bluetooth, payment,
display capture and WebAuthn are always off.

## 4. Verification

Every install **and every launch** runs the same checks (`verifyPackage`):

1. Strict-parse the package and the manifest; validate the manifest (section 2).
2. `sig.alg` is `ed25519`, and `sig.key` matches `publisher`.
3. The author (`author`, or `publisher` when there's none) matches the one already installed for
   this id, if any. A changed author is rejected. A signing key other than the author's own must
   be trusted by the author's key history (section 4.2).
4. The Ed25519 signature over the canonical manifest is valid.
5. No unlisted files, no missing files, and every file matches its hash.
6. Updates must be newer: an older version, or the same version with different contents, is
   rejected (rollback).
7. An update that asks for more access than the installed version (a new host, wider WebRTC,
   the Standard runtime, a device capability, storage, or a changed `files`, `clipboard` or `sync`
   value) shows only what's new and needs its own yes, even in test builds. Saying no keeps the
   installed version, which goes on working. Both manifests compared are verified ones
   (`lib/pwx-capdiff.mjs`; CAPABILITIES.md phase 1, release 0.5.5).

### 4.0 Release status (M4 section 5a, release 0.4.12)

Publishers can log that a release is `withdrawn` (a bug, replaced) or `revoked` (unsafe), signed
by the release's publisher key (`pwx-log withdraw`). The log host serves `/log/status.json`:
every such entry with its inclusion proof against the witnessed checkpoint (`pwx-log status`).
The loader downloads the whole list (never a per-app request), at most once a day that reaches
the host, checks the checkpoint and every entry on the device (`lib/pwx-status.mjs`), keeps the
newest verified copy and when it was checked, and never accepts a list for a smaller log.
**Since 0.5.6 the list carries every leaf of the log.** The loader rebuilds the Merkle tree,
checks its root against the witnessed checkpoint, and checks the new log extends the one it
accepted before (same log, same history). So a host can't leave a revocation or a key event out
of the list, or take one back: the list is the whole witnessed log, or it's refused and the
device keeps what it had. (Entries with inclusion proofs stay in the file for older loaders. The
list grows with the log; a per-author index is the plan when that matters.)
**Since 0.5.7 the list has a public mirror** (`github.com/altrudev/pwx-log-mirror`, read through
`raw.githubusercontent.com`, the one host besides its own that the loader page may fetch). The
loader fetches both copies and checks each in full. If both answer, they must tell the same
history (the shorter is a prefix of the longer), or the device keeps what it had and says the
log's host and mirror disagree. Either copy alone is enough when the other is down
([`ONE-HISTORY.md`](ONE-HISTORY.md)).
Opening an app uses the saved copy; only a copy older than a day triggers a short check first.
An entry applies only to the same app, author and manifest, and only if its signer was allowed to
sign for that author when it was logged (the key history in 4.2), or is a recovery key the author
committed to. Withdrawn: the app runs with
a notice and the publisher's message. Revoked: the app won't start (a running one is stopped);
its data stays. App facts show when the status was last checked; if a device checked before and
that was more than 30 days ago, the loader asks once, with **Open anyway**.

### 4.1 Log receipts (M4, soft mode)

The public log ([`M4.md`](M4.md)) is published as static files in the C2SP formats, so any web
host can serve it and other people's tools can read it:

- **Checkpoint:** `checkpoint`, a [signed note](https://c2sp.org/signed-note) whose body is a
  [tlog-checkpoint](https://c2sp.org/tlog-checkpoint) (`<origin>\n<size>\n<base64 root>\n`),
  signed by the log's Ed25519 key (key name = origin), plus witnesses'
  [cosignature/v1](https://c2sp.org/tlog-cosignature) lines (timestamped Ed25519).
- **Tiles:** `tile/<L>/<N>[.p/<W>]` and entry bundles `tile/entries/<N>[.p/<W>]`, as in
  [tlog-tiles](https://c2sp.org/tlog-tiles). Each entry is the canonical JSON of
  `{ entry, sig, loggedAt }`; leaf hashes are RFC 6962.
- **Release entry:** `{ type: "release", author, app, version, manifest: <sha256 of the canonical
  manifest>, signer: { alg, key } }`, signed by the package's publisher key.
- **Receipt:** `{ leaf, index, proof, checkpoint, stamp? }`: the logged entry, its inclusion
  proof, and a checkpoint with the log's signature and enough witness co-signatures. `stamp`
  (since 0.5.3) is FreeTSA's RFC 3161 time stamp of that checkpoint, `{ v: 1, statement, tsa }`
  ([`TIME-STAMPS.md`](TIME-STAMPS.md)); the log host also serves every stamp at
  `stamps/<size>.json`, each covering the one before.

The loader checks a receipt **offline**, at install and at every launch: a checkpoint from one of
the pinned logs (`loader/log-trust.mjs`, matched by the checkpoint's origin line), signed by that
log's key and co-signed by at least `quorum` of its pinned witnesses; the entry signed by this package's publisher key, for this app, this version and this
exact manifest; and the inclusion proof against the checkpoint's root. **Soft mode:** the result
is shown on the install screen ("In the public log" or "Not in the public log (reason)"); a
missing or bad receipt doesn't block the install yet. If the receipt carries a stamp, the loader
checks it against the pinned FreeTSA root and shows "Existed by <time>, by an outside clock". A
stamp it can't check is shown as such and doesn't undo the receipt; a stamp that checks but is
more than 5 minutes older than the entry's `loggedAt` means the log's clock lied, and the receipt
counts as bad. Key history, revocation and the waiting
period ([`M4.md`](M4.md) sections 4–5) are not checked by the loader yet.

**The public log** (since 0.4.11): origin `pwx.altru.dev/log`, served at
<https://pwx.altru.dev/log/> (CORS open, so any site or monitor can read it). Its witness,
`witness-1.altru.dev`, is run by ALTRU on a different machine from the log's web host; quorum 1
until independent witnesses join (`spike/log/public-witnesses.json`). Witnesses speak
[tlog-witness](https://c2sp.org/tlog-witness) (`POST /add-checkpoint`), and PWX's witness also
reads the new entries from the public tiles and refuses entries dated backwards, before its last
co-signature, or ahead of its clock.

### 4.2 Publisher key history (M4 section 4, release 0.5.6)

A publisher is a key history in the public log, named by the key that began it. Key events:
`create` (the author key and a commitment to an offline recovery key), `rotate` (an active key
trusts a new one, 7 days after it's logged, and can retire itself) and `recover` (the recovery key
cuts every key off from a stated time, cancels pending rotations and trusts a new key at once).
`pwx-log key create|rotate|recover` writes them.

The release status list (4.0) carries every key event with its inclusion proof, so the loader
checks key histories offline, from the whole list (`lib/pwx-keys.mjs`). At install and at every
launch:

- A release signed by the author key, with no key history in the log: accepted, as before 0.5.6.
- Signed by a key the history doesn't trust at the time the release was logged (from its
  receipt; an unlogged release counts as signed now): **refused**. That includes a new key still
  inside its 7-day wait, and any key a forged or foreign history names.
- Signed by a key the recovery key cut off, and logged after the cut-off: **refused**, at
  install and at every launch. The app's data stays on the device.
- Signed by a key retired by an ordinary rotation, logged after it retired: **refused** too, so a
  retired key that's stolen later can't publish (separate-session review, 2026-12-02).
- The release's logged time counts only if its receipt comes from the same log as the key
  history, and the receipt's entry must name the manifest's author. Otherwise it's treated as
  unlogged.
- Install always uses a key history checked within the last day (it refreshes first if not),
  and a running app is stopped as soon as a background refresh shows its key was cut off.

**Limit:** Standard apps' app origins still pin the exact publisher key, so the loader refuses a
Standard app update signed by a rotated key, and the installed version stays.

## 5. Loader

The loader installs, keeps and launches apps.

- **Library:** installed packages are kept on the device in IndexedDB. The loader's service worker
  keeps the loader on the device, so installed apps open with no network. The loader makes no calls home.
- **Loader integrity (hosted tier):** the loader is a release signed with the PWX release key
  (`/loader-release.json`). Its service worker pins only that public key, verifies every loader
  file against the release when it installs, and re-checks each file every time it serves it;
  a file that doesn't match is replaced from the host only with a matching copy, or the loader
  refuses to start. Updates happen only when the user clicks *Check for loader update*: a higher
  version, correctly signed, every file verified, then switched in one step. Older versions and
  same-version swaps are refused. If the browser brings a new `sw.js` that no signed release
  matches, the loader warns that the host may be compromised. (A host can still replace `sw.js`;
  only the Verified tier removes that risk.)
- **Install consent:** before every install or update, the loader shows the app's name, version,
  capabilities and a short **publisher fingerprint**. Nothing installs without a click.
- **Sideloading:** a `.pwx` file from disk installs through the same verification and consent.
- **App links ("Keep this app"):** `<loader>/#app=<package>` carries a whole signed package,
  base64url, after the `#`, which browsers never send to a server (`lib/pwx-link.mjs`; up to
  1,000,000 characters). The loader contacts nobody, and its CSP is unchanged. The package goes
  through the same checks as any install. The consent screen says which website sent the user,
  from the browser's referrer: a site can hide itself, but can't name another. The Install button
  works only for a real click, after the page has been in view for a second. If that version is
  already installed the link opens it and writes nothing. The link leaves the address once the
  user decides. On iPhone, a home-screen copy of an app installed this way can't fetch it again by
  itself, because each home-screen app has its own storage.
- **Home screen (hosted tier):** each installed app has its own home address, `/app/<id>/`. The
  loader's service worker gives that page the app's own install manifest (`id`, `scope` and
  `start_url` under `/app/<id>/`), name and icons, made on the device from the library. Once an
  app is running, however it was opened, the page moves to that address, so "Add to Home Screen"
  or "Install" saves the app, never the PWX page or library. There the app fills the page: in a
  browser tab with a thin strip (the app's name, a link back to PWX, what it can do, install),
  from the home screen with nothing else. The library installs separately, scoped to `/library/`.
  pwx-local doesn't do this yet; it links to the app's home address instead.
- **Bootstrap:** the loader frames the app origin's `/__pwx/bootstrap.html` and hands it a
  `MessageChannel` port and the signed package. The app origin doesn't trust the loader: the
  bootstrap verifies the signature and every file itself, computes the CSP itself, and keeps the
  origin's own pin (app id, publisher key, version, manifest hash). It refuses raw files, another
  publisher, an older version, a same-version swap and any other app's package. It writes the
  verified files into the `pwx-verified` cache and does nothing when opened as a tab.
- **Lockdown:** if the browser accepts a loader `sw.js` that no signed release matches, the
  running loader page locks: it opens, installs, updates and removes nothing, and tells the user
  not to reopen the loader.
- **Test switches** (`dev`, `mode`, `guard`, `unsafe`) work only when the server ships a test
  config (`TEST=true` under `PWX_TEST=1`). Production and pwx-local ship `TEST=false`.

### App origins

Each app runs on its own origin, so apps can't read each other's data.

| Mode | Origin | Assigned by |
| --- | --- | --- |
| Hosted | spike: `http://127.0.0.1:8110`–`8129`, standing in for per-app subdomains | the loader: FNV-1a(id) mod 20, linear probing; kept in the library record and across updates |
| Local (pwx-local) | `http://127.0.0.1:<port>`, one port per app (up to 256) | pwx-local, through `POST /__pwx/origin` (same-origin only) |

**Remove** asks on the app's own origin: the loader shows the origin's bootstrap frame, and the
bootstrap asks "Erase <app> and all its data from this device?". Only the user's click there
erases anything (every IndexedDB database, every cache, `localStorage`); the loader can't answer
for them. Then the loader deletes the library record. If the user keeps the app or the wipe
fails, the app stays installed, so an origin is never reused with data in it.

## 6. Runtimes

### 6.1 Standard

The app's HTML runs in an iframe on its app origin, with `sandbox="allow-scripts allow-same-origin"`
(no popups, no top-level navigation, no forms, no downloads) and the CSP from section 3. Runtime
files on the app origin are served only if they match hashes pinned at build time; a mismatch
returns 503.

### 6.2 Strict

App code never runs in a document.

- **Opaque-origin worker.** The loader-owned renderer (`app-origin/renderer.js`) reads the verified
  entry from `pwx-verified` and starts it as `new Worker(data:…)`, with the `PwxUI` prelude ahead
  of it. The worker's origin is `null`, so it can't use IndexedDB or the runtime caches. In WebKit
  it gets an isolated, empty CacheStorage. It has no `fetch` (CSP), no WebRTC and no DOM.
  Strict CSP: `default-src 'none'; script-src 'self'; worker-src data:; img-src blob:`.
- **UI through an allowlist.** The app sends UI operations (`create`, `attr`, `prop`, `text`,
  `append`, `remove`, `focus`, `listen`). The renderer applies only allowlisted tags, attributes,
  properties and events (`click`, `input`, `change`, `keydown`). Everything else is rejected and
  recorded.
- **The app's API** is `self.PwxUI`: `el`, `text`, `attr`, `prop`, `append`, `remove`, `focus`
  and `mount`, plus `store` when the manifest declares storage (6.3).

### 6.3 Storage capability

```js
await PwxUI.store.put("note-1", { title: "Hello" });
await PwxUI.store.get("note-1");
await PwxUI.store.all();
await PwxUI.store.del("note-1");
```

The worker sends `{t:"store", rid, op, key, value}` with `op` = `get` | `put` | `delete` | `all`.
The renderer serves it from IndexedDB `pwx-app-store` / `kv` on the app's own origin and replies
`{t:"store-result", rid, ok, value | error}`. Keys are strings of 1–256 characters. Values are
anything structured clone accepts.

**Granted only when declared.** An app gets the store only if its manifest has
`"storage": { "local": true }`. The bootstrap records this in the origin's pin (`grants.storage`)
from the manifest it has just verified, at every install and launch. The renderer reads the pin,
adds `PwxUI.store` to the app's API only when it's granted, and refuses every store request
otherwise, including ones the app sends by hand. Without the grant, `pwx-app-store` isn't even
opened. The loader and the app can't change the grant: only the bootstrap writes the pin.

`storage` accepts only the boolean keys `local` and `persistent`, and `persistent` needs `local`.
**Not implemented:** `persistent` (asking the browser not to evict the data), and gating storage
for Standard apps, which can use their own origin's IndexedDB directly.

## 7. Verified tier: pwx-local

`local/pwx-local.mjs` is a loopback-only daemon (default `127.0.0.1:7100`) that serves the loader
and per-app origins from the user's own machine.

- **Signed release self-check:** it refuses to start unless every file it serves matches a release
  signed by the pinned release key (`local/release.json`, `local/release.pub`, made with
  `tools/make-release.mjs`).
- **No network requests** of its own.
- `Host` check (421) against DNS rebinding. Origin allocation is POST plus same-origin, so a
  website can't make it allocate origins. Framed-only paths require `Sec-Fetch-Dest: iframe`.
- Environment: `PWX_HOME` (default `~/.pwx`), `PWX_PORT` (default 7100), `PWX_BUNDLE`.

## 8. Threat model

| Threat | Defence | Status |
| --- | --- | --- |
| A tampered or re-signed package | Ed25519 over the canonical manifest, file hashes, publisher pinned per id, checked at every launch | blocked (offline tamper tests) |
| A rollback to an older or swapped version | version must increase; same-version swap rejected | blocked |
| An app leaks data to an undeclared host | CSP `connect-src`, no frames, forms or navigation; sandboxed iframe | blocked, except WebRTC in unhardened browsers and link preconnect in WebKit (AUDIT leak matrix) |
| An app reaches the LAN, localhost or cloud metadata | private and local hosts rejected in the manifest | blocked |
| An app escapes its sandbox (top-level open, self-navigation) | sandbox flags; framed-only pages return 403 | blocked |
| **Another app reads this app's data** | opaque-origin worker + per-app origins + storage capability; Remove wipes the origin | blocked (C3, L3) |
| An app poisons the runtime or its own verified code | runtime pinned by hash; Strict app has no cache access | blocked |
| A website hijacks the bootstrap | framed-only, `MessageChannel` handshake, `frame-ancestors` | blocked |
| A website drives pwx-local (CSRF, DNS rebinding) | POST + same-origin, `Host` check | blocked |
| A link turns protections off | test switches exist only in test builds | blocked |
| Oversized or malicious JSON | strict parser with depth and size limits | blocked |
| A modified pwx-local install | signed release self-check | blocked |
| A changed or partial hosted loader (cache or host) | signed release, every file checked on every serve | blocked (AUDIT M6) |
| A rolled-back or swapped loader update | version must increase; same-version swap refused; updates only on click | blocked (AUDIT M6) |
| A compromised host replaces the loader's `sw.js` | the running page locks down; app origins verify packages themselves and pin id, publisher and version | **reduced, not closed**: the replaced loader can't install forged or older app code, but can request a wipe; use pwx-local |
| A replaced loader asks an app origin to erase its data | the app origin asks the user itself, in a frame the loader can't click | blocked without the user's click (AUDIT) |
| A release that isn't in the public log | log receipt checked offline at install and launch | **shown, not refused** (M4 soft mode, 0.4.10) |
| A log that shows different people different histories | witnesses co-sign only checkpoints that extend what they saw; loaders need a quorum | blocked in tests; the spike's witnesses aren't independent yet |
| A compromised host replaces an app origin's `sw.js` | none in the hosted tier; PWX Guard extension spike covers the loader's worker only | **open (browser limit)**: needs a check outside the host (pwx-local, an extension, or signed bundles) |

## 9. Not implemented yet

- The capabilities marked **not implemented** in section 3.
- Per-app subdomains for hosted mode (the spike uses 20 ports).
- Moving notes from the old `pwx-notes` database.
- Other spec features tracked as audit finding M4: required mode for receipts, independent
  witnesses, monitors, key rotation for Standard apps (release withdrawal and revocation are in,
  0.4.12; key history in the loader, 0.5.6).
