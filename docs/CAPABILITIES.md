# Capability manifest: roadmap

**Status: proposal, 2026-12-02. Phase 1 is built (release 0.5.5, approved 2026-12-02); phases 2–6 are not.** Each phase lists the check it
has to pass in Chromium, Firefox and WebKit before it's relied on. It builds on SPEC.md sections
3 and 6.3, M4.md and QUARANTINE.md.

## The idea in one paragraph

A PWX app can do only what its signed manifest asks for, and only after the user says yes. Nothing
is ambient: no network, storage, files or devices unless they're declared, signed, shown and
granted. PWX already works this way in part. This roadmap makes it complete and visible, and
adds what's missing: grants the user can see and take back, updates that can't quietly ask for
more, and a safe place to run AI agents, where every tool the agent can use is a capability the
user granted.

This is the object-capability model (E, Spritely Goblins, Starlark-style hermetic runtimes)
applied to signed app packages. What PWX adds is the signature and the public log: you know
**who** asked for each capability, and anyone can see when a publisher starts asking for more.

## What exists today (0.5.3)

- The manifest's `capabilities` are covered by the publisher's signature. An unknown key rejects
  the manifest.
- `network`, `camera`, `microphone` and `location` compile into fixed CSP and
  Permissions-Policy headers.
- Strict apps get `PwxUI.store` only when `storage.local` is declared. The grant is written by the
  bootstrap from the verified manifest; the app can't change it.
- The install and update screens list what the app can do.

## Gaps

1. **Updates don't flag what's new.** The update screen lists every capability again, so a new
   `network.connect` host is easy to miss among the old ones.
2. **All or nothing.** The user accepts the whole list or doesn't install. An app can't say
   "camera is optional".
3. **Grants last forever** and there's no screen to see or take one back.
4. **Half the list is "validated only"**: `notifications`, `files`, `clipboard`, `sync` and
   `storage.persistent` are declared but not enforced or not built.
5. **Standard apps can't be fully confined.** No browser blocks WebRTC and preconnect for pages
   (AUDIT.md), so their network list is best effort. Strict apps don't have this gap.
6. **No safe place for AI agents.** An agent with a shell or a normal web page can reach far more
   than the task needs.
7. **The log doesn't watch capabilities.** A publisher widening its apps' capabilities isn't
   called out to anyone.

## Phases

Ordered by value for the effort. Each phase is useful alone.

### Phase 1: updates show what changed

**Built in 0.5.5** (`lib/pwx-capdiff.mjs`, `tests/update_consent_test.py`; PR #50).

The update screen shows the difference first, in plain words:

> **Notes 1.3 wants new access:**
> Can send data to `sync.example.com` (new)
>
> Everything else is the same as 1.2.

- Fewer capabilities, or the same: update as today.
- More: the user must approve the new lines. Declining keeps the installed version.
- The comparison is between the installed, verified manifest and the new one, never between
  anything the host says.

**Check:** a test package pair (1.0 with no network, 1.1 with one host). The loader shows only the
new line, and declining leaves 1.0 installed and running. Unit tests for the diff (added, removed,
widened `webrtc`, `storage.local` to `persistent`).

### Phase 2: required and optional capabilities

```json
"capabilities": {
  "storage": { "local": true },
  "optional": {
    "camera": { "why": "Scan a receipt into a note" },
    "network": { "connect": ["https://sync.example.com"], "why": "Sync between your devices" }
  }
}
```

- Required capabilities are accepted with the install, as today.
- Optional ones are off at install. The app asks for one when it's needed; the user sees the
  publisher's `why` (plain text, length-limited, never HTML) and says yes or no.
- The app has to keep working when an optional capability is refused. The broker (phase 4)
  returns a clear "not granted" answer, never a hang.
- Headers can't change while a page is open, so a newly granted header-based capability takes
  effect on the next launch. Strict apps' broker capabilities can take effect at once.

**Check:** a test app with optional camera: refused, it still runs; granted, the camera works
after relaunch. Manifest validation rejects an optional key that's also required, and a `why`
over the limit.

### Phase 3: grants on the record, and taking them back

Every grant is kept on the device as a small record:

```json
{ "app": "org.example.notes", "cap": "network.connect", "value": "https://sync.example.com",
  "manifest": "sha256-…", "granted": "2026-12-02T15:00:00Z", "until": "always" }
```

- **App facts** gets a "What this app can do" list with a switch on each optional grant.
  Turning one off takes effect at the next launch (headers) or at once (broker).
- **Expiry** for sensitive capabilities: "this time only", "for 30 days" or "always".
  Camera, microphone and location default to "this time only".
- Grants are written only by the bootstrap or loader from a verified manifest plus the user's
  click, as `grants.storage` is today. The app can't write them.
- Removing an app removes its grants.

**Check:** grant, relaunch, revoke, relaunch: the capability is gone in all three engines. An app
that sends a capability request by hand after revocation is refused and the refusal is recorded.
Audit exploit: an app tries to write its own grant record.

### Phase 4: one broker for every capability (Strict apps)

Strict apps already reach storage only through messages to the renderer (SPEC.md 6.3). Every
other capability works the same way:

```js
const cam = await PwxUI.cap("camera");          // { granted: false } or a handle
const file = await PwxUI.cap("files").open();    // the user picks; the app gets that file only
await PwxUI.cap("clipboard").write("text");
await PwxUI.cap("notifications").show("Saved");
```

- One request format, one place that checks grants, one log of refusals.
- **Files:** the user picks, the app gets that file only (no folder browsing unless granted).
- **Clipboard:** write on a user gesture; read only when granted and only on a gesture.
- **Notifications:** shown by the loader with the app's name, so an app can't pretend to be
  another.
- This closes gap 4 for Strict apps. Standard apps keep the header-based list.

**Check:** each capability has a test for granted, refused, revoked and "request sent by hand
without the grant", in every engine. The audit gets one exploit per capability.

### Phase 5: agent profile (AI agents as Strict apps)

A Strict PWX worker is already a hermetic sandbox: no fetch, no DOM, no storage, no WebRTC,
nothing ambient. That makes it a safe place to run an AI agent or code an agent writes. Its only
reach into the world is the tools it was granted.

```json
"runtime": "strict",
"agent": {
  "tools": {
    "notes.read":   { "act": false },
    "notes.write":  { "act": true },
    "network.post": { "act": true, "connect": ["https://api.example.com"] }
  },
  "budget": { "seconds": 120, "toolCalls": 200 }
}
```

- **Tools are capabilities.** Each one is declared, signed, shown and granted like any other.
- **Acting tools** (`act: true`: write, send, delete, pay) ask the user before each use, or once
  per session if the user chooses. Reading tools run without asking.
- **Budgets:** the renderer stops the worker (`terminate()`) after the time limit or tool-call
  limit. Browsers can't cap a worker's memory; that's stated plainly, and `pwx-local` can.
- **A record of every tool call** (tool, arguments' size, result, time), kept on the device and
  shown in App facts. The agent can't edit it.
- **No shell.** An agent package can't ask for one. Tools are named, typed operations with their
  own checks.

**Check:** a test agent that tries, in order: fetch directly, open IndexedDB, call an ungranted
tool, call an acting tool without approval, run past its budget. All five are blocked and
recorded, in every engine.

#### Agent REPL: code the agent writes as it works

Instead of a shell, an agent can write a short piece of JavaScript, run it, read the result and
go again. That is cheaper than starting a container per task, and each step is something a
person can read. It's the same idea as capability-secure scripting (Starlark, E): code reaches
only what it is handed.

```json
"agent": {
  "repl": { "seconds": 10, "toolCalls": 50, "outputBytes": 65536 },
  "tools": { … }
}
```

- **A fresh sealed worker per snippet.** Each run starts in a new `data:` worker inside the
  agent's sealed frame and is terminated afterwards, so one snippet can't leave state, timers or
  listeners for the next. What carries over, the agent passes on itself in the next snippet.
- **Only the agent's granted tools.** A snippet calls the same tools as the agent, through the
  same broker (phase 4), with the same approvals for acting tools. It can't widen them, and
  there's no `eval` of anything outside the worker.
- **Limits per run** as well as per session: time, tool calls and output size. A run that
  passes a limit is stopped and reported as such. Browsers can't cap a worker's memory; stated
  plainly, and `pwx-local` can.
- **Every snippet's code goes into the record,** beside its tool calls and result, so anyone can
  see what the agent ran and why something happened.
- **Snippets aren't signed.** Code written at runtime isn't covered by the package signature or
  the public log. What is signed is the agent package and its tool grants: they bound everything
  a snippet can do. App facts say so in plain words.
- Needs `repl` declared in the signed manifest and granted by the user like any capability;
  an agent without it can only call tools one by one.

**Check:** a snippet that, in order: calls `fetch`, opens IndexedDB, reaches the parent page,
calls an ungranted tool, calls an acting tool without approval, loops forever, and leaves a
timer for the next run. All seven are blocked or stopped and recorded, and the next snippet
starts clean, in every engine.

### Phase 6: capabilities in the public log

Manifests are already logged (M4). Monitors, including the PWX Signer's alerts, also watch
capabilities:

- Alert the publisher when a release widens capabilities. A stolen key used to add a data
  exfiltration host shows up in the log and on the publisher's own devices.
- A public "what does this app ask for, over time" view per app id.
- Later, update policies (M4) can require two-device approval for any release that widens
  capabilities.

**Check:** log a release that adds a host; the monitor reports it and the Signer spike shows the
alert.

### Later: handing a capability to another app

App A passes app B a narrower piece of what it has (one file, read-only, for one hour). This is
attenuation in the object-capability sense. It needs its own design, after phases 1–4.

## Honest limits

- **People can still grant too much.** Plain words, optional-by-default and expiry make that less
  likely, not impossible.
- **Standard apps' network list is best effort** until browsers block WebRTC and preconnect for
  pages. Strict and `pwx-local` don't have this gap.
- **No memory limit for workers** in browsers. Only `pwx-local` can enforce one.
- **A compromised host** in the hosted tier is still covered by QUARANTINE.md and AUDIT.md, not
  by this. Capabilities limit what a genuine app can do; they don't replace verifying the app.

## Order and decisions needed

Proposed order: **1 → 2 → 3 → 4 → 5 → 6**. Phases 1 and 3 are the cheapest and close the
most-visible gaps; phase 5 depends on 4.

Altru to decide:

1. ~~Approve phase 1~~: approved and built (0.5.5).
2. The manifest shape for optional capabilities (phase 2): `optional` inside `capabilities` as
   above, or a separate top-level field.
3. Default expiry for camera, microphone and location: "this time only" (proposed) or "always".
4. Whether the agent profile (phase 5), and its REPL, is part of PWX v0 or a later version.
