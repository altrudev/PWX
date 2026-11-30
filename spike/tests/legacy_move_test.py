#!/usr/bin/env python3
"""Quarantine Part 3: a phone on 0.4.x kept Notes' data on Notes' own app origin. After the loader
update, Notes runs sealed and keeps its data encrypted in the loader. The first time it's
unlocked, the app origin offers to hand its data over. Only a click in that origin's own frame
releases it, and the origin then erases its copy. "Not now" keeps everything where it is and asks
again next time.
Usage: git worktree add /tmp/pwx-0412 <0.4.x commit> && (cd /tmp/pwx-0412/spike && node tools/build-packages.mjs)
       .venv/bin/python tests/legacy_move_test.py /tmp/pwx-0412/spike . chromium
Chromium only: it stands in for a day passing by clearing the HTTP cache through CDP."""
import os, shutil, subprocess, sys, tempfile, time
from playwright.sync_api import sync_playwright, expect
from pwx_vault import unlock, RAW

OLD, NEW, BROWSER = sys.argv[1], sys.argv[2], sys.argv[3]
WANT = open(os.path.join(NEW, "VERSION")).read().strip()
L = "http://127.0.0.1:8100"
NOTE = "Kept on the app origin"

def server(root):
    p = subprocess.Popen(["node", "server/serve.mjs"], cwd=root, env={**os.environ, "PWX_TEST": "1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.2); return p

def status(pg):
    return pg.evaluate("() => new Promise((ok) => { const c = new MessageChannel(); c.port1.onmessage = (m) => ok(m.data); navigator.serviceWorker.controller.postMessage({ type: 'status' }, [c.port2]); setTimeout(() => ok(null), 3000); })")

checks = []
def check(name, ok, note=""):
    checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{('  ' + str(note)) if note else ''}", flush=True)

prof = tempfile.mkdtemp()
with sync_playwright() as p:
    bt = getattr(p, BROWSER)
    # 1. The old loader: Notes on its own app origin, with a note.
    s = server(OLD)
    ctx = bt.launch_persistent_context(prof, viewport={"width": 900, "height": 900})
    pg = ctx.new_page(); app = pg.frame_locator("iframe.app")
    pg.goto(L + "/?pkg=notes")
    pg.wait_for_function("() => window.__pwx && window.__pwx.phase === 'running'", timeout=30000)
    origin = pg.evaluate("() => window.__pwx.appOrigin")
    app.get_by_role("button", name="New note").click(); app.get_by_label("Title", exact=True).fill(NOTE)
    app.get_by_text("Saved on this device").wait_for(timeout=10000)
    check("0.4.x: Notes keeps its data on its own app origin", origin.startswith("http://127.0.0.1:81"), origin)
    ctx.close(); s.terminate(); s.wait()

    # 2. The new loader: update the way a phone does.
    s = server(NEW)
    ctx = bt.launch_persistent_context(prof, viewport={"width": 900, "height": 900})
    pg = ctx.new_page(); app = pg.frame_locator("iframe.app")
    pg.goto(L + "/"); pg.wait_for_function("() => window.__pwx && window.__pwx.phase === 'library'", timeout=20000)
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            w = status(pg)
            if w and w.get("kernel") == 1 and w.get("version") == WANT: break
            if pg.locator("#update-apply").is_visible(): pg.click("#update-apply")
            elif not pg.locator("#update-msg").inner_text(): pg.click("#update-check")
        except Exception: pass
        time.sleep(1)
    check("updated to the loader kernel", w and w.get("version") == WANT, (w, pg.locator("#update-msg").inner_text()))

    # 3. Notes opens sealed. Its old origin still runs the older bootstrap (browsers keep an
    #    origin's worker script for up to a day), so the move waits, and the page says so.
    pg.goto(L + "/?open=org.example.notes")
    pg.wait_for_function("() => window.__pwx && window.__pwx.phase === 'running'", timeout=30000)
    unlock(pg)
    pg.wait_for_function("() => window.__pwx.moveError", timeout=60000)
    check("an origin not yet updated: the page says the data is still there", pg.locator("#move-note").is_visible()
          and "Nothing is lost" in pg.locator("#move-note").inner_text(), pg.evaluate("() => window.__pwx.moveError"))
    # A day later the browser fetches the origin's worker again. Clearing the HTTP cache stands in
    # for that day (Chromium only, through CDP).
    ctx.new_cdp_session(pg).send("Network.clearBrowserCache")
    pg.goto(L + "/?open=org.example.notes")
    pg.wait_for_function("() => window.__pwx && window.__pwx.phase === 'running'", timeout=30000)
    check("Notes now runs sealed", pg.evaluate("() => window.__pwx.appOrigin") == "sealed")
    unlock(pg)
    try: pg.wait_for_function("() => window.__pwx.vault === 'move-asking'", timeout=45000)
    except Exception: print("state:", pg.evaluate("() => ({ vault: window.__pwx.vault, moveError: window.__pwx.moveError, moved: window.__pwx.moved, tries: window.__pwx.moveTries, frames: document.querySelectorAll('iframe').length })"), pg.evaluate("() => new Promise((ok) => { const r = indexedDB.open('pwx-loader'); r.onsuccess = () => { const q = r.result.transaction('packages').objectStore('packages').get('org.example.notes'); q.onsuccess = () => ok({ origin: q.result.origin, moved: q.result.dataMoved, runtime: q.result.runtime }); }; })")); raise
    box = pg.frame_locator("iframe.bootstrap.confirm")
    expect(box.get_by_role("button", name="Move it")).to_be_enabled(timeout=10000)
    check("the old origin asks, in its own frame", "Move the data for Notes" in box.locator(".pwx-confirm-title").inner_text())
    box.get_by_role("button", name="Not now").click()
    pg.wait_for_function("() => window.__pwx.moveError", timeout=15000)
    expect(app.get_by_text("No notes yet")).to_be_visible(timeout=10000)
    check("'Not now' moves nothing", NOTE not in pg.evaluate(RAW) and pg.evaluate("() => window.__pwx.moved") is None)

    # 4. Next time: Move it.
    pg.reload(); pg.wait_for_function("() => window.__pwx && window.__pwx.phase === 'running'", timeout=30000)
    unlock(pg)
    pg.wait_for_function("() => window.__pwx.vault === 'move-asking'", timeout=45000)
    box = pg.frame_locator("iframe.bootstrap.confirm")
    expect(box.get_by_role("button", name="Move it")).to_be_enabled(timeout=10000)
    box.get_by_role("button", name="Move it").click()
    pg.wait_for_function("() => window.__pwx.moved === 1", timeout=20000)
    expect(app.get_by_role("button", name=NOTE)).to_be_visible(timeout=10000)
    check("the note moved in and the app shows it", True)
    check("...encrypted (no plaintext in the loader's store)", NOTE not in pg.evaluate(RAW))

    # 5. The old origin erased its copy, and isn't asked again.
    probe = ctx.new_page(); probe.goto(origin + "/__pwx/bootstrap.html")
    left = probe.evaluate("""async () => !(await indexedDB.databases()).some((d) => d.name === 'pwx-app-store') ? 0 : new Promise((ok) => { const r = indexedDB.open('pwx-app-store'); r.onupgradeneeded = () => {};
      r.onsuccess = () => { const d = r.result; if (!d.objectStoreNames.contains('kv')) { d.close(); return ok(0); }
        const q = d.transaction('kv').objectStore('kv').count(); q.onsuccess = () => { d.close(); ok(q.result); }; }; r.onerror = () => ok(-1); })""")
    probe.close()
    check("the old origin's copy is erased", left == 0, left)
    # A replaced loader (simulated by script on the loader page) asks the origin to export and
    # then to erase, with nobody clicking: nothing to export, so nothing may be erased.
    hostile = pg.evaluate("""(app) => new Promise((ok) => {
      const f = Object.assign(document.createElement('iframe'), { src: app + '/__pwx/bootstrap.html' }); document.body.append(f);
      const got = [];
      addEventListener('message', (e) => {
        if (e.origin !== app || e.data?.type !== 'bootstrap-ready') return;
        const ch = new MessageChannel(); ch.port1.onmessage = (m) => got.push(m.data.type + (m.data.error ? ':' + m.data.error : ''));
        f.contentWindow.postMessage({ type: 'connect' }, app, [ch.port2]);
        ch.port1.postMessage({ type: 'export', id: 'org.example.notes' });
        setTimeout(() => ch.port1.postMessage({ type: 'moved' }), 1500);
        setTimeout(() => { f.remove(); ok(got); }, 8000);
      });
    })""", origin)
    check("a replaced loader can't make the origin erase anything without a click", "wiped" not in hostile and "exported" in hostile, hostile)
    # ...and can't stack two requests so that one click approves both: the second is refused.
    stacked = pg.evaluate("""(app) => new Promise((ok) => {
      const f = Object.assign(document.createElement('iframe'), { src: app + '/__pwx/bootstrap.html' }); document.body.append(f);
      const got = [];
      addEventListener('message', (e) => {
        if (e.origin !== app || e.data?.type !== 'bootstrap-ready') return;
        const ch = new MessageChannel(); ch.port1.onmessage = (m) => got.push(m.data.type + (m.data.error ? ':' + m.data.error : ''));
        f.contentWindow.postMessage({ type: 'connect' }, app, [ch.port2]);
        ch.port1.postMessage({ type: 'wipe' });
        setTimeout(() => ch.port1.postMessage({ type: 'wipe' }), 500);
        setTimeout(() => { f.remove(); ok(got); }, 3000);
      });
    })""", origin)
    check("one confirmation box at a time; a second request is refused", stacked == ["wipe-failed:another confirmation is already open"], stacked)
    pg.reload(); pg.wait_for_function("() => window.__pwx && window.__pwx.phase === 'running'", timeout=30000)
    unlock(pg); time.sleep(2)
    expect(app.get_by_role("button", name=NOTE)).to_be_visible(timeout=10000)
    check("next launch: no second offer", pg.locator("iframe.bootstrap.confirm").count() == 0 and pg.evaluate("() => window.__pwx.vault") == "unlocked")
    ctx.close(); s.terminate()
shutil.rmtree(prof, ignore_errors=True)
print(f"{BROWSER} legacy move: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
sys.exit(0 if all(checks) else 1)
