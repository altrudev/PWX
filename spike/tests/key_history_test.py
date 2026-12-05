#!/usr/bin/env python3
"""Publisher key history in the loader (M4 section 4, release 0.5.6). Notes 1.0.0 is signed by the
dev key; notes-k2 (1.2.0) by a rotated key and notes-thief (1.3.0) by a key that was never in the
history, both naming the dev key's history as their author. Key events reach the loader in the
release status list (tests/make_status.mjs writes it; ":<days>" dates an entry in the past).
Requires the servers (PWX_TEST=1).
Usage: .venv/bin/python tests/key_history_test.py --browser chromium|firefox|webkit"""
import argparse, subprocess, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
from pwx_vault import unlock

ROOT = Path(__file__).resolve().parents[1]
LOADER = "http://127.0.0.1:8100"
STATUS = "/tmp/pwx-test-status.json"
SETTLED = "() => window.__pwx && ['running', 'rejected', 'key-refused', 'library'].includes(window.__pwx.phase)"

def publish(steps, hide=None):
    env = {**__import__("os").environ, **({"STATUS_HIDE": str(hide)} if hide is not None else {})}
    subprocess.run(["node", "tests/make_status.mjs", STATUS, steps], cwd=ROOT, check=True, capture_output=True, env=env)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browser", default="chromium"); a = ap.parse_args()
    checks = []
    def check(name, ok, note=""):
        checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{('  ' + str(note)) if note else ''}", flush=True)
    with sync_playwright() as p:
        b = getattr(p, a.browser).launch(); version = b.version

        def fresh(steps):
            publish(steps)
            ctx = b.new_context(); page = ctx.new_page()
            page.goto(f"{LOADER}/?pkg=notes&check=now"); page.wait_for_function(SETTLED, timeout=30000)
            return ctx, page
        def go(page, url):
            page.goto(url); page.wait_for_function(SETTLED, timeout=30000)
            return page.evaluate("() => ({ phase: window.__pwx.phase, error: window.__pwx.error, key: window.__pwx.keyCheck, status: document.querySelector('#status').textContent })")
        installed = lambda page: page.evaluate("""() => new Promise((ok) => { const r = indexedDB.open('pwx-loader');
          r.onsuccess = () => { const q = r.result.transaction('packages').objectStore('packages').get('org.example.notes'); q.onsuccess = () => ok(q.result && [q.result.version, q.result.author]); }; })""")

        # 1. A history that doesn't include the new key.
        ctx, page = fresh("create:-12")
        check("Notes 1.0.0 (signed by the author key itself) installs with a key history present", page.evaluate("() => window.__pwx.phase") == "running")
        st = go(page, f"{LOADER}/?pkg=notes-k2&check=now")
        check("a release signed by a key outside the history is refused", st["phase"] == "rejected" and "isn't in this publisher's key history" in st["status"], st["status"][:120])
        check("...and 1.0.0 stays installed", installed(page)[0] == "1.0.0")
        st = go(page, f"{LOADER}/?pkg=notes-thief&check=now")
        check("a thief's key naming the same author is refused", st["phase"] == "rejected" and "isn't in this publisher's key history" in st["status"], st["status"][:120])
        ctx.close()

        # 2. A rotation still inside its 7-day wait: the new key isn't trusted yet.
        ctx, page = fresh("create:-12,rotate:-2")
        st = go(page, f"{LOADER}/?pkg=notes-k2&check=now")
        check("a key rotated in 2 days ago is refused (7-day wait)", st["phase"] == "rejected" and "7-day wait" in st["status"], st["status"][:140])
        ctx.close()

        # 3. A rotation logged 10 days ago: the new key publishes the update.
        ctx, page = fresh("create:-12,rotate:-10")
        st = go(page, f"{LOADER}/?pkg=notes-k2&check=now")
        if st["phase"] == "running": unlock(page)
        check("after the wait, the rotated key's release installs and runs", st["phase"] == "running" and installed(page)[0] == "1.2.0" and st["key"] == "ok", st)

        # 4. The publisher reports the rotated key stolen: its releases since the theft stop.
        publish("create:-12,rotate:-10,recover")
        st = go(page, f"{LOADER}/?open=org.example.notes&check=now")
        check("after a recovery, a release by the stolen key won't start", st["phase"] == "key-refused" and "stolen" in st["status"] and "data is still on this device" in st["status"], st["status"][:160])
        # 4b. A host that leaves the recovery out of a longer list: the list is refused, and the
        #     device keeps what it knew.
        publish("create:-12,rotate:-10,recover,rotate", hide=2)
        st = go(page, f"{LOADER}/?open=org.example.notes&check=now")
        refresh = page.evaluate("() => window.__pwx.statusRefresh")
        check("a list with an entry left out is refused, and the recovery still holds", st["phase"] == "key-refused" and "isn't the log the witnesses signed" in (refresh or "")
              or (st["phase"] == "key-refused" and "doesn't hold exactly" in (refresh or "")), refresh)
        ctx.close()

        # 5. A forged history (a create signed by another key) gives a thief nothing.
        ctx, page = fresh("fakecreate:-12,rotate:-10")
        st = go(page, f"{LOADER}/?pkg=notes-k2&check=now")
        check("a forged key history is ignored", st["phase"] == "rejected" and "never published with" in st["status"], st["status"][:120])
        ctx.close()
        b.close()
    print(f"{a.browser} {version} key history: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
