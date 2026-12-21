#!/usr/bin/env python3
"""Post-quantum packages in the loader (PQX-03 slice 3c). Packages from tools/build-packages.mjs:
notes-pq (Strict) and hello-pq (Standard) from a new pwx1: publisher, each carrying its genesis key
event; notes-pq-stripped (ML-DSA-65 signature removed); hello (v0) and hello-up (v1 2.0.0) from the
v0 dev publisher, which upgrades to hybrid in the status list (tests/make_status.mjs).
Requires the servers (PWX_TEST=1).
Usage: .venv/bin/python tests/pqx_loader_test.py --browser chromium|firefox|webkit"""
import argparse, os, subprocess, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
from pwx_vault import unlock

ROOT = Path(__file__).resolve().parents[1]
LOADER = "http://127.0.0.1:8100"
STATUS = os.environ.get("PWX_TEST_STATUS", "/tmp/pwx-test-status.json")
SETTLED = "() => window.__pwx && ['running', 'rejected', 'key-refused', 'library'].includes(window.__pwx.phase)"

def publish(steps):
    if steps is None:
        Path(STATUS).unlink(missing_ok=True); return
    subprocess.run(["node", "tests/make_status.mjs", STATUS, steps], cwd=ROOT, check=True, capture_output=True)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browser", default="chromium"); a = ap.parse_args()
    checks = []
    def check(name, ok, note=""):
        checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{('  ' + str(note)[:200]) if note else ''}", flush=True)
    with sync_playwright() as p:
        b = getattr(p, a.browser).launch(); version = b.version
        def go(page, url, strict=False):
            page.goto(url); page.wait_for_function(SETTLED, timeout=60000)
            if strict and page.evaluate("() => window.__pwx.phase") == "running": unlock(page)
            return page.evaluate("""() => ({ phase: window.__pwx.phase, pqx: window.__pwx.pqx || null, app: window.__pwx.appOrigin || null,
              status: document.querySelector('#status').textContent, facts: document.querySelector('#consent') ? document.querySelector('#consent').innerText : '' })""")
        record = lambda page, id: page.evaluate("""(id) => new Promise((ok) => { const r = indexedDB.open('pwx-loader');
          r.onsuccess = () => { const q = r.result.transaction('packages').objectStore('packages').get(id); q.onsuccess = () => ok(q.result ? { version: q.result.version, format: q.result.format, kids: (q.result.keys || []).map((k) => k.kid) } : null); }; })""", id)

        # 1. A new hybrid publisher, its genesis in the public log: Strict app (sealed) and Standard app (own origin).
        publish("pqgenesis:-1")
        ctx = b.new_context(); page = ctx.new_page()
        st = go(page, f"{LOADER}/?pkg=notes-pq&check=now", strict=True)
        check("hybrid Strict app installs and runs", st["phase"] == "running", st["status"])
        check("App facts: post-quantum hybrid, checked against the public log", "Ed25519 + ML-DSA-65 (post-quantum hybrid)" in st["facts"] and "checked against the public log" in st["facts"] and "not checked" not in st["facts"], st["facts"])
        r = record(page, "org.example.pqnotes")
        check("stored as v1 with its two key IDs", r and r["format"] == "v1" and len(r["kids"]) == 2, r)
        st = go(page, f"{LOADER}/?pkg=hello-pq&check=now")
        check("hybrid Standard app installs and runs on its own origin (the origin checked both signatures)", st["phase"] == "running" and st["app"] and st["app"] != "sealed", st)
        st = go(page, f"{LOADER}/?open=org.example.hellopq")
        check("...and opens again from the library", st["phase"] == "running", st["status"])
        page.goto(f"{LOADER}/"); page.wait_for_function(SETTLED, timeout=30000)
        check("the library says which apps are post-quantum", "post-quantum signature" in page.inner_text("#apps"), page.inner_text("#apps")[:200])
        st = go(page, f"{LOADER}/?pkg=notes-pq-stripped&check=now")
        check("a v1 package with its ML-DSA-65 signature removed is refused", st["phase"] == "rejected" and "signatures don't check out" in st["status"], st["status"])
        ctx.close()

        # 2. First install with no status list at all (D8): the package's own key-event proof is enough,
        #    and App facts say it wasn't checked against the public log.
        publish(None)
        ctx = b.new_context(); page = ctx.new_page()
        st = go(page, f"{LOADER}/?pkg=notes-pq&check=now", strict=True)
        check("first install offline from the package's own proof", st["phase"] == "running", st["status"])
        check("App facts: first time on this device; not checked against the public log", "First time on this device; not checked against the public log." in st["facts"], st["facts"])
        ctx.close()

        # 3. The v0 dev publisher upgrades. During the 7-day wait v0 still installs, and App facts say what's coming.
        publish("create:-20,upgrade:-2")
        ctx = b.new_context(); page = ctx.new_page()
        st = go(page, f"{LOADER}/?pkg=hello&check=now")
        check("during the upgrade's wait, the v0 Standard app installs", st["phase"] == "running", st["status"])
        check("App facts: the publisher is moving to post-quantum signatures", "moving to post-quantum signatures" in st["facts"], st["facts"])
        st = go(page, f"{LOADER}/?pkg=hello-up&check=now")
        check("the v1 update is refused until the upgrade takes effect", st["phase"] == "rejected", st["status"])
        ctx.close()

        # 4. Hello v0 installed (its origin pins the v0 key), then the upgrade is logged and its wait is
        #    over (each list extends the one before, as a real log does): v1 2.0.0 replaces 1.0.0 on the same origin.
        publish("create:-20")
        ctx = b.new_context(); page = ctx.new_page()
        st = go(page, f"{LOADER}/?pkg=hello&check=now")
        check("v0 Hello installs and runs on its origin", st["phase"] == "running", st["status"])
        publish("create:-20,upgrade:-10")
        st = go(page, f"{LOADER}/?pkg=hello-up&check=now")
        check("after the wait, the v1 update installs on the app's origin (pinned v0 key vouches for the switch)", st["phase"] == "running", st)
        r = record(page, "org.example.hello")
        check("...now stored as v1 2.0.0", r and r["version"] == "2.0.0" and r["format"] == "v1", r)
        st = go(page, f"{LOADER}/?pkg=hello&check=now")
        check("v0 packages from that publisher are refused", st["phase"] == "rejected" and "now signs with post-quantum keys" in st["status"], st["status"])
        # 5. This device verified the upgraded publisher's v1 app, so it keeps their policy pinned: even
        #    with no status list at all (offline, list lost), another of their v0 apps is refused.
        publish(None)
        page.evaluate("() => { localStorage.removeItem('pwx-release-status'); localStorage.removeItem('pwx-release-status-attempt'); }")
        st = go(page, f"{LOADER}/?pkg=notes&check=now")
        check("offline, with no status list, the pinned policy still refuses the upgraded publisher's v0 apps", st["phase"] == "rejected" and "now signs with post-quantum keys" in st["status"], st["status"])
        ctx.close()

        b.close()
    ok = all(checks)
    print(f"{a.browser} {version}: {'PASS' if ok else 'FAIL'} ({sum(checks)}/{len(checks)})")
    sys.exit(0 if ok else 1)

main()
