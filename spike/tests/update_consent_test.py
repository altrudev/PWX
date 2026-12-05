#!/usr/bin/env python3
"""Capabilities phase 1 (docs/CAPABILITIES.md): an update that asks for more access shows only
what's new and needs its own yes, even in test builds. Saying no keeps the installed version,
which goes on working. An update with the same access goes through as before.
Packages: notes (1.0.0), notes-same (1.0.1, same access), notes-wider (1.1.0, one more host).
Usage: PWX_TEST=1 node server/serve.mjs & .venv/bin/python tests/update_consent_test.py --browser chromium|firefox|webkit"""
import argparse, sys
from playwright.sync_api import sync_playwright, expect
from pwx_vault import unlock

LOADER = "http://127.0.0.1:8100"
RUNNING = "() => window.__pwx && ['running', 'consent-wider', 'rejected'].includes(window.__pwx.phase)"

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browser", default="chromium"); a = ap.parse_args()
    checks = []
    def check(name, ok, note=""):
        checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{('  ' + str(note)) if note else ''}", flush=True)
    with sync_playwright() as p:
        b = getattr(p, a.browser).launch(); version = b.version
        page = b.new_context().new_page(); app = page.frame_locator("iframe.app")
        installed = lambda: page.evaluate("""() => new Promise((ok) => { const r = indexedDB.open('pwx-loader');
          r.onsuccess = () => { const q = r.result.transaction('packages').objectStore('packages').get('org.example.notes'); q.onsuccess = () => ok(q.result?.version); }; })""")

        page.goto(f"{LOADER}/?pkg=notes"); page.wait_for_function(RUNNING, timeout=30000); unlock(page)
        app.get_by_role("button", name="New note").click(); app.get_by_label("Title", exact=True).fill("Before the update")
        expect(app.get_by_text("Saved on this device")).to_be_visible(timeout=10000)

        # Same access: updates as before (test builds confirm installs on their own).
        page.goto(f"{LOADER}/?pkg=notes-same"); page.wait_for_function(RUNNING, timeout=30000)
        check("an update with the same access goes through as before", page.evaluate("() => window.__pwx.phase") == "running" and installed() == "1.0.1", installed())

        # More access: only the new line, and its own yes.
        page.goto(f"{LOADER}/?pkg=notes-wider"); page.wait_for_function(RUNNING, timeout=30000)
        consent = page.locator("#consent").inner_text()
        check("an update with more access stops and asks", page.evaluate("() => window.__pwx.phase") == "consent-wider")
        check("it shows only what's new", "Can send data to https://sync.example.com (new)" in consent and "Everything else is the same as 1.0.1" in consent
              and "keep data on this device" not in consent, consent.replace("\n", " | "))
        check("...with the new access named for the record", page.evaluate("() => window.__pwx.updateAdds") == ["network:https://sync.example.com"])

        # No: 1.0.1 stays and runs, with its data.
        page.click("#update-keep"); page.wait_for_function("() => window.__pwx.phase === 'running'", timeout=30000); unlock(page)
        expect(app.get_by_role("button", name="Before the update")).to_be_visible(timeout=10000)
        check("saying no keeps 1.0.1, running, with its data", installed() == "1.0.1" and page.evaluate("() => window.__pwx.updateDeclined") == "1.1.0")

        # Yes: 1.1.0 installs.
        page.goto(f"{LOADER}/?pkg=notes-wider"); page.wait_for_function(RUNNING, timeout=30000)
        page.click("#update-allow"); page.wait_for_function("() => window.__pwx.phase === 'running'", timeout=30000); unlock(page)
        expect(app.get_by_role("button", name="Before the update")).to_be_visible(timeout=10000)
        check("saying yes installs 1.1.0, data kept", installed() == "1.1.0")
        b.close()
    print(f"{a.browser} {version} update consent: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
