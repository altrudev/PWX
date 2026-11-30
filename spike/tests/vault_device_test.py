#!/usr/bin/env python3
"""Quarantine Part 3: unlocking app data with this device (a passkey with the WebAuthn PRF
extension), with the passphrase as the backup. Chromium only: it's the engine with a virtual
authenticator that does PRF. Uses http://localhost (WebAuthn doesn't accept IP addresses).
Also: a lockdown drops the keys, and "Forgot the passphrase?" erases and starts over.
Usage: PWX_TEST=1 node server/serve.mjs & .venv/bin/python tests/vault_device_test.py"""
import sys
from playwright.sync_api import sync_playwright, expect
from pwx_vault import unlock, RAW, PASS

LOADER = "http://localhost:8100"

def main():
    checks = []
    def check(name, ok, note=""):
        checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{('  ' + str(note)) if note else ''}", flush=True)
    with sync_playwright() as p:
        b = p.chromium.launch(); ctx = b.new_context(); page = ctx.new_page()
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        auth = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True, "hasPrf": True}})["authenticatorId"]
        app = page.frame_locator("iframe.app")

        page.goto(f"{LOADER}/?pkg=notes")
        check("set up offers this device's unlock", unlock(page, device=True) == "setup")
        creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth})["credentials"]
        check("a passkey was made on this device", len(creds) == 1)
        expect(app.get_by_text("No notes yet")).to_be_visible(timeout=10000)
        app.get_by_role("button", name="New note").click()
        app.get_by_label("Title", exact=True).fill("Passkey note")
        expect(app.get_by_text("Saved on this device")).to_be_visible(timeout=5000)
        raw = page.evaluate(RAW)
        check("stored record has a device-wrapped key and no plaintext", '"device":{' in raw and "Passkey note" not in raw)

        page.reload()
        page.wait_for_function("() => window.__pwx.vault === 'unlock'", timeout=20000)
        check("unlock card offers this device first", page.locator("#vault-device-unlock").is_visible())
        unlock(page, device=True)
        expect(app.locator(".item")).to_have_count(1, timeout=10000)
        check("unlocked with this device", True)

        page.reload()
        page.wait_for_function("() => window.__pwx.vault === 'unlock'", timeout=20000)
        unlock(page)  # the passphrase still works
        expect(app.locator(".item")).to_have_count(1, timeout=10000)
        check("passphrase still unlocks (backup)", True)

        # A device whose passkey is gone: the device button fails, the passphrase still works.
        cdp.send("WebAuthn.clearCredentials", {"authenticatorId": auth})
        page.reload()
        page.wait_for_function("() => window.__pwx.vault === 'unlock'", timeout=20000)
        page.click("#vault-device-unlock")
        page.wait_for_function("() => document.querySelector('#vault-msg')?.className === 'error'", timeout=30000)
        check("a missing passkey doesn't unlock", page.evaluate("() => window.__pwx.vault") == "unlock")
        unlock(page)
        expect(app.locator(".item")).to_have_count(1, timeout=10000)
        check("passphrase recovers when the passkey is gone", True)

        # Lockdown drops the keys at once: the app frame and card go, and nothing can be read.
        page.evaluate("() => window.dispatchEvent(new Event('pwx-test-lockdown'))")
        page.wait_for_function("() => window.__pwx.locked === true", timeout=10000)
        check("lockdown removes the app and drops the keys", page.locator("iframe.app").count() == 0 and page.evaluate("() => window.__pwx.vaultUnlocked()") is False)

        # Forgot the passphrase: erase everything and start over.
        page.goto(LOADER + "/?pkg=notes")
        page.wait_for_function("() => window.__pwx.vault === 'unlock'", timeout=20000)
        page.click("#vault-forgot")
        expect(page.locator("#vault-reset")).to_be_enabled(timeout=5000)
        page.click("#vault-reset")
        page.wait_for_function("() => window.__pwx.vault === 'setup'", timeout=20000)
        unlock(page)
        expect(app.get_by_text("No notes yet")).to_be_visible(timeout=10000)
        check("reset erases the old data and sets up anew", "Passkey note" not in page.evaluate(RAW))
        # A record copied onto another key (someone with access to the database) doesn't decrypt
        # there: it's left out, and the rest still loads.
        for t in ["First", "Second"]:
            app.get_by_role("button", name="New note").click(); app.get_by_label("Title", exact=True).fill(t)
            expect(app.get_by_text("Saved on this device")).to_be_visible(timeout=5000)
        page.evaluate("""() => new Promise((ok) => { const r = indexedDB.open('pwx-vault'); r.onsuccess = () => { const d = r.result;
          const t = d.transaction('kv', 'readwrite'), s = t.objectStore('kv'), rows = [];
          s.openCursor().onsuccess = (e) => { const c = e.target.result; if (c) { rows.push([c.key, c.value]); c.continue(); }
            else { s.put(rows[0][1], rows[1][0]); } };
          t.oncomplete = () => { d.close(); ok(); }; }; })""")
        page.reload(); unlock(page)
        expect(app.locator(".item")).to_have_count(1, timeout=10000)
        check("a record moved to another key is refused; the rest still loads", True)
        version = b.version; b.close()
    print(f"chromium {version} vault device: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
