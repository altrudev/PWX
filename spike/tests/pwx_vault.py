"""Quarantine Part 3 test helper: answer the loader's app-data card (set up or unlock).
Waits for the card, so call it right after opening an app that keeps data."""
PASS = "correct horse battery staple"
STATE = "() => window.__pwx && window.__pwx.vault"

def unlock(page, passphrase=PASS, timeout=20000, device=False):
    page.wait_for_function("() => ['setup', 'unlock', 'unlocked'].includes(window.__pwx && window.__pwx.vault)", timeout=timeout)
    st = page.evaluate(STATE)
    if st == "unlocked":
        return st
    if st == "setup":
        page.fill("#vault-pass", passphrase); page.fill("#vault-pass2", passphrase); page.click("#vault-create")
        page.wait_for_function("() => ['offer-device', 'unlocked'].includes(window.__pwx.vault)", timeout=timeout)
        if page.evaluate(STATE) == "offer-device":
            page.click("#vault-device" if device else "#vault-skip")
    elif device:
        page.click("#vault-device-unlock")
    else:
        page.fill("#vault-pass", passphrase); page.click("#vault-unlock")
    page.wait_for_function("() => window.__pwx.vault === 'unlocked'", timeout=timeout)
    return st

# Everything stored in the encrypted app-data database, as text (for "no plaintext" checks).
RAW = """() => new Promise((ok) => { const r = indexedDB.open('pwx-vault'); r.onsuccess = () => { const d = r.result;
  const out = []; const t = d.transaction(['kv', 'meta'], 'readonly');
  t.objectStore('kv').openCursor().onsuccess = (e) => { const c = e.target.result; if (c) { out.push(JSON.stringify([c.key, c.value])); c.continue(); } };
  t.objectStore('meta').openCursor().onsuccess = (e) => { const c = e.target.result; if (c) { out.push(JSON.stringify(c.value)); c.continue(); } };
  t.oncomplete = () => { d.close(); ok(out.join('\\n')); }; }; r.onerror = () => ok(''); })"""
