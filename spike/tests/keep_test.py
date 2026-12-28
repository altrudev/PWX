#!/usr/bin/env python3
"""Keep this app: a website shows an app with <pwx-app keep="...">, and its link opens the PWX loader
with the package after "#". The loader must check it, say who sent it, and install only on a real
click. Hostile links must install nothing. tests/run_keep.sh starts the loader.
Usage: .venv/bin/python tests/keep_test.py --browser chromium|firefox|webkit [--shot FOLDER]"""
import argparse, base64, http.server, json, os, subprocess, sys, tempfile, threading, time, urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from pwx_vault import unlock

ROOT = Path(__file__).resolve().parents[1]
SITE, LOADER, ID = "http://127.0.0.1:8140", "http://127.0.0.1:8100", "dev.altru.emergency-card"
CARD = (ROOT / "embed/emergency-card.pwx.json").read_text()
asked = []
link = lambda text: LOADER + "/#app=" + base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        asked.append(self.path); path, _, q = self.path.partition("?")
        body = {"/pwx-app.js": lambda: (ROOT / "embed/pwx-app.js").read_bytes(), "/card.json": CARD.encode}.get(path, lambda:
            f'<!doctype html><meta charset=utf-8><title>A shop</title><pwx-app src="/card.json" keep="{LOADER}"></pwx-app><p><a id=quiet rel=noreferrer target=_blank href="{link(CARD)}">quiet</a><script src=/pwx-app.js></script>'.encode())()
        self.send_response(200); self.send_header("Content-Type", "text/javascript" if path.endswith(".js") else "application/json" if path.endswith(".json") else "text/html"); self.end_headers(); self.wfile.write(body)
class Srv(http.server.ThreadingHTTPServer): allow_reuse_address = True; daemon_threads = True

STORED = """(id) => new Promise((ok) => { const r = indexedDB.open('pwx-loader', 1); r.onupgradeneeded = () => r.result.createObjectStore('packages', { keyPath: 'id' });
  r.onsuccess = () => { const d = r.result, q = d.transaction('packages').objectStore('packages').get(id); q.onsuccess = () => { d.close(); ok(q.result ? q.result.text : null); }; }; })"""
phase = lambda p, *w: p.wait_for_function("(w) => window.__pwx && w.includes(window.__pwx.phase)", arg=list(w), timeout=20000)

def signed_by_stranger(version):
    d = Path(tempfile.mkdtemp()); m = json.loads((ROOT / "apps/emergency-card/manifest.template.json").read_text()); m["version"] = version
    (d / "m.json").write_text(json.dumps(m)); run = lambda *a: subprocess.run(["node", "tools/pack.mjs", *map(str, a)], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    run("keygen", d / "k"); run("pack", "apps/emergency-card", d / "m.json", d / "k", d / "o"); return (d / "o").read_text()

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browser", default="chromium"); ap.add_argument("--shot"); a = ap.parse_args()
    checks = []
    def check(name, ok, note=""): checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{'  ' + str(note)[:300] if note and not ok else ''}")
    s = Srv(("127.0.0.1", 8140), Site); threading.Thread(target=s.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        b = getattr(p, a.browser).launch(); ctx = b.new_context(viewport={"width": 390, "height": 800}); page = ctx.new_page()
        def follow(sel):
            page.goto(SITE + "/"); page.wait_for_selector("pwx-app[state=checked]")
            with ctx.expect_page() as got: page.locator(sel).click()
            return got.value
        t = follow("a#keep"); n = len(asked); phase(t, "consent"); said = t.locator("#consent").inner_text()
        yes = t.get_by_role("button", name="Install", exact=True)
        first = yes.is_disabled()
        check("the button opens PWX, which asks first", "Install this app?" in said and "Emergency Card 0.1.0" in said, said)
        check("it says which website sent it", "The website 127.0.0.1:8140 sent you this app." in said, said)
        check("Install is off at first, so a double-click can't land on it", first)
        if a.shot: time.sleep(1.2); t.screenshot(path=f"{a.shot}/keep.png")
        expect(yes).to_be_enabled(timeout=4000)
        yes.evaluate("(e) => e.click()"); time.sleep(0.4)
        check("a scripted click installs nothing", t.evaluate(STORED, ID) is None)
        check("the website can't reach the PWX page", t.evaluate("() => window.opener === null"))
        t.reload(); phase(t, "consent"); check("a reload asks again", t.get_by_role("button", name="Install", exact=True).count() == 1)
        t.get_by_role("button", name="Cancel").click(); phase(t, "library")
        check("Cancel keeps nothing and clears the link", t.evaluate(STORED, ID) is None and t.evaluate("() => location.hash") == "" and "Not installed" in t.locator("#status").inner_text())
        served = json.loads(urllib.request.urlopen(LOADER + "/__test/served").read())
        check("PWX asked the website for nothing", len(asked) == n, asked[n:])
        check("the app never went to PWX's host", not [x for x in served if "app=" in x or "emergency" in x], served[-5:])
        t.close()

        t = follow("#quiet"); phase(t, "consent"); said = t.locator("#consent").inner_text()
        check("a site that hides itself is reported that way", "didn't say which website" in said, said)
        yes = t.get_by_role("button", name="Install", exact=True); expect(yes).to_be_enabled(timeout=4000); yes.click()
        app = t.frame_locator("iframe.app"); unlock(t)
        app.get_by_role("button", name="Make my card").click(); app.get_by_label("Name", exact=True).fill("Kept Person"); app.get_by_label("Allergies").fill("Shellfish"); app.get_by_role("button", name="Save").click()
        expect(app.get_by_text("Shellfish")).to_be_visible(timeout=8000); phase(t, "running")
        check("Install runs it, at its own address, with the link gone", t.evaluate("() => location.hash") == "" and t.evaluate("() => location.pathname") in ("/", f"/app/{ID}/"), t.url[:200])
        t.goto(f"{LOADER}/?open={ID}"); unlock(t); expect(app.get_by_text("Shellfish")).to_be_visible(timeout=10000); check("it's kept, with its data", True)
        before = t.evaluate(STORED, ID)

        def visit(text): t.goto("about:blank"); t.goto(link(text) if not text.startswith("#") else LOADER + "/" + text); phase(t, "consent", "rejected", "running", "library"); return t.evaluate("() => window.__pwx.phase")
        respaced = json.dumps(json.loads(CARD), indent=1)
        got = visit(respaced); check("a link to an app that's already here opens it and changes nothing", got == "running" and t.evaluate(STORED, ID) == before, got)
        pkg = json.loads(CARD); pkg["files"]["app/main.js"] = base64.b64encode(base64.b64decode(pkg["files"]["app/main.js"]).replace(b'"Penicillin"', b'"None known"')).decode()
        for name, text in {"a changed app": json.dumps(pkg), "an update signed by a stranger": signed_by_stranger("9.0.0"), "a damaged link": "#app=%%%", "not an app": "hello"}.items():
            got = visit(text); check(f"{name} is refused", got == "rejected" and t.evaluate(STORED, ID) == before and t.evaluate("() => location.hash") == "", (got, t.locator("#status").inner_text()))
        t.goto(f"{LOADER}/?open={ID}"); unlock(t); expect(app.get_by_text("Shellfish")).to_be_visible(timeout=10000); check("after all of that, the card is untouched", True)
        page.evaluate("async (x) => { await document.querySelector('pwx-app').load(x); }", json.dumps(pkg))
        check("the tag offers no Keep button for a changed app", not page.locator("a#keep").is_visible())
        b.close()
    print(f"{a.browser}: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
    return 0 if all(checks) else 1

if __name__ == "__main__": sys.exit(main())
