#!/usr/bin/env python3
"""<pwx-app>: a signed app inside an ordinary web page, under three page security policies (none,
one that allows data: workers, one that allows only blob: workers). Tampered packages must not run,
and the strict leak-test app must reach nothing. Then the same package file runs in the PWX loader.
Usage: .venv/bin/python tests/embed_test.py --browser chromium|firefox|webkit [--shot FOLDER]"""
import argparse, base64, hashlib, json, re, socketserver, subprocess, sys, tempfile, threading, time, os, http.server
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from pwx_vault import unlock, RAW

ROOT = Path(__file__).resolve().parents[1]
SITE, CANARY, LOADER = "http://127.0.0.1:8140", 8199, "http://127.0.0.1:8100"
hits = []
sha = lambda t: "'sha256-" + base64.b64encode(hashlib.sha256(t.encode()).digest()).decode() + "'"
js = (ROOT / "embed/pwx-app.js").read_text()
const = lambda n: json.loads(re.search(rf"^const {n} = (\".*\");$", js, re.M).group(1))
BASE = f"default-src 'self'; script-src 'self' {sha(const('RUNTIME'))} {sha(const('RUNTIME_BLOB'))}; style-src 'self' 'unsafe-inline'; "
POLICY = {"none": None, "data": BASE + "worker-src data:", "blob": BASE + "worker-src blob:", "shut": BASE + "worker-src 'none'"}

class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        path, _, q = self.path.partition("?")
        f = {"/pwx-app.js": ROOT / "embed/pwx-app.js", "/card.json": ROOT / "embed/emergency-card.pwx.json", "/evil.json": Path(EVIL)}.get(path)
        body = f.read_bytes() if f else b"<!doctype html><meta charset=utf-8><title>A page</title><p>A page</p><pwx-app id=a></pwx-app><script src=/pwx-app.js></script>"
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript" if path.endswith(".js") else "application/json" if f else "text/html")
        if not f and POLICY.get(q): self.send_header("Content-Security-Policy", POLICY[q])
        self.end_headers(); self.wfile.write(body)
class Canary(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self): hits.append(self.path); self.send_response(204); self.end_headers()
class Srv(http.server.ThreadingHTTPServer): allow_reuse_address = True; daemon_threads = True

EVIL = tempfile.mkdtemp() + "/evil.json"
state = "() => document.querySelector('pwx-app').getAttribute('state')"

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browser", default="chromium"); ap.add_argument("--shot"); a = ap.parse_args()
    checks = []
    def check(name, ok, note=""): checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{'  ' + str(note) if note and not ok else ''}")
    subprocess.run(["node", "tools/pack.mjs", "pack", "apps/evil-strict", "apps/evil-strict/manifest.template.json", os.environ["PWX_KEY"], EVIL], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    site, canary = Srv(("127.0.0.1", 8140), Site), Srv(("127.0.0.1", CANARY), Canary)
    for s in (site, canary): threading.Thread(target=s.serve_forever, daemon=True).start()
    card = (ROOT / "embed/emergency-card.pwx.json").read_text()
    pkg = json.loads(card); signer = json.loads(pkg["manifest"])["publisher"]
    with sync_playwright() as p:
        b = getattr(p, a.browser).launch(); page = b.new_page(viewport={"width": 390, "height": 800})
        app = page.frame_locator("pwx-app iframe")
        for name in ("none", "data", "blob"):
            page.goto(f"{SITE}/?{name}")
            page.evaluate("(s) => { const e = document.getElementById('a'); e.setAttribute('publisher', s); e.setAttribute('src', '/card.json'); }", signer)
            page.get_by_role("button", name="Try it here").click()
            try: expect(app.get_by_text("Penicillin")).to_be_visible(timeout=10000); ok = True
            except AssertionError: ok = False
            check(f"policy {name}: the app runs", ok, page.evaluate(state))
            # The hostile app, in the same page.
            hits.clear()
            report = page.evaluate("""async () => { const e = document.getElementById('a'); e.removeAttribute('publisher'); await new Promise(r => setTimeout(r, 300));
              const got = new Promise((ok) => { e.addEventListener('pwx-report', (m) => ok(m.detail), { once: true }); setTimeout(() => ok(null), 12000); });
              await e.load(await (await fetch('/evil.json')).text()); await e.run(); return got; }""")
            time.sleep(1)
            check(f"policy {name}: the leak-test app ran {len((report or {}).get('tried', []))} attempts and reached nothing", report and len(report["tried"]) == 9 and not hits, hits or report)
            check(f"policy {name}: it got no storage and no WebRTC", report and not report["hasStoreApi"] and report["rawStoreOk"] is False and not report["hasRTC"], report)
        page.goto(f"{SITE}/?none"); hits.clear()
        page.evaluate("() => fetch('http://127.0.0.1:8199/control', { mode: 'no-cors' }).catch(() => {})"); time.sleep(0.3)
        check("the canary sees an ordinary page's request (control)", hits == ["/control"], hits)
        page.goto(f"{SITE}/?shut"); page.evaluate("async (t) => { const e = document.getElementById('a'); await e.load(t); await e.run(); }", card)
        check("policy with no workers: it says so instead of showing an empty app", page.evaluate(state) == "stopped")

        page.goto(f"{SITE}/?none")
        load = lambda text, pin=signer: page.evaluate("async ([t, s]) => { const e = document.getElementById('a'); e.setAttribute('publisher', s); const ok = await e.load(t); if (ok) await e.run(); return [ok, e.shadowRoot.querySelectorAll('iframe').length]; }", [text, pin])
        def changed(fn): q = json.loads(card); fn(q); return json.dumps(q)
        def swap(q): q["files"]["app/main.js"] = base64.b64encode(base64.b64decode(q["files"]["app/main.js"]).replace(b'"Penicillin"', b'"None known"')).decode()
        def net(q): m = json.loads(q["manifest"]); m["capabilities"]["network"]["connect"] = ["https://collect.example.com"]; q["manifest"] = json.dumps(m)
        check("a changed file doesn't run", load(changed(swap)) == [False, 0])
        check("an added permission doesn't run", load(changed(net)) == [False, 0])
        check("an extra file doesn't run", load(changed(lambda q: q["files"].update({"app/x.js": "eA=="}))) == [False, 0])
        check("another signer doesn't run", load(card, "ed25519:" + "A" * 43 + "=") == [False, 0])
        check("not a package doesn't run", load("hello") == [False, 0])
        check("the real one still runs", load(card) == [True, 1])

        # The app itself.
        if a.shot: expect(app.get_by_text("Penicillin")).to_be_visible(); page.screenshot(path=f"{a.shot}/card.png", full_page=True)
        app.get_by_role("button", name="Make my card").click()
        app.get_by_role("button", name="Save").click(); expect(app.get_by_text("Add a name first.")).to_be_visible(); check("a card needs a name", True)
        app.get_by_label("Name", exact=True).fill("Zed <b>x</b>"); app.get_by_label("Call first").fill("Ann, sister")
        if a.shot: page.screenshot(path=f"{a.shot}/edit.png", full_page=True)
        app.get_by_role("button", name="Save").click()
        expect(app.get_by_text("Zed <b>x</b>")).to_be_visible(); check("typed text is shown as text", True)
        check("blank essentials say to ask", app.get_by_text("Not filled in. Ask.").count() == 3)
        app.get_by_role("button", name="Add a person").click(); app.get_by_label("Name", exact=True).fill("Amy"); app.get_by_label("Allergies").fill("none known\nlatex?")
        app.get_by_role("button", name="Save").click(); expect(app.get_by_role("navigation").get_by_role("button")).to_have_count(2); check("two people, two cards", True)
        app.get_by_role("button", name="Edit").click(); expect(app.get_by_label("Allergies")).to_have_value("none known\nlatex?"); check("editing shows what was saved", True)
        app.get_by_role("button", name="Erase this card").click(); expect(app.get_by_text("Press again to erase")).to_be_visible(); app.get_by_text("Press again to erase").click()
        expect(app.get_by_text("Zed <b>x</b>")).to_be_visible(); check("erasing takes two presses and removes one card", app.get_by_role("navigation").count() == 0)
        frame = next(f for f in page.frames if f.url == "about:srcdoc")
        check("the runtime rejected nothing the app asked for", frame.evaluate("() => window.__pwxRejected.length") == 0, frame.evaluate("() => window.__pwxRejected"))
        b.close(); canary.shutdown(); canary.server_close()

        # The same file, in the real loader.
        server = subprocess.Popen(["node", "server/serve.mjs"], cwd=ROOT, stdout=subprocess.DEVNULL, env={**os.environ, "PWX_TEST": "1"}); time.sleep(1)
        try:
            ctx = getattr(p, a.browser).launch_persistent_context(tempfile.mkdtemp()); page = ctx.pages[0]; app = page.frame_locator("iframe.app")
            page.goto(LOADER + "/"); page.wait_for_function("() => window.__pwx && window.__pwx.phase === 'library'", timeout=15000)
            page.set_input_files("#file", str(ROOT / "embed/emergency-card.pwx.json")); page.wait_for_function("() => (window.__pwx.apps || []).length === 1", timeout=8000)
            page.goto(LOADER + "/?open=dev.altru.emergency-card"); unlock(page)
            app.get_by_role("button", name="Make my card").click(); app.get_by_label("Name", exact=True).fill("Kept Person"); app.get_by_label("Allergies").fill("Shellfish"); app.get_by_role("button", name="Save").click()
            expect(app.get_by_text("Shellfish")).to_be_visible(timeout=8000)
            raw = page.evaluate(RAW); check("in PWX, the saved card is encrypted", raw and "Shellfish" not in raw and "Kept" not in raw)
            page.reload(); unlock(page); expect(app.get_by_text("Shellfish")).to_be_visible(timeout=10000); check("in PWX, the card is still there after a restart of the page", True)
            ctx.close()
        finally: server.terminate(); server.wait()
    print(f"{a.browser}: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
    return 0 if all(checks) else 1

if __name__ == "__main__": sys.exit(main())
