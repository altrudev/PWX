"""Runs lib/pqx (tests/pqx-browser.html) in Chromium, Firefox and WebKit.
Usage: .venv/bin/python tests/pqx_browser_test.py   (from spike/)"""
import functools, http.server, os, sys, threading
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# In-process static server on a free port (port 0), so another service on a fixed port can't answer.
class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".mjs": "text/javascript", ".js": "text/javascript", ".gz": "application/gzip"}
    def log_message(self, *a): pass
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=ROOT))
PORT = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()
class _Srv:
    def terminate(self): httpd.shutdown()
srv = _Srv()
failures = 0
try:
    with sync_playwright() as p:
        for eng in ("chromium", "firefox", "webkit"):
            b = getattr(p, eng).launch()
            pg = b.new_page()
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.set_default_timeout(600000)
            pg.goto(f"http://127.0.0.1:{PORT}/tests/pqx-browser.html")
            pg.wait_for_function("window.ready === true", timeout=60000)
            r = pg.evaluate("runPqx()")
            bad = {k: v for k, v in r.items() if isinstance(v, dict) and "fail" in v and v["fail"]}
            failures += len(bad) + len(errors)
            counts = ", ".join(f"{k} {v['pass']}" for k, v in r.items() if isinstance(v, dict) and "pass" in v)
            caps = "native ML-DSA signing" if r["capabilities"]["ml-dsa-65"]["nativeSigning"] else "portable ML-DSA signing"
            print(f"{eng} {b.version}: {'PASS' if not bad and not errors else 'FAIL'} ({caps}; ML-DSA sign {r['ml-dsa-65 sign ms']} ms, SLH-DSA sign {r['slh-dsa-sha2-128s sign ms']} ms)")
            print(f"  {counts}")
            for k, v in bad.items(): print(f"  FAIL {k}: {v}")
            for e in errors: print(f"  page error: {e}")
            b.close()
finally:
    srv.terminate()
sys.exit(1 if failures else 0)
