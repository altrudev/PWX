"""Run vectors-core.mjs in Chromium, Firefox and WebKit (served from 127.0.0.1)."""
import subprocess, sys, time, os
from playwright.sync_api import sync_playwright
root = os.path.expanduser("~/noble-audit")
srv = subprocess.Popen([sys.executable, "-m", "http.server", "8798", "--bind", "127.0.0.1", "--directory", root],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)
ok_all = True
try:
    with sync_playwright() as p:
        for eng in ("chromium", "firefox", "webkit"):
            b = getattr(p, eng).launch()
            pg = b.new_page()
            pg.set_default_timeout(1800000)
            pg.goto("http://127.0.0.1:8798/run/harness/vectors.html")
            pg.wait_for_function("window.ready === true", timeout=60000)
            r = pg.evaluate("runVectors()")
            print(f"===== {eng} {b.version}")
            print("\n".join(r["lines"]), flush=True)
            ok_all &= r["ok"]
            b.close()
finally:
    srv.terminate()
sys.exit(0 if ok_all else 1)
