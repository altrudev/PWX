"""Drive diff.html: noble vs Chromium native ML-DSA (differential), plus timings in all engines.
The page is served from 127.0.0.1 by a throwaway static server over the read-only run dir."""
import json, sys, subprocess, time
from playwright.sync_api import sync_playwright

KEYS = int(sys.argv[1]) if len(sys.argv) > 1 else 100
MUTS = int(sys.argv[2]) if len(sys.argv) > 2 else 66
srv = subprocess.Popen([sys.executable, "-m", "http.server", "8799", "--bind", "127.0.0.1",
                        "--directory", sys.argv[3] if len(sys.argv) > 3 else "."],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)
out = {}
try:
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page()
        pg.on("console", lambda m: print("console:", m.text) if m.type == "error" else None)
        pg.goto("http://127.0.0.1:8799/harness/diff.html")
        pg.wait_for_function("window.ready === true", timeout=30000)
        out["chromium_version"] = b.version
        for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            r = pg.evaluate(f"runDiff('{name}', {KEYS}, {MUTS})")
            out[name] = r
            print(name, {k: (len(v) if isinstance(v, list) else v) for k, v in r.items()}, "disagreements:", len(r["disagreements"]), flush=True)
        b.close()
        out["bench"] = {}
        import os
        for eng in (() if os.environ.get("QUICK") else ("chromium", "firefox", "webkit")):
            b = getattr(p, eng).launch()
            pg = b.new_page()
            pg.goto("http://127.0.0.1:8799/harness/diff.html")
            pg.wait_for_function("window.ready === true", timeout=30000)
            out["bench"][f"{eng} {b.version}"] = pg.evaluate("bench()")
            print(eng, out["bench"][f"{eng} {b.version}"], flush=True)
            b.close()
finally:
    srv.terminate()
json.dump(out, open("results/diff.json", "w"), indent=1)
