#!/usr/bin/env python3
"""The status list's public mirror (docs/ONE-HISTORY.md, release 0.5.7). The loader fetches the
list from the log host and from a mirror, checks each in full, and needs them to tell the same
history. Either alone is enough when the other is down. A fork (host and mirror disagree) is
refused: the device keeps what it had, apps keep running, and the page says so.
The test server serves the host copy from /tmp/pwx-test-status.json and the mirror from
/tmp/pwx-test-mirror.json. Requires the servers (PWX_TEST=1).
Usage: .venv/bin/python tests/mirror_test.py --browser chromium|firefox|webkit"""
import argparse, os, subprocess, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
from pwx_vault import unlock

ROOT = Path(__file__).resolve().parents[1]
LOADER = "http://127.0.0.1:8100"
HOST, MIRROR = "/tmp/pwx-test-status.json", "/tmp/pwx-test-mirror.json"
SETTLED = "() => window.__pwx && ['running', 'rejected', 'revoked', 'library'].includes(window.__pwx.phase)"

def write(path, steps):
    if steps is None:
        if os.path.exists(path): os.remove(path)
        return
    subprocess.run(["node", "tests/make_status.mjs", path, steps], cwd=ROOT, check=True, capture_output=True)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browser", default="chromium"); a = ap.parse_args()
    checks = []
    def check(name, ok, note=""):
        checks.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}{('  ' + str(note)) if note else ''}", flush=True)
    with sync_playwright() as p:
        b = getattr(p, a.browser).launch(); version = b.version
        def fresh(host, mirror):
            write(HOST, host); write(MIRROR, mirror)
            ctx = b.new_context(); page = ctx.new_page()
            page.goto(f"{LOADER}/?pkg=notes&check=now"); page.wait_for_function(SETTLED, timeout=30000)
            return ctx, page
        def reopen(page):
            page.goto(f"{LOADER}/?open=org.example.notes&check=now"); page.wait_for_function(SETTLED, timeout=30000)
            return page.evaluate("() => ({ phase: window.__pwx.phase, sources: window.__pwx.statusSources, fork: !!window.__pwx.fork, status: document.querySelector('#status').textContent, reason: (window.__pwx.releaseStatus || {}).reason })")

        ctx, page = fresh("release", "release")
        check("host and mirror agree: both used", page.evaluate("() => window.__pwx.statusSources") == "both" and not page.evaluate("() => !!window.__pwx.fork"))
        ctx.close()

        ctx, page = fresh("release", "release")
        write(HOST, None); write(MIRROR, "release,withdrawn")
        st = reopen(page)
        check("the host is down: the mirror's list is used", st["sources"] == "mirror" and st["reason"] == "withdrawn", st)
        write(HOST, "release,withdrawn,revoked"); write(MIRROR, "release,withdrawn")
        st = reopen(page)
        check("the host is ahead of the mirror (consistent): the longer list is used", st["sources"] == "both" and st["phase"] == "revoked", st)
        ctx.close()

        ctx, page = fresh("release", "release")
        unlock(page)
        write(HOST, "release,withdrawn"); write(MIRROR, "release,revoked")
        st = reopen(page)
        check("host and mirror disagree: refused, the page says so", st["fork"] and "disagree" in page.evaluate("() => document.body.innerText"), st)
        check("...the device keeps what it had, and the app runs as before", st["phase"] == "running" and st["reason"] is None, st)
        ctx.close()
        write(HOST, None); write(MIRROR, None)
        b.close()
    print(f"{a.browser} {version} mirror: {'PASS' if all(checks) else 'FAIL'} ({sum(checks)}/{len(checks)})")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
