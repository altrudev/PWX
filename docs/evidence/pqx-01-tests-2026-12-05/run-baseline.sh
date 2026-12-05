#!/usr/bin/env bash
# PQX-01 baseline evidence: every PWX suite with raw log, exit code and timing.
# Usage: run-baseline.sh <output dir>
set -u
OUT="$1"; mkdir -p "$OUT"
cd ~/PWX/spike
{
  echo "date_utc: $(date -u +%FT%TZ)"
  echo "host: $(hostname)  kernel: $(uname -r)"
  echo "commit: $(git rev-parse HEAD)"
  echo "tree: $(git rev-parse HEAD^{tree})"
  echo "branch: $(git branch --show-current)"
  echo "worktree_tracked_changes: $(git status --porcelain --untracked-files=no | wc -l)"
  echo "VERSION: $(cat VERSION)"
  echo "node: $(node --version)"
  echo "go: $(go version 2>/dev/null || echo absent)"
  echo "python: $(.venv/bin/python --version 2>&1)"
  echo "playwright: $(.venv/bin/python -m pip show playwright 2>/dev/null | awk '/^Version/{print $2}')"
  .venv/bin/python - <<'EOF'
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    for name in ("chromium", "firefox", "webkit"):
        b = getattr(p, name).launch(); print(f"browser_{name}: {b.version}"); b.close()
EOF
} > "$OUT/environment.txt" 2>&1

run() {  # name, command...
  local name="$1"; shift
  local t0=$(date +%s)
  "$@" > "$OUT/$name.log" 2>&1
  local rc=$?
  printf '%s\texit=%s\tseconds=%s\n' "$name" "$rc" "$(( $(date +%s) - t0 ))" >> "$OUT/results.tsv"
}
: > "$OUT/results.tsv"
run unit node --test tests/verify.test.mjs tests/capdiff.test.mjs tests/keys.test.mjs
for s in run_strict run_notes run_app_install run_offline run_local run_loader_update run_a2hs \
         run_trust run_receipt run_release_status run_log run_static_log run_signer run_upgrades run_matrix; do
  run "$s" bash "tests/$s.sh"
done
run guard_ext timeout 300 .venv/bin/python tests/guard_ext_test.py
run audit bash audit/run.sh
echo DONE >> "$OUT/results.tsv"
