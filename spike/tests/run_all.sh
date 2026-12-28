#!/usr/bin/env bash
# Every PWX test suite, in order. Summary lines only; full logs in /tmp/pwx-all-*.log.
# Exits 1 when anything fails: a suite's own exit status, a step line "exit N" other than 0,
# a FAIL line, or a leak-matrix row that differs from tests/matrix-expected.tsv. The last
# lines list every problem, so a failure can't hide among the summary lines.
set -u
cd "$(dirname "$0")/.."
problems=()

npm test --silent > /tmp/pwx-all-unit.log 2>&1 || problems+=("unit tests (exit $?)")
grep -E "^ℹ (pass|fail)" /tmp/pwx-all-unit.log

for suite in run_strict run_notes run_app_install run_offline run_local run_loader_update run_a2hs run_trust run_receipt run_release_status run_log run_embed run_keep; do
  log="/tmp/pwx-all-$suite.log"
  bash "tests/$suite.sh" > "$log" 2>&1; rc=$?
  echo "== $suite"; grep -E "^#####|: PASS|vault device: |update consent: |key history: |mirror: |: FAIL|^FAIL|PASS: no|FAIL: |tampered|blocked [0-9]|^ℹ (pass|fail)|^OK   Go|static log:" "$log"
  steps=$(grep -cE "^exit [1-9]" "$log"); fails=$(grep -cE "^FAIL|: FAIL" "$log")
  if [ "$rc" -ne 0 ] || [ "$steps" -gt 0 ] || [ "$fails" -gt 0 ]; then
    problems+=("$suite: exit $rc, $steps failed step(s), $fails FAIL line(s); see $log")
  fi
done

# The leak matrix fails on purpose where a browser can't stop a leak, so compare it with the
# expected table instead of its exit statuses.
bash tests/run_matrix.sh > /tmp/pwx-all-run_matrix.log 2>&1
echo "== run_matrix"; grep -E "^#####|PASS: no|FAIL: |blocked [0-9]|skipping" /tmp/pwx-all-run_matrix.log
node tests/check-matrix.mjs /tmp/pwx-all-run_matrix.log || problems+=("run_matrix: differs from tests/matrix-expected.tsv")

echo "== pqx provider in browsers"
.venv/bin/python tests/pqx_browser_test.py > /tmp/pwx-all-pqx-browser.log 2>&1; rc=$?
grep -E "^(chromium|firefox|webkit)|FAIL|error" /tmp/pwx-all-pqx-browser.log
{ [ "$rc" -ne 0 ] || grep -qE "FAIL" /tmp/pwx-all-pqx-browser.log; } && problems+=("pqx provider in browsers: exit $rc; see /tmp/pwx-all-pqx-browser.log")

echo "== guard extension (Chromium only)"
timeout 300 .venv/bin/python tests/guard_ext_test.py > /tmp/pwx-all-guard.log 2>&1; rc=$?
grep -E "PASS|FAIL" /tmp/pwx-all-guard.log
{ [ "$rc" -ne 0 ] || grep -qE "FAIL" /tmp/pwx-all-guard.log; } && problems+=("guard extension: exit $rc; see /tmp/pwx-all-guard.log")

echo ALLDONE
if [ ${#problems[@]} -gt 0 ]; then
  echo "run_all: ${#problems[@]} problem(s)"
  for p in "${problems[@]}"; do echo "  - $p"; done
  exit 1
fi
echo "run_all: every suite passed"
