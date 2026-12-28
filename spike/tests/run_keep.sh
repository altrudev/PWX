#!/usr/bin/env bash
# "Keep this app" links in every engine. Needs a current signed release, like the other loader suites.
set -u
cd "$(dirname "$0")/.."
PWX_TEST=1 node server/serve.mjs > /tmp/pwx-serve.log 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
sleep 1; fail=0
for b in chromium firefox webkit; do
  echo "##### $b keep"
  timeout 240 .venv/bin/python tests/keep_test.py --browser "$b" "$@"; c=$?
  echo "exit $c"; [ $c = 0 ] || fail=1
done
exit $fail
