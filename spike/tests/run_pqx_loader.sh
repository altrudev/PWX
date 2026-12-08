#!/usr/bin/env bash
# Runs the post-quantum loader test (PQX-03c) in every engine.
set -u
cd "$(dirname "$0")/.."
node tools/build-packages.mjs > /dev/null 2>&1
PWX_TEST=1 node server/serve.mjs > /tmp/pwx-serve.log 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
sleep 1
for b in chromium firefox webkit; do
  echo "##### $b pqx loader"
  timeout 300 .venv/bin/python tests/pqx_loader_test.py --browser "$b"
  echo "exit $?"
done
echo ALLDONE
