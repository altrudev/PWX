#!/usr/bin/env bash
# <pwx-app> in every engine. The Emergency Card package is signed with the development key.
set -u
cd "$(dirname "$0")/.."
export PWX_KEY="${PWX_KEY:-$HOME/.config/pwx-dev/dev-key.json}"
fail=0
node embed/build.mjs --check || fail=1
for b in chromium firefox webkit; do
  echo "##### $b embed"
  timeout 240 .venv/bin/python tests/embed_test.py --browser "$b" "$@"; c=$?
  echo "exit $c"; [ $c = 0 ] || fail=1
done
exit $fail
