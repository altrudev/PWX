#!/usr/bin/env bash
# Runs the Notes app test in every engine (screenshot from Chromium), then device unlock of
# app data (Chromium: the engine with a virtual authenticator that does WebAuthn PRF).
set -u
cd "$(dirname "$0")/.."
node tools/build-packages.mjs
PWX_TEST=1 node server/serve.mjs > /tmp/pwx-serve.log 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
sleep 1
for b in chromium firefox webkit; do
  echo "##### $b notes"
  shot=""; [ "$b" = chromium ] && shot="--shot /tmp/pwx-notes.png"
  # shellcheck disable=SC2086
  timeout 120 .venv/bin/python tests/notes_test.py --browser "$b" $shot
  echo "exit $?"
done
for b in chromium firefox webkit; do
  echo "##### $b update consent"
  timeout 120 .venv/bin/python tests/update_consent_test.py --browser "$b"
  echo "exit $?"
done
echo "##### chromium vault device unlock"
timeout 120 .venv/bin/python tests/vault_device_test.py
echo "exit $?"
echo ALLDONE
