#!/usr/bin/env bash
# Upgrades the way a phone does them, from older loaders kept as git worktrees:
#   0.5.1 (sealed Strict apps, no kernel)  -> this tree: onto the kernel, plaintext moved into the vault
#   0.4.12 (Notes on its own app origin)   -> this tree: the origin hands its data over (Chromium)
# Usage: bash tests/run_upgrades.sh [old-0.5.1-ref] [old-0.4.12-ref]
set -u
cd "$(dirname "$0")/.."
OLD51=${1:-11d4754}; OLD412=${2:-e64e7d1}
for pair in "51:$OLD51" "412:$OLD412"; do
  dir=/tmp/pwx-old-${pair%%:*}
  if [ ! -d "$dir" ]; then git worktree add -q "$dir" "${pair#*:}"; ln -s "$PWD/.venv" "$dir/spike/.venv"; fi
  (cd "$dir/spike" && node tools/build-packages.mjs >/dev/null 2>&1 && node tools/pin-runtime.mjs >/dev/null && node tools/make-release.mjs >/dev/null)
done
for b in chromium firefox webkit; do
  echo "##### $b upgrade from 0.5.1"
  timeout 200 .venv/bin/python tests/worker_upgrade_test.py /tmp/pwx-old-51/spike . "$b" 2>&1 | grep -E "migrated|UPGRADE"
done
echo "##### chromium move from an app origin (0.4.12)"
timeout 300 .venv/bin/python tests/legacy_move_test.py /tmp/pwx-old-412/spike . chromium 2>&1 | grep -E "^OK|^FAIL|legacy move"
echo ALLDONE
