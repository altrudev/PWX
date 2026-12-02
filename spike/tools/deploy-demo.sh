#!/usr/bin/env bash
# Deploys the signed release to the live demo, with Notes logged in the public log.
#   bash tools/deploy-demo.sh            (from spike/, on the VPS, after pin/build/make-release)
# 1. Logs the Notes release in the public log (~/pwx-log/www; a no-op if already logged).
# 2. Uploads the log to https://pwx.altru.dev/log/, then asks the witness to co-sign it: the
#    witness reads the new entries from that public address for its clock check.
#    Then writes the release status list (withdrawals and revocations) and uploads it with the log,
#    and gets FreeTSA to time-stamp the checkpoint (log/stamps/; skipped with a note if FreeTSA is down),
#    then puts that stamp into Bitcoin through OpenTimestamps (pending until a block, a few hours).
# 3. Adds the public-log receipt to Notes, builds the site (log included) and uploads it.
# 4. Runs the live demo test in all three engines.
set -euo pipefail
cd "$(dirname "$0")/.."
SITE=https://pwx.altru.dev; ORIGIN=pwx.altru.dev/log; LOG=~/pwx-log/www; WITNESS=http://127.0.0.1:8190/
export PWX_LOG_KEY=public-log-key.json
mkdir -p ~/pwx-log
[ -f "$LOG/checkpoint" ] || node tools/pwx-log.mjs init "$LOG" "$ORIGIN"
node tools/pwx-log.mjs release "$LOG" "$ORIGIN" packages/notes.pwx.json ~/.config/pwx-dev/dev-key.json
rsync -a --exclude='.*' "$LOG/" whc:pwx.altru.dev/log/
node tools/pwx-log.mjs publish "$LOG" "$ORIGIN" "$WITNESS"
rsync -a --exclude='.*' "$LOG/" whc:pwx.altru.dev/log/
node --input-type=module -e "import { publicTrust } from './log/devlog.mjs'; console.log(JSON.stringify(await publicTrust()))" > /tmp/pwx-public-trust.json
# The release status list loaders download whole (M4 5a): withdrawals and revocations, with proofs.
node tools/pwx-log.mjs status "$LOG" /tmp/pwx-public-trust.json
# Outside time stamp for the checkpoint (docs/TIME-STAMPS.md). Only a hash goes to FreeTSA.
node tools/pwx-log.mjs stamp "$LOG" "$ORIGIN" || echo "deploy: no FreeTSA stamp this time; the next deploy stamps the newest checkpoint"
# Bitcoin anchor for the newest stamp (OpenTimestamps), and upgrades of earlier pending proofs.
node tools/pwx-log.mjs anchor "$LOG" || echo "deploy: no OpenTimestamps step this time; the next run tries again"
rsync -a --exclude='.*' "$LOG/" whc:pwx.altru.dev/log/
# The status list's public mirror (docs/ONE-HISTORY.md): loaders cross-check it against the host.
# Pushed after the host has the list, so the host is never behind the mirror.
MIRROR=~/pwx-log-mirror
if [ -d "$MIRROR/.git" ]; then
  cp "$LOG/status.json" "$LOG/checkpoint" "$MIRROR/"
  (cd "$MIRROR" && git add status.json checkpoint && { git diff --cached --quiet || git commit -qm "pwx.altru.dev/log: status list at size $(head -2 checkpoint | tail -1)"; } && git push -q origin HEAD:main) \
    || echo "deploy: the public mirror wasn't updated; loaders use the host's list until it is"
else
  echo "deploy: no mirror clone at $MIRROR (git clone https://github.com/altrudev/pwx-log-mirror $MIRROR)"
fi
rm -rf /tmp/pwx-pkgs && mkdir -p /tmp/pwx-pkgs
node tools/pwx-log.mjs receipt "$LOG" /tmp/pwx-public-trust.json packages/notes.pwx.json /tmp/pwx-pkgs/notes.pwx.json
rm -rf /tmp/pwx-site
PWX_SITE_PACKAGES=/tmp/pwx-pkgs PWX_PUBLIC_LOG="$LOG" node tools/build-site.mjs "$SITE" /tmp/pwx-site
rsync -a --delete /tmp/pwx-site/loader/ whc:pwx.altru.dev/
rsync -a --delete /tmp/pwx-site/apps/ whc:pwx-apps.altru.dev/
for b in chromium firefox webkit; do .venv/bin/python tests/live_demo_test.py --browser "$b" | tail -1; done
