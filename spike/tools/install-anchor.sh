#!/usr/bin/env bash
# Installs (or updates) an hourly systemd user timer that finishes the public log's Bitcoin
# anchors: `pwx-log.mjs anchor` asks the OpenTimestamps calendars for the Bitcoin part of pending
# proofs (blocks take a few hours), then only the stamps folder is uploaded to the live site.
#   bash tools/install-anchor.sh            (from spike/, on the VPS)
#   systemctl --user list-timers pwx-anchor.timer; journalctl --user -u pwx-anchor -n 20
#   remove: systemctl --user disable --now pwx-anchor.timer
# Keeps its own copy of the code, so switching branches in the repo doesn't change what runs.
# Only hashes leave the machine; the calendars see the VPS's IP. No keys are used.
set -eu
cd "$(dirname "$0")/.."
LOG=~/pwx-log/www; DATA=~/.local/share/pwx-anchor; APP=$DATA/app
NODE=$(command -v node) || { echo "install-anchor: node not found" >&2; exit 1; }
[ -f "$LOG/stamps/latest" ] || { echo "install-anchor: no stamps in $LOG yet (deploy first)" >&2; exit 1; }
mkdir -p "$APP"
rsync -a --delete --include='/lib/***' --include='/log/***' --include='/signer/' --include='/signer/approval.mjs' \
  --include='/tools/' --include='/tools/pwx-log.mjs' --exclude='*' ./ "$APP/"
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/pwx-anchor.service <<EOF
[Unit]
Description=PWX public log: finish OpenTimestamps (Bitcoin) anchors and upload the stamps

[Service]
Type=oneshot
ExecStart=/bin/sh -c '$NODE $APP/tools/pwx-log.mjs anchor $LOG && rsync -a --exclude=".*" $LOG/stamps/ whc:pwx.altru.dev/log/stamps/'
NoNewPrivileges=yes
EOF
cat > ~/.config/systemd/user/pwx-anchor.timer <<EOF
[Unit]
Description=Hourly: finish PWX log anchors in Bitcoin

[Timer]
OnCalendar=hourly
RandomizedDelaySec=600
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now pwx-anchor.timer >/dev/null
systemctl --user list-timers pwx-anchor.timer --no-pager | head -3
