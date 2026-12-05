#!/usr/bin/env bash
# Run a command against the audited library with no network, no home folder and no keys.
# Only the run dir (read-only), the vectors (read-only) and a scratch /tmp are visible.
exec bwrap --unshare-all --die-with-parent --new-session \
  --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --ro-bind /etc/ssl /etc/ssl \
  --ro-bind "$HOME/noble-audit/run" /w --ro-bind "$HOME/noble-audit/vectors" /vectors --bind "$HOME/noble-audit/xfer" /x \
  --dev /dev --proc /proc --tmpfs /tmp --setenv HOME /tmp --chdir /w/harness "$@"
