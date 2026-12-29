#!/usr/bin/env bash
# PWX audit: static checks, then every exploit in every engine.
set -u
cd "$(dirname "$0")"
SPIKE="$(cd .. && pwd)"
PY="$SPIKE/.venv/bin/python"
# The attacker site's self-signed test certificate is made locally and never committed.
[ -f attacker/key.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout attacker/key.pem -out attacker/cert.pem -days 365 -subj /CN=127.0.0.2 \
  -addext subjectAltName=IP:127.0.0.2 2>/dev/null
# A leftover server on the audit's ports would answer instead of this run's servers.
if ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.(1|2):(8100|8110|9443)\b'; then
  echo "AUDIT ERROR: a port the audit needs (8100, 8110 or 9443) is already in use; stop the old server first" >&2; exit 2
fi
(cd "$SPIKE" && node tools/build-packages.mjs >/dev/null) && node build.mjs
# Production mode (no test switches); PWX_DEV_LOG=1 only adds the dev log to the trusted logs, so the
# post-quantum test packages' key-event proofs can be checked.
(cd "$SPIKE" && PWX_DEV_LOG=1 exec node server/serve.mjs) > /tmp/pwx-audit-serve.log 2>&1 &
S1=$!
node attacker/server.mjs > /tmp/pwx-audit-attacker.log 2>&1 &
S2=$!
trap 'kill $S1 $S2 2>/dev/null' EXIT
sleep 1
kill -0 $S1 2>/dev/null && kill -0 $S2 2>/dev/null || { echo "AUDIT ERROR: a test server didn't start (see /tmp/pwx-audit-*.log)" >&2; exit 2; }
OUT=$(mktemp); exec > >(tee "$OUT") 2>&1
echo "##### static checks"
code=$(curl -s -o /tmp/key.out -w '%{http_code}' http://127.0.0.1:8100/packages/.dev-key.json)
grep -q '"d"' /tmp/key.out && echo "EXPLOITED hosted server serves the private signing key (HTTP $code, JWK with \"d\")" || echo "blocked   signing key not served (HTTP $code)"
for u in http://127.0.0.1:8100/; do
  h=$(curl -sI "$u" | grep -iE '^(x-frame-options|content-security-policy):' | tr -d '\r')
  echo "$h" | grep -qiE 'frame-ancestors|x-frame-options' && echo "blocked   $u not frameable" || echo "EXPLOITED $u can be framed by any site (clickjacking): $h"
done
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Dest: document' -H 'Sec-Fetch-Site: cross-site' http://127.0.0.1:8110/__pwx/bootstrap.html)
[ "$code" = 200 ] && echo "EXPLOITED bootstrap served as a tab (HTTP $code)" || echo "blocked   bootstrap refused as a tab (HTTP $code)"
bash host_header.sh
fail=0
for b in chromium firefox webkit; do timeout 400 $PY exploits.py --browser "$b" || fail=1; done
grep -qE '^(EXPLOITED|HARNESS ERROR)' "$OUT" && fail=1
echo ALLDONE
[ "$fail" = 0 ] || echo "AUDIT FAILED: an attack worked, or one could not run (see above)"
exit $fail
