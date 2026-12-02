#!/usr/bin/env bash
# Interop: Google's OmniWitness (github.com/transparency-dev/witness, Apache-2.0) co-signs a PWX log,
# and the PWX loader's own code accepts that co-signature. Proves an independent operator can run
# off-the-shelf OmniWitness for PWX (docs/WITNESS-KIT.md). Uses a scratch log and scratch keys.
#   bash tests/omniwitness_interop.sh            (needs Go; builds OmniWitness from source)
#   OMNIWITNESS=/path/to/omniwitness GENKEYS=/path/to/generate_keys bash tests/omniwitness_interop.sh
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d /tmp/pwx-omni-XXXX); trap 'kill ${OW:-} 2>/dev/null; rm -rf "$T"' EXIT
if [ -z "${OMNIWITNESS:-}" ]; then
  git clone -q --depth 1 https://github.com/transparency-dev/witness "$T/src"
  (cd "$T/src" && go build -o "$T/omniwitness" ./cmd/omniwitness && go build -o "$T/genkeys" ./cmd/generate_keys)
  OMNIWITNESS="$T/omniwitness"; GENKEYS="$T/genkeys"
fi
export PWX_KEYS="$T/keys" PWX_LOG_KEY=log-key.json; mkdir -p "$PWX_KEYS"
ORIGIN=example.org/pwx-interop
for k in log-key author recovery; do
  node -e 'crypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]).then(k=>crypto.subtle.exportKey("jwk",k.privateKey)).then(j=>require("fs").writeFileSync(process.argv[1],JSON.stringify(j)))' "$PWX_KEYS/$k.json"
done
# Our log: a few entries.
node tools/pwx-log.mjs init "$T/log" "$ORIGIN" >/dev/null
node tools/pwx-log.mjs key create "$T/log" "$ORIGIN" "$PWX_KEYS/author.json" "$PWX_KEYS/recovery.json" >/dev/null
# OmniWitness: its own key, and our log in its additional-logs file.
"$GENKEYS" --origin interop.witness.example --out_priv "$T/w.sec" --out_pub "$T/w.pub"
LOGVKEY=$(node --input-type=module -e "
  import { vkey, ED25519 } from './lib/pwx-note.mjs';
  import { readFileSync } from 'node:fs';
  const j = JSON.parse(readFileSync('$PWX_KEYS/log-key.json', 'utf8'));
  console.log(await vkey('$ORIGIN', ED25519, j.x.replace(/-/g, '+').replace(/_/g, '/') + '='));")
printf 'Logs:\n  - Origin: %s\n    PublicKey: %s\n    URL: file://%s/log/\n' "$ORIGIN" "$LOGVKEY" "$T" > "$T/logs.yaml"
"$OMNIWITNESS" --listen 127.0.0.1:8197 --metrics_listen 127.0.0.1:8196 --private_key_path "$T/w.sec" --db_file "$T/w.db" \
  --additional_logs "$T/logs.yaml" > "$T/ow.log" 2>&1 & OW=$!
for i in $(seq 1 30); do curl -s -o /dev/null http://127.0.0.1:8196/metrics && break; sleep 0.5; done; sleep 1
# Our publisher asks it to co-sign (c2sp.org/tlog-witness), twice: a first checkpoint, then a grown log.
node tools/pwx-log.mjs publish "$T/log" "$ORIGIN" http://127.0.0.1:8197/
node tools/pwx-log.mjs key rotate "$T/log" "$ORIGIN" "$PWX_KEYS/author.json" "$PWX_KEYS/recovery.json" >/dev/null
node tools/pwx-log.mjs publish "$T/log" "$ORIGIN" http://127.0.0.1:8197/
# The loader's own checks accept OmniWitness's co-signature, and the status list built on it.
# vkey: <name>+<hash>+<base64 of type byte and key>; the base64 part can itself contain "+".
WKEY=$(node -e 'const v=require("fs").readFileSync(process.argv[1],"utf8").trim();const b=Buffer.from(v.split("+").slice(2).join("+"),"base64");if(b[0]!==4)throw new Error("expected a cosignature/v1 key");console.log(b.subarray(1).toString("base64"))' "$T/w.pub")
printf '{"origin":"%s","log":{"name":"%s","key":"%s"},"witnesses":[{"name":"interop.witness.example","key":"%s"}],"quorum":1}' \
  "$ORIGIN" "$ORIGIN" "$(node -e 'const j=require(process.argv[1]);console.log(j.x.replace(/-/g,"+").replace(/_/g,"/")+"=")' "$PWX_KEYS/log-key.json")" "$WKEY" > "$T/trust.json"
node tools/pwx-log.mjs status "$T/log" "$T/trust.json" "$T/status.json"
node --input-type=module -e "
  import { checkStatus } from './lib/pwx-status.mjs';
  import { readFileSync } from 'node:fs';
  const v = await checkStatus(JSON.parse(readFileSync('$T/status.json', 'utf8')), [JSON.parse(readFileSync('$T/trust.json', 'utf8'))]);
  if (v.size !== 2 || v.keyEvents.length !== 2) throw new Error('unexpected status ' + JSON.stringify(v));
  console.log('OK   OmniWitness co-signed a PWX log (size ' + v.size + '), and the loader checks accept it');"
