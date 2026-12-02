# Running an independent witness for PWX (OmniWitness)

**Status: tested on the VPS against a scratch PWX log, 2026-12-02 (`spike/tests/omniwitness_interop.sh`).
Not yet run by anyone outside ALTRU.**

**Optional (2026-12-02):** PWX doesn't depend on outside witnesses ([`ONE-HISTORY.md`](ONE-HISTORY.md)).
This kit is for anyone who volunteers later; nobody is lined up to run one.

## Why

The PWX public log (`pwx.altru.dev/log`) is co-signed by witnesses. A witness signs a checkpoint
only if it extends what that witness saw before. So a log operator can't rewrite history, or
show different people different histories, without being caught. Today the only witness is
ALTRU's own. A witness counts only if **someone other than ALTRU** runs it, with a key ALTRU
never holds (M4.md section 2, LOG-SPIKE.md "Not built yet").

## What you run

[OmniWitness](https://github.com/transparency-dev/witness) from Google's transparency team
(Apache-2.0, free). PWX's log uses the same open formats (c2sp.org tlog-checkpoint,
tlog-cosignature, tlog-witness), so it works unchanged. The interop test proves it: OmniWitness
co-signs a PWX log, including a log that has grown (a consistency proof), and the PWX loader's
own checks accept its co-signature.

**Hardware:** anything always on with a public HTTPS address. A Raspberry Pi 4 or 5 at home
behind a reverse proxy, or a small VPS at another provider. It must not be one of ALTRU's
machines. Load is tiny: PWX asks for a co-signature once per deploy.

## Steps (for the operator)

1. Install Go, then build: `git clone https://github.com/transparency-dev/witness && cd witness &&
   go build ./cmd/omniwitness ./cmd/generate_keys`.
2. Make your witness key. The name is a URL-like id under a domain you control:
   `./generate_keys --origin witness.example.org --out_priv witness.sec --out_pub witness.pub`.
   Keep `witness.sec` private and backed up; **never send it to anyone**, ALTRU included.
3. Add the PWX log in `pwx.yaml`:
   ```yaml
   Logs:
     - Origin: pwx.altru.dev/log
       PublicKey: <the log's vkey, which ALTRU publishes>
       URL: https://pwx.altru.dev/log/
   ```
4. Run it: `./omniwitness --listen 127.0.0.1:8080 --private_key_path witness.sec
   --db_file witness.db --additional_logs pwx.yaml`, as a service (systemd), with HTTPS in front
   (Caddy or nginx) at, for example, `https://witness.example.org/`.
5. Send ALTRU **only** `witness.pub` and your HTTPS address. ALTRU adds them to
   `log/public-witnesses.json` and to `deploy-demo.sh`'s witness list.

Optional: also follow the public witness network's lists with `--public_witness_config_url`, so
your witness serves other logs too.

## On ALTRU's side

- Add the witness to `log/public-witnesses.json`. Keep the loader's quorum at 1 for two weeks
  while the new witness proves reliable, then raise it to 2.
- Every deploy then asks both witnesses (`pwx-log publish <dir> <origin> <url>...`).

## The public witness network (the other route)

Independent operators already run witnesses that pick up new logs from shared lists. To join,
Altru emails `participate@lists.witness-network.org` himself. The network asks for
human-to-human contact. The email gives:
- the origin line (`pwx.altru.dev/log`);
- the log's public key in vkey format (Ed25519);
- how often the log asks for co-signatures (once per deploy, a few times a month);
- which list to join (staging; production isn't open yet);
- a contact.
