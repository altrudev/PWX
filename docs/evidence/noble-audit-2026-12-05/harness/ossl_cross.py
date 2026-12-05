"""Cross-check noble against OpenSSL 3.5 (an independent implementation) for SLH-DSA and ML-DSA.
1. OpenSSL: key from a random seed, a hedged and a deterministic signature, mutated copies.
2. noble (sandboxed): same seed -> same key? accepts OpenSSL's signature? deterministic bytes equal?
   verdict on every mutated copy; fresh signatures of its own.
3. OpenSSL: verifies noble's signatures and judges every mutated copy. Both verdicts must agree.
Usage: ossl_cross.py <alg> <keys> <mutations per key>"""
import json, os, random, subprocess, sys, tempfile

ALG, KEYS, MUTS = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
SEED_LEN = 32 if ALG.startswith("ML-DSA") else 48
W = os.path.expanduser("~/noble-audit")
rng = random.SystemRandom()
tmp = tempfile.mkdtemp(prefix="ossl-")

def sh(*a, inp=None):
    return subprocess.run(a, input=inp, capture_output=True)

def raw_pub(pem):
    der = sh("openssl", "pkey", "-pubin", "-in", pem, "-outform", "DER").stdout
    n = 1952 if ALG == "ML-DSA-65" else 32
    return der[-n:]

def sign(sk, msg, ctx, det):
    m, s = f"{tmp}/m", f"{tmp}/s"
    open(m, "wb").write(msg)
    args = ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", sk, "-in", m, "-out", s]
    if ctx: args += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    if det: args += ["-pkeyopt", "deterministic:1"]
    r = sh(*args); assert r.returncode == 0, r.stderr
    return open(s, "rb").read()

def verify(pk, msg, ctx, sig):
    m, s = f"{tmp}/vm", f"{tmp}/vs"
    open(m, "wb").write(msg); open(s, "wb").write(sig)
    args = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pk, "-in", m, "-sigfile", s]
    if ctx: args += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    return sh(*args).returncode == 0

def mutate(sig):
    s = bytearray(sig); k = rng.randrange(6)
    if k == 0: i = rng.randrange(len(s)); s[i] ^= 1 << rng.randrange(8)
    elif k == 1: i = rng.randrange(len(s)); s[i] = rng.randrange(256)
    elif k == 2: return bytes(s[:-1 - rng.randrange(8)])
    elif k == 3: return bytes(s) + bytes(1 + rng.randrange(3))
    elif k == 4: i = rng.randrange(len(s) - 16); s[i:i + 16] = bytes(16)
    else: i = rng.randrange(16 if ALG.startswith("SLH") else 48); s[i] ^= 0xFF   # R / c~ region
    return bytes(s)

cases, keys = [], []
for i in range(KEYS):
    seed = rng.randbytes(SEED_LEN)
    sk, pk = f"{tmp}/sk{i}.pem", f"{tmp}/pk{i}.pem"
    assert sh("openssl", "genpkey", "-algorithm", ALG, "-pkeyopt", "hexseed:" + seed.hex(), "-out", sk).returncode == 0
    sh("openssl", "pkey", "-in", sk, "-pubout", "-out", pk)
    msg = rng.randbytes(1 + rng.randrange(200))  # openssl pkeyutl cannot sign 0-byte input
    ctx = rng.randbytes(rng.randrange(256))
    sig = sign(sk, msg, ctx, False)
    det = sign(sk, msg, ctx, True)
    muts = [mutate(sig) for _ in range(MUTS)]
    cases.append({"id": i, "alg": ALG, "seed": seed.hex(), "pk": raw_pub(pk).hex(), "msg": msg.hex(),
                  "ctx": ctx.hex(), "sig": sig.hex(), "detSig": det.hex(), "mutations": [m.hex() for m in muts]})
    keys.append(pk)
json.dump(cases, open(f"{W}/xfer/cases.json", "w"))
r = subprocess.run([f"{W}/sandbox-x.sh", "/usr/bin/node", "ossl-noble.mjs"], capture_output=True, text=True)
assert r.returncode == 0, r.stderr[-2000:]
noble = json.load(open(f"{W}/xfer/noble.json"))
res = {"alg": ALG, "openssl": sh("openssl", "version").stdout.decode().strip(), "keys": KEYS,
       "seedSameKey": 0, "nobleAcceptsOpenssl": 0, "deterministicBytesEqual": 0, "opensslAcceptsNoble": 0,
       "opensslSelfCheck": 0, "mutations": 0, "agree": 0, "bothAcceptChanged": 0, "disagreements": []}
for c, n in zip(cases, noble):
    pk, msg, ctx = keys[c["id"]], bytes.fromhex(c["msg"]), bytes.fromhex(c["ctx"])
    res["seedSameKey"] += n["pkMatch"]; res["nobleAcceptsOpenssl"] += n["nobleOnOssl"]
    res["deterministicBytesEqual"] += n.get("detEqual", False)
    res["opensslAcceptsNoble"] += verify(pk, msg, ctx, bytes.fromhex(n["nobleSig"]))
    res["opensslSelfCheck"] += verify(pk, msg, ctx, bytes.fromhex(c["sig"]))
    for m, nv in zip(c["mutations"], n["mutVerdicts"]):
        ov = verify(pk, msg, ctx, bytes.fromhex(m)); res["mutations"] += 1
        if ov == nv:
            res["agree"] += 1
            if ov and m != c["sig"]: res["bothAcceptChanged"] += 1
        elif len(res["disagreements"]) < 10:
            res["disagreements"].append({"key": c["id"], "openssl": ov, "noble": nv, "sig": m})
print(json.dumps({k: (len(v) if isinstance(v, list) else v) for k, v in res.items()}))
os.makedirs(f"{W}/results", exist_ok=True)
json.dump(res, open(f"{W}/results/ossl-{ALG}.json", "w"), indent=1)
