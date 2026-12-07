"""Extracts the official test vectors PQX needs into tests/vectors/pqx/kat/ (gzip JSON):
NIST ACVP-Server (ML-DSA-65 and SLH-DSA-SHA2-128s keyGen, sigGen, sigVer; the external interface
in pure mode only, which is what PWX uses: no internal, external-mu or pre-hash groups) and C2SP Wycheproof (ML-DSA-65 verify and sign).
Usage: python3 tools/pqx-kat-extract.py <ACVP-Server checkout> <wycheproof checkout>
Each output records the source repository and commit so it can be re-extracted and compared."""
import gzip, json, subprocess, sys, os

acvp, wy = sys.argv[1], sys.argv[2]
OUT = os.path.join(os.path.dirname(__file__), "..", "tests", "vectors", "pqx", "kat")
os.makedirs(OUT, exist_ok=True)
commit = lambda d: subprocess.check_output(["git", "-C", d, "rev-parse", "HEAD"], text=True).strip()

def acvp_groups(name, pset):
    j = json.load(open(f"{acvp}/gen-val/json-files/{name}/internalProjection.json"))
    keep = []
    for g in j["testGroups"]:
        if g.get("parameterSet") != pset or g.get("preHash", "pure") != "pure": continue
        if g.get("externalMu"): continue
        g = {k: v for k, v in g.items()}
        g["tests"] = [{k: v for k, v in t.items() if k not in ("deferred",)} for t in g["tests"]]
        keep.append(g)
    return keep

def write(fname, obj):
    data = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    with gzip.GzipFile(os.path.join(OUT, fname), "wb", mtime=0) as f: f.write(data)   # mtime 0: reproducible bytes
    return len(data)

src_acvp = {"repo": "https://github.com/usnistgov/ACVP-Server", "commit": commit(acvp)}
src_wy = {"repo": "https://github.com/C2SP/wycheproof", "commit": commit(wy)}
sizes = {}
for pset, short in (("ML-DSA-65", "ml-dsa-65"), ("SLH-DSA-SHA2-128s", "slh-dsa-sha2-128s")):
    fam = "ML-DSA" if pset.startswith("ML") else "SLH-DSA"
    fips = "FIPS204" if fam == "ML-DSA" else "FIPS205"
    obj = {"source": src_acvp, "parameterSet": pset,
           "keyGen": acvp_groups(f"{fam}-keyGen-{fips}", pset),
           "sigGen": acvp_groups(f"{fam}-sigGen-{fips}", pset),
           "sigVer": acvp_groups(f"{fam}-sigVer-{fips}", pset)}
    sizes[f"acvp-{short}.json.gz"] = write(f"acvp-{short}.json.gz", obj)
obj = {"source": src_wy, "verify": json.load(open(f"{wy}/testvectors_v1/mldsa_65_verify_test.json")),
       "signSeed": json.load(open(f"{wy}/testvectors_v1/mldsa_65_sign_seed_test.json")),
       "signNoSeed": json.load(open(f"{wy}/testvectors_v1/mldsa_65_sign_noseed_test.json"))}
sizes["wycheproof-ml-dsa-65.json.gz"] = write("wycheproof-ml-dsa-65.json.gz", obj)
for f, n in sizes.items(): print(f"{f}: {n} bytes JSON, {os.path.getsize(os.path.join(OUT, f))} bytes gzip")
