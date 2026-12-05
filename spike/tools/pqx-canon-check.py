"""Second, independent canonicalizer for the PQX vectors (D1), written from the rules, not from
lib/pwx-verify.mjs: RFC 8785 subset (strings, safe integers, booleans, null), keys sorted by UTF-16
code units, strings escaped the ECMAScript JSON.stringify way, UTF-8 output; v1 rules also reject
lone surrogates, fractions, exponents, out-of-range integers and duplicate keys.
Usage: python3 tools/pqx-canon-check.py tests/vectors/pqx/primitives.json"""
import json, re, sys, hashlib

MAX = 2**53 - 1
class Bad(Exception): pass

def reject_float(s): raise Bad("non-integer number " + s)
def int_checked(s):
    if not re.fullmatch(r"-?(0|[1-9][0-9]*)", s): raise Bad("integer form " + s)
    n = int(s)
    if abs(n) > MAX: raise Bad("integer out of range")
    return n
def no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d: raise Bad("duplicate key " + k)
        d[k] = v
    return d

def parse(text):
    try:
        v = json.loads(text, object_pairs_hook=no_dupes, parse_float=reject_float, parse_int=int_checked,
                       parse_constant=lambda c: (_ for _ in ()).throw(Bad(c)))
    except json.JSONDecodeError as e:
        raise Bad(str(e))
    check_surrogates(v)
    return v

def check_surrogates(v):
    def lone(s):   # Python keeps lone surrogates from \u escapes as code points D800-DFFF
        return any(0xD800 <= ord(c) <= 0xDFFF for c in s)
    if isinstance(v, str):
        if lone(v): raise Bad("lone surrogate")
    elif isinstance(v, list):
        for x in v: check_surrogates(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            if lone(k): raise Bad("lone surrogate in key")
            check_surrogates(x)

ESC = {'"': '\\"', '\\': '\\\\', '\b': '\\b', '\f': '\\f', '\n': '\\n', '\r': '\\r', '\t': '\\t'}
def q(s):   # ECMAScript JSON.stringify: short escapes, other C0 controls as \u00xx, everything else raw
    return '"' + ''.join(ESC.get(c, '\\u%04x' % ord(c) if ord(c) < 0x20 else c) for c in s) + '"'

def canon(v):
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, int): return str(v)
    if isinstance(v, str): return q(v)
    if isinstance(v, list): return "[" + ",".join(canon(x) for x in v) + "]"
    keys = sorted(v, key=lambda k: k.encode("utf-16-be"))   # UTF-16 code-unit order
    return "{" + ",".join(q(k) + ":" + canon(v[k]) for k in keys) + "}"

V = json.load(open(sys.argv[1], encoding="utf-8"))
fail = 0; n = 0
def ok(cond, name):
    global fail, n
    n += 1
    if not cond: fail += 1; print("FAIL", name)
for c in V["canonical"]:
    b = canon(parse(c["input"])).encode("utf-8")
    ok(b.hex() == c["canonicalHex"], "canonical: " + c["name"])
    ok(hashlib.sha256(b).hexdigest() == c["sha256"], "sha256: " + c["name"])
for c in V["canonicalReject"]:
    try: parse(c["input"]); ok(False, "reject: " + c["name"])
    except Bad: ok(True, "reject: " + c["name"])
for s in V["statements"]:
    b = canon(s["statement"]).encode("utf-8")
    ok(b.hex() == s["canonicalHex"], "statement: " + s["domain"])
    t = s["domain"].encode()
    ok((bytes([len(t)]) + t + b).hex() == s["classicalMessageHex"], "classical message: " + s["domain"])
print(f"FAILURES {fail}" if fail else f"ALL {n} CHECKS PASS (independent canonicalizer, Python {sys.version.split()[0]})")
sys.exit(1 if fail else 0)
