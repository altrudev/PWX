// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// RFC 3161 time stamps: ask a time-stamp authority (FreeTSA) to vouch that a SHA-256 hash
// existed at a time, and check the tokens it returns. Only the hash leaves the machine.
// Plain JS on WebCrypto, so the same code runs in Node (the log host) and in the loader.
//
// Ported from Lullwire Band's internal/tsa (Go), which Altru licensed to PWX under Apache-2.0
// on 2026-11-30. A token is CMS SignedData (RFC 5652) over a TSTInfo. verifyToken checks the
// structure, the hash, the signed attributes (content type, message digest, signing
// certificate), the signature, and the signer's chain to a pinned root at the token's own time,
// so a token stays good after the authority's certificate expires.
import * as A from "./pwx-asn1.mjs";

const { T } = A;
const subtle = globalThis.crypto.subtle;

export const FREETSA_URL = "https://freetsa.org/tsr";

// FreeTSA's root, as freetsa.org publishes it (cacert.pem). SHA-256 of the PEM file:
// 2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438; of the DER certificate:
// a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc. RSA 4096, valid 2016–2041.
// The time-stamping certificate it issued in February 2026 is P-384, valid until 2040.
export const FREETSA_ROOT_PEM = `-----BEGIN CERTIFICATE-----
MIIH/zCCBeegAwIBAgIJAMHphhYNqOmAMA0GCSqGSIb3DQEBDQUAMIGVMREwDwYD
VQQKEwhGcmVlIFRTQTEQMA4GA1UECxMHUm9vdCBDQTEYMBYGA1UEAxMPd3d3LmZy
ZWV0c2Eub3JnMSIwIAYJKoZIhvcNAQkBFhNidXNpbGV6YXNAZ21haWwuY29tMRIw
EAYDVQQHEwlXdWVyemJ1cmcxDzANBgNVBAgTBkJheWVybjELMAkGA1UEBhMCREUw
HhcNMTYwMzEzMDE1MjEzWhcNNDEwMzA3MDE1MjEzWjCBlTERMA8GA1UEChMIRnJl
ZSBUU0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9y
ZzEiMCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJ
V3VlcnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFMIICIjANBgkq
hkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtgKODjAy8REQ2WTNqUudAnjhlCrpE6ql
mQfNppeTmVvZrH4zutn+NwTaHAGpjSGv4/WRpZ1wZ3BRZ5mPUBZyLgq0YrIfQ5Fx
0s/MRZPzc1r3lKWrMR9sAQx4mN4z11xFEO529L0dFJjPF9MD8Gpd2feWzGyptlel
b+PqT+++fOa2oY0+NaMM7l/xcNHPOaMz0/2olk0i22hbKeVhvokPCqhFhzsuhKsm
q4Of/o+t6dI7sx5h0nPMm4gGSRhfq+z6BTRgCrqQG2FOLoVFgt6iIm/BnNffUr7V
DYd3zZmIwFOj/H3DKHoGik/xK3E82YA2ZulVOFRW/zj4ApjPa5OFbpIkd0pmzxzd
EcL479hSA9dFiyVmSxPtY5ze1P+BE9bMU1PScpRzw8MHFXxyKqW13Qv7LWw4sbk3
SciB7GACbQiVGzgkvXG6y85HOuvWNvC5GLSiyP9GlPB0V68tbxz4JVTRdw/Xn/XT
FNzRBM3cq8lBOAVt/PAX5+uFcv1S9wFE8YjaBfWCP1jdBil+c4e+0tdywT2oJmYB
BF/kEt1wmGwMmHunNEuQNzh1FtJY54hbUfiWi38mASE7xMtMhfj/C4SvapiDN837
gYaPfs8x3KZxbX7C3YAsFnJinlwAUss1fdKar8Q/YVs7H/nU4c4Ixxxz4f67fcVq
M2ITKentbCMCAwEAAaOCAk4wggJKMAwGA1UdEwQFMAMBAf8wDgYDVR0PAQH/BAQD
AgHGMB0GA1UdDgQWBBT6VQ2MNGZRQ0z357OnbJWveuaklzCBygYDVR0jBIHCMIG/
gBT6VQ2MNGZRQ0z357OnbJWveuakl6GBm6SBmDCBlTERMA8GA1UEChMIRnJlZSBU
U0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9yZzEi
MCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJV3Vl
cnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFggkAwemGFg2o6YAw
MwYDVR0fBCwwKjAooCagJIYiaHR0cDovL3d3dy5mcmVldHNhLm9yZy9yb290X2Nh
LmNybDCBzwYDVR0gBIHHMIHEMIHBBgorBgEEAYHyJAEBMIGyMDMGCCsGAQUFBwIB
FidodHRwOi8vd3d3LmZyZWV0c2Eub3JnL2ZyZWV0c2FfY3BzLmh0bWwwMgYIKwYB
BQUHAgEWJmh0dHA6Ly93d3cuZnJlZXRzYS5vcmcvZnJlZXRzYV9jcHMucGRmMEcG
CCsGAQUFBwICMDsaOUZyZWVUU0EgdHJ1c3RlZCB0aW1lc3RhbXBpbmcgU29mdHdh
cmUgYXMgYSBTZXJ2aWNlIChTYWFTKTA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUH
MAGGG2h0dHA6Ly93d3cuZnJlZXRzYS5vcmc6MjU2MDANBgkqhkiG9w0BAQ0FAAOC
AgEAaK9+v5OFYu9M6ztYC+L69sw1omdyli89lZAfpWMMh9CRmJhM6KBqM/ipwoLt
nxyxGsbCPhcQjuTvzm+ylN6VwTMmIlVyVSLKYZcdSjt/eCUN+41K7sD7GVmxZBAF
ILnBDmTGJmLkrU0KuuIpj8lI/E6Z6NnmuP2+RAQSHsfBQi6sssnXMo4HOW5gtPO7
gDrUpVXID++1P4XndkoKn7Svw5n0zS9fv1hxBcYIHPPQUze2u30bAQt0n0iIyRLz
aWuhtpAtd7ffwEbASgzB7E+NGF4tpV37e8KiA2xiGSRqT5ndu28fgpOY87gD3ArZ
DctZvvTCfHdAS5kEO3gnGGeZEVLDmfEsv8TGJa3AljVa5E40IQDsUXpQLi8G+UC4
1DWZu8EVT4rnYaCw1VX7ShOR1PNCCvjb8S8tfdudd9zhU3gEB0rxdeTy1tVbNLXW
99y90xcwr1ZIDUwM/xQ/noO8FRhm0LoPC73Ef+J4ZBdrvWwauF3zJe33d4ibxEcb
8/pz5WzFkeixYM2nsHhqHsBKw7JPouKNXRnl5IAE1eFmqDyC7G/VT7OF669xM6hb
Ut5G21JE4cNK6NNucS+fzg1JPX0+3VhsYZjj7D5uljRvQXrJ8iHgr/M6j2oLHvTA
I2MLdq2qjZFDOCXsxBxJpbmLGBx9ow6ZerlUxzws2AWv2pk=
-----END CERTIFICATE-----`;
export const FREETSA_ROOT_DER_SHA256 = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc";
export const freeTSARoots = () => A.pemToDer(FREETSA_ROOT_PEM);

export class TSAError extends Error {}
const fail = (why) => { throw new TSAError("tsa: " + why); };

const OID = {
  sha1: "1.3.14.3.2.26", sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", sha512: "2.16.840.1.101.3.4.2.3",
  signedData: "1.2.840.113549.1.7.2", tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3", messageDigest: "1.2.840.113549.1.9.4",
  signingCert: "1.2.840.113549.1.9.16.2.12", signingCertV2: "1.2.840.113549.1.9.16.2.47",
  rsa: "1.2.840.113549.1.1.1", rsa256: "1.2.840.113549.1.1.11", rsa384: "1.2.840.113549.1.1.12", rsa512: "1.2.840.113549.1.1.13",
  ec: "1.2.840.10045.2.1", ecdsa256: "1.2.840.10045.4.3.2", ecdsa384: "1.2.840.10045.4.3.3", ecdsa512: "1.2.840.10045.4.3.4",
  p256: "1.2.840.10045.3.1.7", p384: "1.3.132.0.34", p521: "1.3.132.0.35",
  basicConstraints: "2.5.29.19", keyUsage: "2.5.29.15", extKeyUsage: "2.5.29.37", timeStamping: "1.3.6.1.5.5.7.3.8",
};
const HASHES = { [OID.sha256]: "SHA-256", [OID.sha384]: "SHA-384", [OID.sha512]: "SHA-512" };
const CURVES = { [OID.p256]: ["P-256", 32], [OID.p384]: ["P-384", 48], [OID.p521]: ["P-521", 66] };
const SIGS = {
  [OID.ecdsa256]: ["ECDSA", "SHA-256"], [OID.ecdsa384]: ["ECDSA", "SHA-384"], [OID.ecdsa512]: ["ECDSA", "SHA-512"],
  [OID.rsa256]: ["RSA", "SHA-256"], [OID.rsa384]: ["RSA", "SHA-384"], [OID.rsa512]: ["RSA", "SHA-512"],
};

const digest = async (hash, data) => new Uint8Array(await subtle.digest(hash, data));
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// ---------- request ----------

// request(sum): a request for a SHA-256 hash with a fresh 64-bit nonce, asking for the signer's
// certificate in the token. Returns { der, nonce } (nonce as a BigInt).
export function request(sum) {
  if (!(sum instanceof Uint8Array) || sum.length !== 32) fail("the hash must be SHA-256 (32 bytes)");
  let nonce = 0n;
  while (nonce === 0n) nonce = BigInt("0x" + hex(globalThis.crypto.getRandomValues(new Uint8Array(8))));
  const der = A.encSeq(A.encInt(1), A.encSeq(A.encAlg(OID.sha256), A.encOctets(sum)), A.encInt(nonce), A.encBool(true));
  return { der, nonce };
}

// ---------- certificates ----------

// Just enough X.509 for a time-stamp chain.
export function parseCert(der) {
  const top = new A.Seq(A.readAll(der));
  const tbsE = top.next(T.SEQ, "certificate body"), outerAlg = A.algId(top.next(T.SEQ, "signature algorithm"));
  const sig = A.bits(top.next(T.BITS, "signature"));
  top.done();
  const t = new A.Seq(tbsE);
  const v = t.opt(T.C0);
  if (v) { const k = A.kids(v); if (k.length !== 1 || A.smallInt(k[0]) !== 2) fail("only X.509 v3 certificates"); }
  else fail("only X.509 v3 certificates");
  const serial = A.int(t.next(T.INT, "serial"));
  const innerAlg = A.algId(t.next(T.SEQ, "signature algorithm"));
  const issuer = A.raw(t.next(T.SEQ, "issuer"));
  const val = new A.Seq(t.next(T.SEQ, "validity"));
  const nb = val.k[val.i++], na = val.k[val.i++];
  val.done();
  if (!nb || !na) fail("bad validity");
  const notBefore = A.time(nb), notAfter = A.time(na);
  const subject = A.raw(t.next(T.SEQ, "subject"));
  const spkiE = t.next(T.SEQ, "public key");
  t.opt(0x81); t.opt(0x82);                       // issuer and subject unique IDs: not used
  const extW = t.opt(T.C3);
  t.done();
  if (innerAlg.oid !== outerAlg.oid || !sameParams(innerAlg, outerAlg)) fail("the certificate names two signature algorithms");

  const sp = new A.Seq(spkiE);
  const keyAlg = A.algId(sp.next(T.SEQ, "key algorithm"));
  A.bits(sp.next(T.BITS, "public key"));
  sp.done();

  const ext = new Map();
  if (extW) {
    const k = A.kids(extW);
    if (k.length !== 1) fail("bad extensions");
    for (const e of A.kids(A.expect(k[0], T.SEQ))) {
      const s = new A.Seq(e);
      const id = A.oid(s.next(T.OID, "extension"));
      const critE = s.opt(T.BOOL), crit = critE ? A.bool(critE) : false;
      if (critE && !crit) fail("a default value is encoded");
      const value = A.octets(s.next(T.OCTETS, "extension value"));
      s.done();
      if (ext.has(id)) fail("an extension appears twice");
      ext.set(id, { crit, value });
    }
  }
  for (const [id, e] of ext) {
    if (e.crit && ![OID.basicConstraints, OID.keyUsage, OID.extKeyUsage].includes(id)) fail("unknown critical extension " + id);
  }
  return { der, tbs: A.raw(tbsE), sigAlg: outerAlg, sig, serial, issuer, subject, notBefore, notAfter, spki: A.raw(spkiE), keyAlg, ext };
}

function sameParams(a, b) {
  if (a.params === null || b.params === null) return a.params === b.params;
  return eq(A.raw(a.params), A.raw(b.params));
}

function isCA(c) {
  const bc = c.ext.get(OID.basicConstraints);
  if (!bc) return false;
  const s = new A.Seq(A.readAll(bc.value));
  const ca = s.opt(T.BOOL), ok = ca ? A.bool(ca) : false;
  if (ca && !ok) fail("a default value is encoded");
  s.opt(T.INT); s.done();                            // pathLenConstraint: the chain is at most 5 deep anyway
  return ok;
}

function keyUsage(c) {
  const ku = c.ext.get(OID.keyUsage);
  return ku ? A.bitList(A.readAll(ku.value)) : null;
}

// RFC 3161 2.3: the authority's certificate has exactly one extended key usage, time stamping,
// and the extension is critical.
function isTimeStamper(c) {
  const e = c.ext.get(OID.extKeyUsage);
  if (!e || !e.crit) return false;
  const k = A.kids(A.expect(A.readAll(e.value), T.SEQ));
  return k.length === 1 && A.oid(k[0]) === OID.timeStamping;
}

// Verify data was signed by the key in cert (an SPKI), with the given algorithm and hash.
async function verifyWith(cert, kind, hash, sig, data) {
  if (kind === "RSA") {
    if (cert.keyAlg.oid !== OID.rsa || !A.plainParams(cert.keyAlg)) return false;
    const key = await subtle.importKey("spki", cert.spki, { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
    return subtle.verify("RSASSA-PKCS1-v1_5", key, sig, data);
  }
  if (cert.keyAlg.oid !== OID.ec || !cert.keyAlg.params || cert.keyAlg.params.tag !== T.OID) return false;
  const curve = CURVES[A.oid(cert.keyAlg.params)];
  if (!curve) return false;
  const rawSig = ecdsaRaw(sig, curve[1]);
  if (!rawSig) return false;
  const key = await subtle.importKey("spki", cert.spki, { name: "ECDSA", namedCurve: curve[0] }, false, ["verify"]);
  return subtle.verify({ name: "ECDSA", hash }, key, rawSig, data);
}

// DER ECDSA-Sig-Value { r, s } to WebCrypto's fixed-width r||s; null if malformed.
function ecdsaRaw(der, n) {
  try {
    const s = new A.Seq(A.readAll(der));
    const r = A.int(s.next(T.INT)), v = A.int(s.next(T.INT));
    s.done();
    const lim = 1n << BigInt(8 * n);
    if (r <= 0n || v <= 0n || r >= lim || v >= lim) return null;
    const out = new Uint8Array(2 * n);
    const put = (x, off) => { for (let i = n - 1; i >= 0; i--) { out[off + i] = Number(x & 0xffn); x >>= 8n; } };
    put(r, 0); put(v, n);
    return out;
  } catch { return null; }
}

async function certSignedBy(cert, issuer) {
  const s = SIGS[cert.sigAlg.oid];
  if (!s) return false;
  if (s[0] === "RSA" ? !(cert.sigAlg.params && A.plainParams(cert.sigAlg)) : cert.sigAlg.params !== null) return false;
  try { return await verifyWith(issuer, s[0], s[1], cert.sig, cert.tbs); } catch { return false; }
}

const validAt = (c, t) => c.notBefore <= t && t <= c.notAfter;

// The chain from signer to one of the pinned roots, every certificate valid at time t.
async function checkChain(signer, others, roots, t) {
  let cur = signer;
  for (let depth = 0; depth < 5; depth++) {
    if (!validAt(cur, t)) fail("a certificate in the chain wasn't valid at the stamp's time");
    if (roots.some((r) => eq(r.der, cur.der))) return;
    let next = null;
    for (const cand of [...roots, ...others]) {      // the pinned roots first
      if (cand === cur || !eq(cand.subject, cur.issuer)) continue;
      const isRoot = roots.includes(cand);
      if (!isRoot && !isCA(cand)) continue;
      const ku = keyUsage(cand);
      if (ku && !ku.has(5)) continue;                // keyCertSign
      if (await certSignedBy(cur, cand)) { next = cand; break; }
    }
    if (!next) fail("the signer isn't a time-stamp authority under the pinned root");
    cur = next;
  }
  fail("the certificate chain is too long");
}

// ---------- tokens ----------

// parseResponse(resp, sum, nonce, roots): a TimeStampResp that grants a token for sum, answering
// the request with this nonce. Returns the verified stamp.
export async function parseResponse(resp, sum, nonce, roots = freeTSARoots()) {
  let tokenE;
  try {
    const s = new A.Seq(A.readAll(resp));
    const st = new A.Seq(s.next(T.SEQ, "status"));
    const status = A.smallInt(st.next(T.INT, "status"));
    st.opt(T.SEQ); st.opt(T.BITS); st.done();
    if (status !== 0 && status !== 1) fail(`refused (status ${status})`);
    tokenE = s.opt(T.SEQ);
    s.done();
  } catch (e) { if (e instanceof TSAError) throw e; fail("unreadable response"); }
  if (!tokenE) fail("granted but no token");
  return verify(A.raw(tokenE).slice(), sum, nonce, roots);
}

// verifyToken(token, sum, roots): a stored token, checked against the hash it should stamp.
export const verifyToken = (token, sum, roots = freeTSARoots()) => verify(token, sum, null, roots);

export const MAX_TOKEN = 64 * 1024;

async function verify(token, sum, nonce, rootDers) {
  if (!(sum instanceof Uint8Array) || sum.length !== 32) fail("the hash must be SHA-256 (32 bytes)");
  if (!(token instanceof Uint8Array) || token.length > MAX_TOKEN) fail("the token is too large");
  try {
    return await verifyInner(token, sum, nonce, rootDers);
  } catch (e) {
    if (e instanceof TSAError) throw e;
    if (e instanceof A.DerError) fail("malformed token (" + e.message + ")");
    throw e;
  }
}

async function verifyInner(token, sum, nonce, rootDers) {
  const roots = rootDers.map(parseCert);
  // ContentInfo { signedData, [0] EXPLICIT SignedData }
  const ci = new A.Seq(A.readAll(token));
  if (A.oid(ci.next(T.OID, "content type")) !== OID.signedData) fail("the token isn't signed data");
  const w = ci.next(T.C0, "content"); ci.done();
  const wk = A.kids(w);
  if (wk.length !== 1) fail("unreadable signed data");
  const sd = new A.Seq(wk[0]);
  if (A.smallInt(sd.next(T.INT, "version")) !== 3) fail("the token isn't a time stamp");
  const digestAlgs = A.kids(sd.next(T.SET, "digest algorithms")).map(A.algId);
  const eci = new A.Seq(sd.next(T.SEQ, "content"));
  if (A.oid(eci.next(T.OID, "content type")) !== OID.tstInfo) fail("the token isn't a time stamp");
  const ew = eci.next(T.C0, "time-stamp content"); eci.done();
  const ek = A.kids(ew);
  if (ek.length !== 1) fail("unreadable time-stamp content");
  const content = A.octets(ek[0]);
  const certsE = sd.opt(T.C0);
  if (sd.peek(T.C1)) fail("unexpected CRLs");     // one form only: tokens carry none
  const sis = A.kids(sd.next(T.SET, "signer infos"));
  sd.done();
  if (sis.length !== 1) fail("the token must have exactly one signer");

  // SignerInfo
  const si = new A.Seq(sis[0]);
  if (A.smallInt(si.next(T.INT, "signer version")) !== 1) fail("unsupported signer identifier");
  const sid = new A.Seq(si.next(T.SEQ, "signer identifier"));
  const sidIssuer = A.raw(sid.next(T.SEQ, "issuer")), sidSerial = A.int(sid.next(T.INT, "serial")); sid.done();
  const dAlg = A.algId(si.next(T.SEQ, "digest algorithm"));
  const attrsE = si.opt(T.C0);
  if (!attrsE) fail("no signed attributes");
  const sAlg = A.algId(si.next(T.SEQ, "signature algorithm"));
  const signature = A.octets(si.next(T.OCTETS, "signature"));
  if (si.peek(T.C1)) fail("unexpected unsigned attributes");
  si.done();

  // One form only: the digest list repeats the signer's digest byte for byte; ECDSA has no
  // parameters, RSA has NULL ones.
  if (digestAlgs.length !== 1 || !A.plainParams(dAlg) || !eq(digestAlgs[0].der, dAlg.der)) fail("unexpected digest algorithms");
  if (SIGS[sAlg.oid]?.[0] === "ECDSA" ? sAlg.params !== null : !(sAlg.params && A.plainParams(sAlg))) fail("unexpected signature algorithm parameters");
  const dh = HASHES[dAlg.oid];
  if (!dh) fail("unsupported digest");

  // TSTInfo
  const info = new A.Seq(A.readAll(content));
  if (A.smallInt(info.next(T.INT, "version")) !== 1) fail("unreadable time-stamp info");
  A.oid(info.next(T.OID, "policy"));
  const mi = new A.Seq(info.next(T.SEQ, "message imprint"));
  const miAlg = A.algId(mi.next(T.SEQ, "hash algorithm")), hashed = A.octets(mi.next(T.OCTETS, "hash")); mi.done();
  const serial = A.int(info.next(T.INT, "serial number"));
  const genTime = A.time(info.next(T.GEN, "time"));
  info.opt(T.SEQ);                                // accuracy
  const ord = info.opt(T.BOOL);
  if (ord && !A.bool(ord)) fail("a default value is encoded");
  const tokNonce = info.opt(T.INT);
  info.opt(T.C0);                                 // TSA name
  const exts = info.opt(T.C1);
  info.done();
  if (exts) for (const x of A.kids(exts)) {
    const xs = new A.Seq(x); A.oid(xs.next(T.OID)); const c = xs.opt(T.BOOL);
    if (c) { if (A.bool(c)) fail("unknown critical time-stamp extension"); fail("a default value is encoded"); }
    A.octets(xs.next(T.OCTETS)); xs.done();
  }
  if (miAlg.oid !== OID.sha256 || !A.plainParams(miAlg) || !eq(hashed, sum)) fail("the token stamps a different hash");
  if (nonce !== null && (!tokNonce || A.int(tokNonce) !== nonce)) fail("the token answers a different request (nonce)");

  // Certificates; find the signer.
  const certs = certsE ? A.kids(certsE).map((e) => parseCert(A.raw(A.expect(e, T.SEQ, "certificate")).slice())) : [];
  for (let i = 0; i < certs.length; i++) for (let j = 0; j < i; j++) if (eq(certs[i].der, certs[j].der)) fail("a certificate appears twice");
  const signer = certs.find((c) => eq(c.issuer, sidIssuer) && c.serial === sidSerial);
  if (!signer) fail("the signer's certificate isn't in the token");
  const others = certs.filter((c) => c !== signer);

  // Signed attributes: what is signed is their DER with the SET tag.
  const signed = A.concat([new Uint8Array([T.SET]), A.raw(attrsE).subarray(1)]);
  let gotType = false, gotDigest = false, gotCert = false;
  const seen = new Set();
  for (const a of A.kids(A.readAll(signed))) {
    const s = new A.Seq(a);
    const type = A.oid(s.next(T.OID, "attribute type"));
    const vals = A.kids(s.next(T.SET, "attribute values")); s.done();
    if (seen.has(type)) fail("a signed attribute appears twice");
    seen.add(type);
    if (type === OID.contentType || type === OID.messageDigest || type === OID.signingCert || type === OID.signingCertV2) {
      if (vals.length !== 1) fail("a signed attribute must have one value");
    }
    if (type === OID.contentType) {
      if (A.oid(vals[0]) !== OID.tstInfo) fail("wrong content type");
      gotType = true;
    } else if (type === OID.messageDigest) {
      if (!eq(A.octets(vals[0]), await digest(dh, content))) fail("the signed digest doesn't match the time-stamp content");
      gotDigest = true;
    } else if (type === OID.signingCert || type === OID.signingCertV2) {
      if (!(await signingCertMatches(type, vals[0], signer))) fail("the signing-certificate attribute names another certificate");
      gotCert = true;
    }
  }
  if (!gotType || !gotDigest || !gotCert) fail("a required signed attribute is missing");

  // The signature.
  let kind, hash;
  if (SIGS[sAlg.oid]) [kind, hash] = SIGS[sAlg.oid];
  else if (sAlg.oid === OID.rsa) [kind, hash] = ["RSA", dh];
  else fail("unsupported signature algorithm");
  let ok = false;
  try { ok = await verifyWith(signer, kind, hash, signature, signed); } catch { ok = false; }
  if (!ok) fail("the signature doesn't match");

  // The signer: a time-stamp authority, chained to a pinned root, at the stamp's time.
  if (!isTimeStamper(signer)) fail("the signer isn't a time-stamp authority (extended key usage)");
  const ku = keyUsage(signer);
  if (ku && !ku.has(0) && !ku.has(1)) fail("the signer's key isn't for signatures");
  await checkChain(signer, others, roots, genTime);
  // tstInfo: the signed bytes. Re-encodings of a token (certificate order, ECDSA s or n-s) keep
  // them, so stamps chain on these, not on the token's bytes.
  return { time: genTime, serial, token, tstInfo: content.slice() };
}

async function signingCertMatches(type, value, cert) {
  // SigningCertificate(V2) ::= SEQUENCE { certs SEQUENCE OF ESSCertID(v2), policies OPTIONAL }
  const outer = new A.Seq(value);
  const list = A.kids(outer.next(T.SEQ, "certificate list"));
  outer.opt(T.SEQ); outer.done();
  if (list.length === 0) return false;
  const id = new A.Seq(list[0]);
  let hash = "SHA-1";
  if (type === OID.signingCertV2) {
    hash = "SHA-256";
    if (id.peek(T.SEQ)) {
      const alg = A.algId(id.next(T.SEQ));
      if (!HASHES[alg.oid] || !A.plainParams(alg)) return false;
      hash = HASHES[alg.oid];
    }
  }
  const h = A.octets(id.next(T.OCTETS, "certificate hash"));
  id.opt(T.SEQ); id.done();
  return eq(h, await digest(hash, cert.der));
}

// ---------- client ----------

const MAX_RESPONSE = 64 * 1024;

// stamp(sum, opts): ask the authority for a time stamp on sum and check the answer.
// opts: { url, roots, fetch, timeoutMs }. No redirects, 64 KB cap, 20 s timeout.
export async function stamp(sum, { url = FREETSA_URL, roots = freeTSARoots(), fetch = globalThis.fetch, timeoutMs = 20000 } = {}) {
  const { der, nonce } = request(sum);
  const res = await fetch(url, {
    method: "POST", body: der, redirect: "error", headers: { "Content-Type": "application/timestamp-query" },
    signal: AbortSignal.timeout(timeoutMs), credentials: "omit", referrerPolicy: "no-referrer",
  });
  if (res.status !== 200) fail(`${url} answered ${res.status}`);
  const len = Number(res.headers.get("content-length") ?? 0);
  if (len > MAX_RESPONSE) fail("response too large");
  const chunks = [];
  let total = 0;
  const reader = res.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_RESPONSE) { await reader.cancel(); fail("response too large"); }
    chunks.push(value);
  }
  return parseResponse(A.concat(chunks), sum, nonce, roots);
}
