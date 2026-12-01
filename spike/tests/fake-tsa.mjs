// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// A fake RFC 3161 time-stamp authority for tests (after Lullwire Band's tsatest): it builds
// real-shaped tokens under a throwaway root, and can misbehave in each way a client must refuse.
import { generateKeyPairSync, sign, createHash } from "node:crypto";
import * as A from "../lib/pwx-asn1.mjs";

const OID = {
  sha1: "1.3.14.3.2.26", sha256: "2.16.840.1.101.3.4.2.1", sha512: "2.16.840.1.101.3.4.2.3",
  signedData: "1.2.840.113549.1.7.2", tstInfo: "1.2.840.113549.1.9.16.1.4", data: "1.2.840.113549.1.7.1",
  contentType: "1.2.840.113549.1.9.3", messageDigest: "1.2.840.113549.1.9.4",
  signingCert: "1.2.840.113549.1.9.16.2.12", signingCertV2: "1.2.840.113549.1.9.16.2.47",
  ecdsa256: "1.2.840.10045.4.3.2", rsa256: "1.2.840.113549.1.1.11",
  basicConstraints: "2.5.29.19", keyUsage: "2.5.29.15", extKeyUsage: "2.5.29.37",
  timeStamping: "1.3.6.1.5.5.7.3.8", codeSigning: "1.3.6.1.5.5.7.3.3", cn: "2.5.4.3", policy: "1.2.3.4.1",
};
const DAY = 86400000;
const name = (cn) => A.encSeq(A.encSet(A.encSeq(A.encOid(OID.cn), A.enc(A.T.UTF8, new TextEncoder().encode(cn)))));
const ext = (id, crit, value) => A.encSeq(A.encOid(id), ...(crit ? [A.encBool(true)] : []), A.encOctets(value));
const sha = (alg, b) => new Uint8Array(createHash(alg).update(b).digest());

export function newKey(kind = "ec") {
  const k = kind === "rsa" ? generateKeyPairSync("rsa", { modulusLength: 2048 }) : generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { kind, priv: k.privateKey, spki: new Uint8Array(k.publicKey.export({ type: "spki", format: "der" })) };
}

const sigAlgFor = (key) => (key.kind === "rsa" ? A.encAlg(OID.rsa256) : A.encAlg(OID.ecdsa256, null));
const signWith = (key, data) => new Uint8Array(sign("sha256", data, key.priv));

// cert(o): a certificate. o: { subject, issuer, key (subject's), signer (issuer's key), serial,
// from, to, ca, eku: "ts" | "ts-noncrit" | "none" | "two" | "code", ku: [bits] | null, extraExt }
export function cert(o) {
  const exts = [];
  if (o.ca !== undefined) exts.push(ext(OID.basicConstraints, true, o.ca ? A.encSeq(A.encBool(true)) : A.encSeq()));
  if (o.ku) {
    const byte = o.ku.reduce((v, b) => v | (0x80 >> b), 0);
    let unused = 0; while (unused < 7 && !(byte & (1 << unused))) unused++;
    exts.push(ext(OID.keyUsage, true, A.enc(A.T.BITS, [unused, byte])));
  }
  const eku = { ts: [true, [OID.timeStamping]], "ts-noncrit": [false, [OID.timeStamping]], two: [true, [OID.timeStamping, OID.codeSigning]], code: [true, [OID.codeSigning]] }[o.eku];
  if (eku) exts.push(ext(OID.extKeyUsage, eku[0], A.encSeq(...eku[1].map(A.encOid))));
  if (o.extraExt) exts.push(o.extraExt);
  const tbs = A.encSeq(
    A.enc(A.T.C0, A.encInt(2)), A.encInt(o.serial ?? 1), sigAlgFor(o.signer), name(o.issuer),
    A.encSeq(A.encTime(o.from, A.T.UTC), A.encTime(o.to, A.T.UTC)), name(o.subject), o.key.spki,
    ...(exts.length ? [A.enc(A.T.C3, A.encSeq(...exts))] : []));
  return A.encSeq(tbs, sigAlgFor(o.signer), A.encBits(signWith(o.signer, tbs)));
}

// A throwaway authority: root -> tsa (optionally root -> inter -> tsa).
export function authority({ now = Date.now(), tsaKind = "ec", inter = false, interCA = true, eku = "ts", tsaFrom, tsaTo, ku = [0] } = {}) {
  const rootKey = newKey("ec"), tsaKey = newKey(tsaKind);
  const root = cert({ subject: "Fake Root", issuer: "Fake Root", key: rootKey, signer: rootKey, from: now - 3650 * DAY, to: now + 3650 * DAY, ca: true, ku: [5, 6] });
  let issuerName = "Fake Root", issuerKey = rootKey, chain = [];
  if (inter) {
    const interKey = newKey("ec");
    const ic = cert({ subject: "Fake Inter", issuer: "Fake Root", key: interKey, signer: rootKey, serial: 2, from: now - 365 * DAY, to: now + 365 * DAY, ca: interCA, ku: [5] });
    chain.push(ic); issuerName = "Fake Inter"; issuerKey = interKey;
  }
  const tsaCert = cert({ subject: "Fake TSA", issuer: issuerName, key: tsaKey, signer: issuerKey, serial: 7,
    from: tsaFrom ?? now - 30 * DAY, to: tsaTo ?? now + 30 * DAY, ca: false, eku, ku });
  return { root, rootKey, tsaKey, tsaCert, chain, issuerName, now };
}

// token(auth, sum, o): a token for sum. Knobs (all optional): time, nonce, imprintAlg, sum2
// (stamp another hash), sdVersion, siVersion, digestOid, signedAttrs (override list),
// dupAttr, noCertAttr, certAttrV1, wrongDigest, wrongType, primitiveAttrs, primitiveCerts,
// twoSigners, noCerts, extraCertsFirst, badSig, sigOid, tstVersion.
export function token(auth, sum, o = {}) {
  const time = o.time ?? auth.now;
  const imprint = A.encSeq(A.encAlg(o.imprintAlg ?? OID.sha256), A.encOctets(o.sum2 ?? sum));
  const tst = A.encSeq(A.encInt(o.tstVersion ?? 1), A.encOid(OID.policy), imprint, A.encInt(o.serial ?? 99),
    A.encTime(time, A.T.GEN), ...(o.nonce !== undefined ? [A.encInt(o.nonce)] : []));
  const certHash = o.certAttrV1 ? sha("sha1", auth.tsaCert) : sha("sha256", auth.tsaCert);
  const certAttr = o.certAttrV1
    ? A.encSeq(A.encOid(OID.signingCert), A.encSet(A.encSeq(A.encSeq(A.encSeq(A.encOctets(certHash))))))
    : A.encSeq(A.encOid(OID.signingCertV2), A.encSet(A.encSeq(A.encSeq(A.encSeq(A.encOctets(o.wrongCertHash ? sha("sha256", auth.root) : certHash))))));
  const attrs = o.signedAttrs ?? [
    A.encSeq(A.encOid(OID.contentType), A.encSet(A.encOid(o.wrongType ? OID.data : OID.tstInfo))),
    A.encSeq(A.encOid(OID.messageDigest), A.encSet(A.encOctets(o.wrongDigest ? sha("sha256", new Uint8Array([1])) : sha("sha256", tst)))),
    ...(o.noCertAttr ? [] : [certAttr]),
    ...(o.dupAttr ? [A.encSeq(A.encOid(OID.contentType), A.encSet(A.encOid(OID.tstInfo)))] : []),
  ];
  const attrSet = A.encSet(...attrs);
  let sig = signWith(auth.tsaKey, attrSet);
  if (o.badSig) { sig = sig.slice(); sig[sig.length - 3] ^= 1; }
  const sigAlg = o.sigOid ? A.encAlg(o.sigOid, null) : auth.tsaKey.kind === "rsa" ? A.encAlg(OID.rsa256, o.rsaNoParams ? null : A.encNull()) : A.encAlg(OID.ecdsa256, o.ecdsaNull ? A.encNull() : null);
  const attrsImplicit = A.concat([new Uint8Array([o.primitiveAttrs ? 0x80 : 0xa0]), attrSet.subarray(1)]);
  const issuerName = A.readAll(auth.tsaCert); // pull issuer + serial from the cert itself
  const tbs = new A.Seq(new A.Seq(issuerName).next(A.T.SEQ));
  tbs.next(A.T.C0); const serial = tbs.next(A.T.INT); tbs.next(A.T.SEQ); const issuer = tbs.next(A.T.SEQ);
  const sid = A.encSeq(A.raw(issuer), A.raw(serial));
  const signerInfo = A.encSeq(A.encInt(o.siVersion ?? 1), sid, A.encAlg(o.digestOid ?? OID.sha256), attrsImplicit, sigAlg, A.encOctets(sig),
    ...(o.unsignedAttrs ? [A.enc(A.T.C1, A.encSeq(A.encOid(OID.data), A.encSet(A.encNull())))] : []));
  let certList = o.noCerts ? [] : o.extraCertsFirst ? [auth.root, ...auth.chain, auth.tsaCert] : [auth.tsaCert, ...auth.chain, auth.root];
  if (o.dupCert) certList = [...certList, auth.tsaCert];
  const certsImplicit = certList.length ? [A.concat([new Uint8Array([o.primitiveCerts ? 0x80 : 0xa0]), A.encSeq(...certList).subarray(1)])] : [];
  const sd = A.encSeq(A.encInt(o.sdVersion ?? 3), A.encSet(A.encAlg(OID.sha256)),
    A.encSeq(A.encOid(OID.tstInfo), A.enc(A.T.C0, A.encOctets(tst))), ...certsImplicit, ...(o.crls ? [new Uint8Array([0xa1, 0])] : []),
    A.encSet(signerInfo, ...(o.twoSigners ? [signerInfo] : [])));
  return A.encSeq(A.encOid(OID.signedData), A.enc(A.T.C0, sd));
}

// response(tok, status): a TimeStampResp.
export const response = (tok, status = 0) => A.encSeq(A.encSeq(A.encInt(status)), ...(tok ? [tok] : []));
export { OID, DAY };
