// PQX v1 package releases (docs/PQX-03.md, slice 3a): the signed statement, the unsigned envelope,
// signing and verification. Hybrid policy (D4): Ed25519 and ML-DSA-65 both sign the exact same
// canonical statement, which itself names the policy, the algorithms and the key IDs, so no
// envelope field can choose a weaker check. Public keys never come from the envelope: the caller
// resolves each key ID (from the publisher's key history, slice 3b) and the key must hash to it.
//
// Statement (domain pwx:pqx:v1:package-release, canonical v1 JSON, carried as its canonical text):
//   { v: 1, type: "package-release", policy: "v1-hybrid", publisher, lineage: { seq, head },
//     keys: [{ alg: "ed25519", kid }, { alg: "ml-dsa-65", kid }], app: { id, name, version, entry,
//     capabilities?, runtime? }, files: { "app/…": "sha256-…" } }
// Envelope: { format: "pwx/1", statement, sigs: [{ alg, kid, sig }], files: { path: base64 },
//             lineage?: [ … ], receipt?: { … } }
//
// Every refusal is a PqxError with one of the PQX-02 codes; any other error becomes
// PQX_ERR_MALFORMED_PAYLOAD.
import { strictParse, validateManifest, sha256, cmpVersion, PwxError } from "../pwx-verify.mjs";
import { PQX_ERR, PqxError, fail } from "./errors.mjs";
import { parseV1, canonicalBytesV1 } from "./canonical.mjs";
import { ALGS, LIMITS, keyIdMatches, bytes as copyBytes } from "./registry.mjs";
import * as provider from "./provider.mjs";

export const FORMAT = "pwx/1";
export const DOMAIN = "pwx:pqx:v1:package-release";
// Policy order on a device: it may only rise (PQX-03 "highest seen, never lower").
export const POLICY_RANK = Object.freeze({ "v0": 0, "v1-hybrid": 1, "v1-pqc": 2 });
// The algorithms each enabled policy requires, in the order the statement must list them.
const REQUIRED = Object.freeze({ "v1-hybrid": Object.freeze(["ed25519", "ml-dsa-65"]) });

// 32-byte values as canonical base64url (43 characters, the last one's two unused bits zero) or,
// for upgraded v0 histories, canonical base64: one digest or key, one spelling.
const D32 = "[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]";
const PUBLISHER_RE = new RegExp(`^(?:pwx1:${D32}|ed25519:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)$`);
const HEAD_RE = new RegExp(`^${D32}$`);
const KID_RE = new RegExp(`^[a-z0-9-]+:${D32}$`);
const VERSION_RE = /^\d{1,9}\.\d{1,9}\.\d{1,9}$/;
// v1 is stricter than v0 about capabilities: only the ones the loader implements, with exact shapes.
const V1_CAPS = ["network", "storage", "camera", "microphone", "location", "notifications"];
// Names shown in App facts: no control, format (zero-width, bidirectional) or line/paragraph
// separator characters, which could spoof or hide part of the name.
const BAD_NAME_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const STATEMENT_KEYS = ["v", "type", "policy", "publisher", "lineage", "keys", "app", "files"];
const APP_KEYS = ["id", "name", "version", "entry", "capabilities", "runtime"];
const APP_REQUIRED = ["id", "name", "version", "entry"];
const te = new TextEncoder(), td = new TextDecoder("utf-8", { fatal: true });

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
function exactKeys(o, allowed, required, what) {
  if (!isObj(o)) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} must be an object`);
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(PQX_ERR.MALFORMED_PAYLOAD, `unknown field in ${what}`);
  for (const k of required) if (!Object.hasOwn(o, k)) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} is missing ${k}`);
}
// Strict base64: the canonical encoding only (padding required, unused bits zero).
const b64enc = (u) => { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };
function b64dec(s, what) {
  if (typeof s !== "string" || !B64_RE.test(s)) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} is not base64`);
  const u = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (b64enc(u) !== s) fail(PQX_ERR.MALFORMED_PAYLOAD, `${what} is not canonical base64`);
  return u;
}
async function guarded(fn) {
  try { return await fn(); }
  catch (e) { if (e instanceof PqxError) throw e; throw new PqxError(PQX_ERR.MALFORMED_PAYLOAD, e instanceof PwxError ? e.message : "input rejected"); }
}

// Check a parsed statement against the v1 package rules. Returns it.
export function checkStatement(s, opts = {}) {
  exactKeys(s, STATEMENT_KEYS, STATEMENT_KEYS, "statement");
  if (s.v !== 1) fail(PQX_ERR.MALFORMED_PAYLOAD, "unsupported statement version");
  if (s.type !== "package-release") fail(PQX_ERR.DOMAIN_MISMATCH, "not a package release statement");
  if (s.policy === "v1-pqc") fail(PQX_ERR.PQC_UNSUPPORTED, "v1-pqc is recognised but not enabled yet");
  if (typeof s.policy !== "string" || !Object.hasOwn(REQUIRED, s.policy)) fail(PQX_ERR.MALFORMED_PAYLOAD, "unknown policy");
  if (typeof s.publisher !== "string" || !PUBLISHER_RE.test(s.publisher)) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad publisher");
  exactKeys(s.lineage, ["seq", "head"], ["seq", "head"], "lineage");
  if (!Number.isSafeInteger(s.lineage.seq) || s.lineage.seq < 0 || s.lineage.seq >= LIMITS.keyEventsPerPublisher) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad lineage seq");
  if (typeof s.lineage.head !== "string" || !HEAD_RE.test(s.lineage.head)) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad lineage head");
  const need = REQUIRED[s.policy];
  if (!Array.isArray(s.keys) || s.keys.length !== need.length) fail(PQX_ERR.MALFORMED_PAYLOAD, "keys don't match the policy");
  const kids = new Set();
  s.keys.forEach((k, i) => {
    exactKeys(k, ["alg", "kid"], ["alg", "kid"], "key");
    if (k.alg !== need[i]) fail(PQX_ERR.MALFORMED_PAYLOAD, "keys don't match the policy");
    if (typeof k.kid !== "string" || !KID_RE.test(k.kid) || !k.kid.startsWith(`${k.alg}:`)) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad key ID");
    if (kids.has(k.kid)) fail(PQX_ERR.MALFORMED_PAYLOAD, "duplicate key ID");
    kids.add(k.kid);
  });
  exactKeys(s.app, APP_KEYS, APP_REQUIRED, "app");
  if (typeof s.app.name !== "string" || !s.app.name.trim().length || s.app.name.length > 100 || BAD_NAME_RE.test(s.app.name)) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad app name");
  if (s.app.capabilities !== undefined) {
    const c = s.app.capabilities;
    if (!isObj(c)) fail(PQX_ERR.MALFORMED_PAYLOAD, "capabilities must be an object");
    for (const k of Object.keys(c)) if (!V1_CAPS.includes(k)) fail(PQX_ERR.MALFORMED_PAYLOAD, "capability not available in v1");
    if (c.network !== undefined) exactKeys(c.network, ["connect", "webrtc"], [], "network");
  }
  // The app fields, paths and hashes follow exactly the v0 rules (lib/pwx-verify.mjs). The
  // publisher there is a placeholder: v0's publisher rules don't apply to v1.
  try { validateManifest({ pwx: "0", ...s.app, publisher: "ed25519:", files: s.files }, { allowLoopbackHttp: opts.allowLoopbackHttp === true }); }
  catch (e) { fail(PQX_ERR.MALFORMED_PAYLOAD, e instanceof PwxError ? e.message : "bad app"); }
  return s;
}

// Canonical statement bytes and text for a statement object, after checking it.
export function statementBytes(statement, opts = {}) {
  const bytes = canonicalBytesV1(statement);
  const text = td.decode(bytes);
  checkStatement(parseV1(text), opts);
  return { bytes, text };
}

// Sign a statement and build the envelope.
//   statement : the statement object (checked here)
//   files     : { path: Uint8Array } — exactly the statement's files, each matching its hash
//   keys      : { "ed25519": WebCrypto key pair, "ml-dsa-65": 32-byte seed }
//   lineage, receipt : optional transport (checked in slice 3b and by lib/pwx-receipt.mjs)
// Returns the envelope as JSON text.
export function signPackage({ statement, files, keys, lineage, receipt, allowLoopbackHttp } = {}) {
  return guarded(async () => {
    const { bytes, text } = statementBytes(statement, { allowLoopbackHttp });
    const s = parseV1(text);
    if (!isObj(files) || !isObj(keys)) fail(PQX_ERR.MALFORMED_PAYLOAD, "files and keys are required");
    const paths = Object.keys(s.files);
    if (Object.keys(files).length !== paths.length || paths.some((p) => !Object.hasOwn(files, p))) fail(PQX_ERR.MALFORMED_PAYLOAD, "files don't match the statement");
    const out = {};
    for (const p of paths) {
      const b = files[p];
      if (!(b instanceof Uint8Array)) fail(PQX_ERR.MALFORMED_PAYLOAD, "file contents must be bytes");
      if ((await sha256(b)) !== s.files[p]) fail(PQX_ERR.HASH_MISMATCH, `file ${p} doesn't match its hash`);
      out[p] = b64enc(b);
    }
    const sigs = [];
    for (const { alg, kid } of s.keys) {
      if (!Object.hasOwn(keys, alg)) fail(PQX_ERR.MALFORMED_PAYLOAD, `no ${alg} key given`);
      const r = await provider.sign({ alg, key: keys[alg], domain: DOMAIN, message: bytes });
      if (!(await keyIdMatches(kid, alg, r.publicKey))) fail(PQX_ERR.MALFORMED_PAYLOAD, `the ${alg} key isn't the one the statement names`);
      sigs.push({ alg, kid, sig: b64enc(r.signature) });
    }
    const env = { format: FORMAT, statement: text, sigs, files: out };
    if (lineage !== undefined) env.lineage = lineage;
    if (receipt !== undefined) env.receipt = receipt;
    return JSON.stringify(env);
  });
}

// Verify an envelope. Returns { statement, policy, publisher, app, files: { path: Uint8Array },
// lineage, receipt } or throws a PqxError.
//   resolveKey({ kid, alg, publisher, seq, head }) : async; the raw public key that this publisher's
//                          history, at key event seq with hash head, trusts for this release, or
//                          null. Required: the envelope never supplies keys. A PqxError it throws
//                          passes through; any other error becomes PQX_ERR_REVOKED_OR_UNTRUSTED.
//   policyFloor          : the highest policy this device has seen for the publisher (default "v0").
//   expectedPublisher, expectedAppId, installedVersion : what the device already holds, if any.
export function verifyPackageV1(text, opts = {}) {
  return guarded(async () => {
    if (!isObj(opts)) fail(PQX_ERR.MALFORMED_PAYLOAD, "expected an options object");
    const o = {};
    for (const k of ["resolveKey", "policyFloor", "expectedPublisher", "expectedAppId", "installedVersion", "allowLoopbackHttp"]) o[k] = Object.hasOwn(opts, k) ? opts[k] : undefined;
    // Device-side inputs are checked as strictly as the package: a bad one must never switch a check off.
    if (typeof o.resolveKey !== "function") fail(PQX_ERR.MALFORMED_PAYLOAD, "resolveKey is required");
    const floor = o.policyFloor === undefined ? "v0" : o.policyFloor;
    if (typeof floor !== "string" || !Object.hasOwn(POLICY_RANK, floor)) fail(PQX_ERR.MALFORMED_PAYLOAD, "unknown policy floor");
    if (o.expectedPublisher !== undefined && (typeof o.expectedPublisher !== "string" || !PUBLISHER_RE.test(o.expectedPublisher))) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad expected publisher");
    if (o.expectedAppId !== undefined && typeof o.expectedAppId !== "string") fail(PQX_ERR.MALFORMED_PAYLOAD, "bad expected app ID");
    if (o.installedVersion !== undefined && (typeof o.installedVersion !== "string" || !VERSION_RE.test(o.installedVersion))) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad installed version");

    // Envelope: strict JSON, known fields only.
    const env = strictParse(text);
    exactKeys(env, ["format", "statement", "sigs", "files", "lineage", "receipt"], ["format", "statement", "sigs", "files"], "package");
    if (env.format !== FORMAT) fail(PQX_ERR.MALFORMED_PAYLOAD, "unknown package format");
    if (env.receipt !== undefined && !isObj(env.receipt)) fail(PQX_ERR.MALFORMED_PAYLOAD, "receipt must be an object");
    if (env.lineage !== undefined) {
      if (!Array.isArray(env.lineage)) fail(PQX_ERR.MALFORMED_PAYLOAD, "lineage must be a list");
      // Measured as canonical bytes, so escapes in the text can't hide its real size. (The whole
      // envelope is capped by strictParse at 64 Mi characters, as for v0 packages.)
      if (canonicalBytesV1(env.lineage).length > LIMITS.proofBundleBytes) fail(PQX_ERR.MALFORMED_PAYLOAD, "lineage bundle too large");
    }

    // Statement: v1 rules, carried in canonical form, so the signed bytes are the bytes shipped.
    if (typeof env.statement !== "string") fail(PQX_ERR.MALFORMED_PAYLOAD, "statement must be text");
    const s = parseV1(env.statement);
    const bytes = canonicalBytesV1(s);
    if (td.decode(bytes) !== env.statement) fail(PQX_ERR.MALFORMED_PAYLOAD, "statement is not in canonical form");
    checkStatement(s, { allowLoopbackHttp: o.allowLoopbackHttp });

    // What the device already knows, before any signature work.
    if (POLICY_RANK[s.policy] < POLICY_RANK[floor]) fail(PQX_ERR.DOWNGRADE_FORBIDDEN, "weaker than this publisher's policy on this device");
    if (o.expectedPublisher !== undefined && s.publisher !== o.expectedPublisher) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "publisher changed");
    if (o.expectedAppId !== undefined && s.app.id !== o.expectedAppId) fail(PQX_ERR.MALFORMED_PAYLOAD, "package is for a different app");
    if (o.installedVersion !== undefined && cmpVersion(s.app.version, o.installedVersion) <= 0) fail(PQX_ERR.DOWNGRADE_FORBIDDEN, "not newer than the installed version");

    // Signatures: at most the D10 count, each named by the statement, one per required key.
    if (!Array.isArray(env.sigs) || env.sigs.length > LIMITS.signaturesPerStatement) fail(PQX_ERR.MALFORMED_PAYLOAD, "bad signature list");
    const byAlg = new Map(), seenKid = new Set();
    for (const g of env.sigs) {
      exactKeys(g, ["alg", "kid", "sig"], ["alg", "kid", "sig"], "signature");
      if (byAlg.has(g.alg) || seenKid.has(g.kid)) fail(PQX_ERR.MALFORMED_PAYLOAD, "duplicate signature");
      if (!s.keys.some((k) => k.alg === g.alg && k.kid === g.kid)) fail(PQX_ERR.MALFORMED_PAYLOAD, "signature not named by the statement");
      byAlg.set(g.alg, g); seenKid.add(g.kid);
    }
    for (const { alg, kid } of s.keys) {
      const kind = ALGS[alg].kind;
      const g = byAlg.get(alg);
      if (!g) fail(kind === "classical" ? PQX_ERR.CLASSICAL_SIG_INVALID : PQX_ERR.PQC_SIG_INVALID, `${alg} signature missing`);
      const sig = b64dec(g.sig, "signature");
      // The resolver answers for this publisher's history at this point (seq and head), not for a
      // key ID in general: keys of another publisher must not sign for this one.
      let got;
      try { got = await o.resolveKey({ kid, alg, publisher: s.publisher, seq: s.lineage.seq, head: s.lineage.head }); }
      catch (e) { if (e instanceof PqxError) throw e; fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "the publisher's key history couldn't be read"); }
      if (!(got instanceof Uint8Array) || got.length !== ALGS[alg].publicKey) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, `${alg} key isn't trusted for this publisher`);
      const pub = copyBytes(got, ALGS[alg].publicKey, "public key");   // copied once: the bytes checked are the bytes used
      if (!(await keyIdMatches(kid, alg, pub))) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, `${alg} key doesn't match its key ID`);
      await provider.verify({ alg, publicKey: pub, signature: sig, domain: DOMAIN, message: bytes });
    }

    // Files: exactly the listed ones, each matching its signed hash.
    if (!isObj(env.files)) fail(PQX_ERR.MALFORMED_PAYLOAD, "files must be an object");
    for (const p of Object.keys(env.files)) if (!Object.hasOwn(s.files, p)) fail(PQX_ERR.MALFORMED_PAYLOAD, "unlisted file");
    const files = {};
    for (const p of Object.keys(s.files)) {
      if (!Object.hasOwn(env.files, p)) fail(PQX_ERR.MALFORMED_PAYLOAD, "missing file");
      const b = b64dec(env.files[p], "file");
      if ((await sha256(b)) !== s.files[p]) fail(PQX_ERR.HASH_MISMATCH, "file doesn't match its signed hash");
      files[p] = b;
    }
    return { statement: s, policy: s.policy, publisher: s.publisher, app: s.app, files, lineage: env.lineage ?? [], receipt: env.receipt };
  });
}

// Shared with lib/pqx/lineage.mjs (slice 3b): the same strict parsing rules for key events.
export { isObj, exactKeys, b64enc, b64dec, guarded, PUBLISHER_RE, HEAD_RE, KID_RE };
