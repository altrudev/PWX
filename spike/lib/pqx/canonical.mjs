// PQX v1 canonical bytes (PQX-DECISIONS.md D1). The same RFC 8785 subset as v0
// (lib/pwx-verify.mjs: strings, safe integers, booleans, null; keys sorted by UTF-16 code units),
// plus one v1 rule: no lone UTF-16 surrogates anywhere, in keys or values. UTF-8 can't encode a
// lone surrogate; TextEncoder would turn it into U+FFFD, so two different strings could sign the
// same bytes (tests/vectors/pqx/README.md).
import { strictParse, canonicalize } from "../pwx-verify.mjs";
import { PQX_ERR, PqxError, fail } from "./errors.mjs";
import { LIMITS } from "./registry.mjs";

const te = new TextEncoder();
// A high surrogate not followed by a low one, or a low surrogate not preceded by a high one.
// A plain loop rather than a lookbehind regex, which older Safari can't even parse.
const LONE = { test(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF) { const d = s.charCodeAt(i + 1); if (d >= 0xDC00 && d <= 0xDFFF) { i++; continue; } return true; }
    if (c >= 0xDC00 && c <= 0xDFFF) return true;
  }
  return false;
} };

// Only JSON types are allowed: plain objects, arrays, strings, safe integers, booleans and null.
// Anything else (undefined, BigInt, functions, typed arrays, dates, class instances, sparse
// arrays) is refused rather than stringified in some surprising way.
// It returns a snapshot: a fresh plain copy that reads every value exactly once. Callers check and
// canonicalize the snapshot, so a getter or Proxy can't show one value to the check and another to
// canonicalize().
function snapshot(v, depth = 0) {
  if (depth > 64) fail(PQX_ERR.MALFORMED_PAYLOAD, "nested too deeply");
  if (v === null || typeof v === "boolean") return v;
  if (typeof v === "number") { if (!Number.isSafeInteger(v)) fail(PQX_ERR.MALFORMED_PAYLOAD, "number is not a safe integer"); return v === 0 ? 0 : v; }
  if (typeof v === "string") { if (LONE.test(v)) fail(PQX_ERR.MALFORMED_PAYLOAD, "lone surrogate in a string"); return v; }
  if (typeof v !== "object") fail(PQX_ERR.MALFORMED_PAYLOAD, `${typeof v} is not a JSON value`);
  if (Array.isArray(v)) {
    const n = v.length, out = new Array(n);
    for (let i = 0; i < n; i++) { if (!Object.hasOwn(v, i)) fail(PQX_ERR.MALFORMED_PAYLOAD, "sparse array"); out[i] = snapshot(v[i], depth + 1); }
    return out;
  }
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) fail(PQX_ERR.MALFORMED_PAYLOAD, "only plain objects are allowed");
  const out = Object.create(null);
  for (const k of Object.keys(v)) {
    if (LONE.test(k)) fail(PQX_ERR.MALFORMED_PAYLOAD, "lone surrogate in a key");
    out[k] = snapshot(v[k], depth + 1);
  }
  return out;
}

// Parse JSON text under the v1 rules. Any problem is PQX_ERR_MALFORMED_PAYLOAD.
export function parseV1(text) {
  if (typeof text !== "string") fail(PQX_ERR.MALFORMED_PAYLOAD, "expected JSON text");
  if (text.length > LIMITS.statementBytes) fail(PQX_ERR.MALFORMED_PAYLOAD, "statement too large");
  let v;
  try { v = strictParse(text); } catch (e) { if (e instanceof PqxError) throw e; fail(PQX_ERR.MALFORMED_PAYLOAD, "invalid JSON"); }
  return snapshot(v);
}

// Canonical UTF-8 bytes of a value under the v1 rules.
export function canonicalBytesV1(value) {
  const copy = snapshot(value);
  let text;
  try { text = canonicalize(copy); } catch { fail(PQX_ERR.MALFORMED_PAYLOAD, "value can't be canonicalized"); }
  const out = te.encode(text);
  if (out.length > LIMITS.statementBytes) fail(PQX_ERR.MALFORMED_PAYLOAD, "statement too large");
  return out;
}
