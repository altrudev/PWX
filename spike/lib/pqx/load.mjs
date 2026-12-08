// PQX-03 slice 3c: the loader's rules for v1 packages and for v0 packages of publishers that moved
// to hybrid. Pure functions over what the loader keeps (the release status list, a per-publisher
// pin), so they run the same in Node tests and in the loader.
//
// Per publisher, the device keeps a pin { policy, seq, head }: the highest policy and the latest
// key event it has seen proven. It only ever rises (PQX-03, "highest seen, never lower"):
//   - a v0 package from a publisher pinned at v1-hybrid, or whose key history in the status list
//     has a hybrid genesis or upgrade in effect, is refused;
//   - a v1 package whose key events (status list + the package's own bundle) don't reach the pinned
//     seq is refused until the device can check online: the package's author chooses the bundle and
//     could leave out a later rotation or recovery (3b review);
//   - a pinned head that the history doesn't have means two histories: refused.
// Time of a release: when this device first verified it (installedAt), or now for a new install.
// v1 releases carry no log receipt yet (D12), so this is the only time the device can vouch for:
// a release verified while its key was good keeps working after a rotation; one installed after a
// recovery's compromisedSince is refused.
import { strictParse } from "../pwx-verify.mjs";
import { PQX_ERR, PqxError, fail } from "./errors.mjs";
import { parseV1 } from "./canonical.mjs";
import { verifyPackageV1, POLICY_RANK, FORMAT, isObj, b64enc, guarded, PUBLISHER_RE } from "./package.mjs";
import { buildLineage, checkLineageBundle, resolverFor, resolveFrom, policyAt, pendingUpgrade } from "./lineage.mjs";

const M = PQX_ERR.MALFORMED_PAYLOAD;
export const maxPolicy = (a, b) => (POLICY_RANK[b] > POLICY_RANK[a] ? b : a);

// "v1" for a PQX envelope (any package that names a format), else "v0".
export function packageFormat(text) {
  try { const p = strictParse(text); return isObj(p) && Object.hasOwn(p, "format") ? "v1" : "v0"; } catch { return "v0"; }
}

// A manifest-shaped view of a v1 statement, for the parts of the loader that show or enforce a
// manifest (App facts, headers, access diffs).
export const manifestView = (s) => ({ pwx: "1", ...s.app, publisher: s.publisher, author: s.publisher, files: s.files });

// Key events in log order: the status list's (the whole log, when the device has one) and the
// package's own bundle (each with an inclusion proof). The same entry from both counts once.
async function eventsFor(statusEvents, bundle, trusts) {
  const fromBundle = Array.isArray(bundle) && bundle.length ? await checkLineageBundle(bundle, trusts) : [];
  const seen = new Set(), out = [];
  for (const e of [...(Array.isArray(statusEvents) ? statusEvents : []), ...fromBundle].sort((a, b) => a.loggedAt - b.loggedAt)) {
    const k = `${e?.entry?.statement}\n${e?.sig}`;
    if (!seen.has(k)) { seen.add(k); out.push(e); }
  }
  return out;
}

// A pinned event that a recovery replaced (it was still waiting) is superseded, not a second history.
const pinGone = (st, pin) => Boolean(pin) && st.abandoned.some((x) => x.seq === pin.seq && x.head === pin.head);
function checkPin(st, pin) {
  if (!pin || !Number.isSafeInteger(pin.seq) || pin.seq < 0 || pinGone(st, pin)) return;
  if (st.chain.length <= pin.seq) fail(PQX_ERR.OFFLINE_PROOF_MISSING, "this device has seen later key events for this publisher than it can check now");
  if (st.chain[pin.seq].head !== pin.head) fail(PQX_ERR.LINEAGE_BROKEN, "this publisher's key history isn't the one this device saw before");
}
const pinFrom = (st, pin0, now) => {
  const last = st.chain.at(-1), pin = pinGone(st, pin0) ? { policy: pin0.policy } : pin0;
  const seq = Math.max(pin?.seq ?? -1, last ? last.seq : -1);
  return { policy: maxPolicy(pin?.policy ?? "v0", policyAt(st, now)), seq, head: seq === (last?.seq ?? -1) && last ? last.head : pin?.head ?? null };
};

// A v1 package: its key history, the device's pin, then the package itself.
//   status   : the saved release status list ({ pqxKeyEvents, keyEvents }) or null
//   pins     : { [publisher]: { policy, seq, head } }
//   existing : the installed record of this app, or null (its format, publisher/author)
//   t        : when the release counts as signed (installedAt for an installed one; now otherwise)
// Returns { manifest, files, statement, publisher, keys: [{ alg, kid, key }], pin, checkedOnline,
//           pendingUpgrade } or throws a PqxError.
export function checkV1({ text, status = null, pins = {}, existing = null, now, t = now, trusts = [], allowLoopbackHttp = false } = {}) {
  return guarded(async () => {
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(t) || t > now) fail(M, "bad time");
    const env = strictParse(text);
    if (!isObj(env) || env.format !== FORMAT || typeof env.statement !== "string") fail(M, "not a v1 package");
    const publisher = parseV1(env.statement)?.publisher;
    if (typeof publisher !== "string") fail(M, "bad publisher");
    if (existing && (existing.author ?? existing.publisher) !== publisher) fail(PQX_ERR.REVOKED_OR_UNTRUSTED, "publisher changed");
    const statusEvents = status?.pqxKeyEvents ?? [];
    const st = await buildLineage({ publisher, events: await eventsFor(statusEvents, env.lineage, trusts), v0Events: status?.keyEvents ?? [], now });
    const pin = isObj(pins) && Object.hasOwn(pins, publisher) ? pins[publisher] : null;
    checkPin(st, pin);
    const r = await verifyPackageV1(text, { resolveKey: resolverFor(st, t, now), policyFloor: maxPolicy(pin?.policy ?? "v0", policyAt(st, now)), allowLoopbackHttp });
    const keys = r.statement.keys.map(({ alg, kid }) => ({ alg, kid, key: b64enc(resolveFrom(st, { alg, kid, publisher, seq: r.statement.lineage.seq, head: r.statement.lineage.head }, t, now)) }));
    // Checked against the public log: the status list alone reaches the event the release names.
    const online = statusEvents.length ? await buildLineage({ publisher, events: await eventsFor(statusEvents, [], trusts), v0Events: status?.keyEvents ?? [], now }) : null;
    return { manifest: manifestView(r.statement), files: r.files, statement: r.statement, publisher, keys, pin: pinFrom(st, pin, now),
      pinReplaced: pinGone(st, pin),   // the pinned event was replaced by a recovery: the caller replaces the pin (mergePin's replace)
      checkedOnline: Boolean(online && online.chain.length > r.statement.lineage.seq && online.chain[r.statement.lineage.seq].head === r.statement.lineage.head),
      pendingUpgrade: pendingUpgrade(st, now) };
  });
}

// A v0 package: refused if its publisher moved to hybrid (pinned, or a genesis/upgrade in effect in
// the status list). Returns { pin (possibly raised, to keep even when refusing), refusal or null,
// pendingUpgrade (an upgrade logged and waiting) or null }.
export function checkV0Policy({ manifest, status = null, pins = {}, now } = {}) {
  return guarded(async () => {
    const author = manifest?.author ?? manifest?.publisher;
    if (typeof author !== "string") fail(M, "bad publisher");
    let pin = isObj(pins) && Object.hasOwn(pins, author) ? pins[author] : null, pending = null;
    // A name that can't be a v1 publisher (v0 allows a few more spellings) has no v1 history.
    if (status?.pqxKeyEvents?.length && PUBLISHER_RE.test(author)) {
      const st = await buildLineage({ publisher: author, events: status.pqxKeyEvents, v0Events: status.keyEvents ?? [], now });
      // Raised only from a history that agrees with what this device pinned: a status list whose
      // head at the pinned seq differs never silently replaces the pin (3c review).
      if (st.chain.length) { try { checkPin(st, pin); pin = pinFrom(st, pin, now); } catch { /* keep the pin */ } }
      pending = pendingUpgrade(st, now);
    }
    const refusal = pin && POLICY_RANK[pin.policy] > POLICY_RANK.v0
      ? new PqxError(PQX_ERR.DOWNGRADE_FORBIDDEN, "this publisher now signs with post-quantum keys; this package uses the older format")
      : null;
    return { pin, refusal, pendingUpgrade: pending };
  });
}

// Pins are kept as a whole object; this merges one publisher's new pin, never lowering it. With
// replace (checkV1's pinReplaced: a recovery replaced the pinned, still-waiting event), the seq/head
// are taken from next as they are; the policy still never goes down (3c review).
export function mergePin(pins, publisher, next, { replace = false } = {}) {
  const cur = isObj(pins) && Object.hasOwn(pins, publisher) ? pins[publisher] : null;
  if (!next) return pins;
  if (replace) return { ...pins, [publisher]: { policy: maxPolicy(cur?.policy ?? "v0", next.policy ?? "v0"), seq: next.seq, head: next.head } };
  const seq = Math.max(cur?.seq ?? -1, next.seq ?? -1);
  const head = seq === (next.seq ?? -1) ? next.head : cur.head;
  return { ...pins, [publisher]: { policy: maxPolicy(cur?.policy ?? "v0", next.policy ?? "v0"), seq, head } };
}

export { PqxError };
