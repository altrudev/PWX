// PWX — Copyright 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: Apache-2.0
//
// Outside time stamps for log checkpoints (docs/TIME-STAMPS.md). A checkpoint carries no time of
// its own, so the log host asks FreeTSA to stamp each new one. A stamp is
//   { v: 1, statement, tsa: base64 RFC 3161 token }
// where statement is this text, and the token stamps its SHA-256:
//   pwx-stamp/v1
//   <origin>
//   <size>
//   <base64 root>
//   prev <hex SHA-256 of the previous stamp's token, or "none">
// The middle three lines are the checkpoint body (c2sp.org/tlog-checkpoint), so a stamp dates the
// tree itself, whoever co-signed it. Each stamp covers the one before it, so the newest stamp also
// re-covers every older one (RFC 4998-style renewal): moving to another authority later renews
// the whole history at once.
//
// What a stamp proves: this tree existed no later than the stamp's time. What it doesn't: that
// nobody else saw a different tree of the same size. Witnesses stay the defence against that;
// stamps make such a fork provable once both copies are found.
import { verifyToken, freeTSARoots } from "./pwx-tsa.mjs";

const te = new TextEncoder();
const PREFIX = "pwx-stamp/v1\n";
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unb64 = (s) => {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4) throw new Error("stamp is malformed");
  const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (btoa(String.fromCharCode(...b)) !== s) throw new Error("stamp is malformed");
  return b;
};

// The statement for a checkpoint body ("<origin>\n<size>\n<root>\n") and the previous token.
export async function statementFor(body, prevToken) {
  if (!/^[^\n]+\n\d+\n[A-Za-z0-9+/]{43}=\n$/.test(body)) throw new Error("not a checkpoint body");
  return `${PREFIX}${body}prev ${prevToken ? hex(await sha256(prevToken)) : "none"}\n`;
}

// The hash FreeTSA is asked to stamp.
export const statementHash = (statement) => sha256(te.encode(statement));

// Parse a statement into { origin, size, root, body, prev }, or throw.
export function parseStatement(statement) {
  const m = typeof statement === "string" && /^pwx-stamp\/v1\n(([^\n]+)\n(\d+)\n([A-Za-z0-9+/]{43}=)\n)prev (none|[0-9a-f]{64})\n$/.exec(statement);
  if (!m || (m[3].length > 1 && m[3][0] === "0") || !Number.isSafeInteger(Number(m[3]))) throw new Error("stamp statement is malformed");
  return { body: m[1], origin: m[2], size: Number(m[3]), root: m[4], prev: m[5] };
}

// checkStamp(stamp, body, roots): the stamp dates this checkpoint body. Returns
// { time (ms), authority: "FreeTSA", prev, token }. Throws with a plain reason.
export async function checkStamp(stamp, body, roots = freeTSARoots()) {
  if (!stamp || typeof stamp !== "object" || stamp.v !== 1 || Object.keys(stamp).sort().join() !== "statement,tsa,v") throw new Error("stamp is malformed");
  const s = parseStatement(stamp.statement);
  if (body !== undefined && s.body !== body) throw new Error("stamp is for another checkpoint");
  const token = unb64(stamp.tsa);
  const v = await verifyToken(token, await statementHash(stamp.statement), roots);
  return { time: v.time, authority: "FreeTSA", prev: s.prev, token, ...s };
}

// checkChain(stamps, roots): stamps oldest first, each covering the one before, sizes rising,
// times not going backwards. Returns the checked stamps.
export async function checkChain(stamps, roots = freeTSARoots()) {
  const out = [];
  for (const st of stamps) {
    const c = await checkStamp(st, undefined, roots);
    const prev = out[out.length - 1];
    if (prev) {                                  // the first may start mid-history (prev not shown)
      if (c.prev !== hex(await sha256(prev.token))) throw new Error(`stamp for size ${c.size} doesn't cover the one before it`);
      if (c.origin !== prev.origin) throw new Error("stamps from two logs");
      if (c.size < prev.size) throw new Error("stamp sizes go backwards");
      if (c.time < prev.time) throw new Error("stamp times go backwards");
    }
    out.push(c);
  }
  return out;
}
