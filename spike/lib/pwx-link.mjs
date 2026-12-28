// "Keep this app" links: <loader>/#app=<package, base64url>. The whole signed package travels in
// the part after "#", which browsers never send to a server, so the loader contacts nobody to
// get it. Nothing about a link is trusted: the package goes through the same checks and the same
// consent as any install (loader.mjs).
import { PwxError } from "./pwx-verify.mjs";

export const LINK_MAX = 1_000_000; // characters after "#app="; browsers cap addresses at about 1-2 MB

// Text of the package in a link's fragment, or null when the fragment isn't one.
export function packageFromHash(hash) {
  if (!hash.startsWith("#app=")) return null;
  const s = hash.slice(5);
  if (s.length > LINK_MAX) throw new PwxError("link", "the app in this link is too big");
  if (!/^[A-Za-z0-9_-]+$/.test(s) || s.length % 4 === 1) throw new PwxError("link", "this link is damaged");
  const bytes = Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch { throw new PwxError("link", "this link is damaged"); }
}

export function hashForPackage(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return "#app=" + btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// The site that sent the user, from the browser's referrer. A site can hide it, but it can't name
// another site. Returns a host name or null.
export function senderFrom(referrer, own) {
  try { const u = new URL(referrer); return u.origin !== own && /^https?:$/.test(u.protocol) ? u.host : null; } catch { return null; }
}
