// What an update asks for that the installed version didn't (docs/CAPABILITIES.md, phase 1).
// Both manifests must already be verified: the installed one from the library, the new one from
// the package being installed. Never compare against anything the host says.
//
// A manifest's access is broken into lines, one per thing the app can do. An update that adds a
// line needs the user's yes for that line; one that only drops lines, or changes nothing, doesn't.

const canon = (v) => Array.isArray(v) ? `[${v.map(canon).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",")}}`
  : JSON.stringify(v);

// Returns [{ key, text }], in a fixed order. key identifies the access; text says it in plain words.
export function accessLines(m) {
  const c = m?.capabilities ?? {};
  const out = [];
  for (const o of c.network?.connect ?? []) out.push({ key: `network:${o}`, text: `Can send data to ${o}` });
  const rtc = c.network?.webrtc ?? "none";
  if (rtc === "peer-only") out.push({ key: "webrtc:peer-only", text: "Can make direct (WebRTC) connections to other people's devices" });
  if (rtc === "any") out.push({ key: "webrtc:any", text: "Can make direct (WebRTC) connections to any device" });
  // Leaving the Strict runtime gives the app the page itself, with the gaps the browser can't close.
  if (m?.runtime !== "strict") out.push({ key: "runtime:standard", text: "Runs on the page itself (Standard runtime), not only in a sealed worker" });
  if (c.storage?.local) out.push({ key: "storage:local", text: "Can keep data on this device" });
  if (c.storage?.persistent) out.push({ key: "storage:persistent", text: "Can ask the browser not to clear its data" });
  const SAY = { camera: "Can use the camera", microphone: "Can use the microphone", location: "Can use your location", notifications: "Can show notifications" };
  for (const k of Object.keys(SAY)) if (c[k] === true) out.push({ key: k, text: SAY[k] });
  // Declared but not yet enforced (SPEC.md): compared by their exact signed value, so any change
  // to what they ask for counts as new.
  for (const k of ["files", "clipboard", "sync"]) {
    if (c[k] !== undefined && c[k] !== false) out.push({ key: `${k}:${canon(c[k])}`, text: `Can use ${k}${c[k] === true ? "" : ` (${canon(c[k])})`}` });
  }
  return out;
}

// { added, removed, kept }: lists of lines. added is what needs the user's yes.
export function diffAccess(installed, next) {
  const before = accessLines(installed), after = accessLines(next);
  const had = new Set(before.map((l) => l.key)), has = new Set(after.map((l) => l.key));
  return {
    added: after.filter((l) => !had.has(l.key)),
    removed: before.filter((l) => !has.has(l.key)),
    kept: after.filter((l) => had.has(l.key)),
  };
}
