// Looks for problems without running the app. Each one says what to do about it.
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { sha256, strictParse, validateManifest } from "../../lib/pwx-verify.mjs";
import { accessLines } from "../../lib/pwx-capdiff.mjs";

const loader = new URL("../../loader/", import.meta.url);
const runtime = readFileSync(new URL("sealed-runtime.js", loader), "utf8");
// Read from the real runtime, so this list can't fall behind it.
const setIn = (name) => { const m = new RegExp(`const ${name} = new Set\\(\\[([^\\]]*)\\]`).exec(runtime); if (!m) throw new Error(`sealed-runtime.js has no ${name} list`); return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]); };
export const ALLOWED = { tags: setIn("TAGS"), attrs: setIn("ATTRS"), props: setIn("PROPS"), events: setIn("EVENTS"),
  classes: [...new Set([...readFileSync(new URL("sealed.css", loader), "utf8").matchAll(/\.([a-z][a-z-]*)(?=[\s,{:.[])/g)].map((m) => m[1]))].filter((c) => !c.startsWith("pwx-")) };

const NOBODY = "ed25519:" + "A".repeat(43) + "=";
const FIELDS = new Set(["pwx", "id", "name", "version", "runtime", "entry", "capabilities"]);

export function readTemplate(text) {
  try { return JSON.parse(JSON.stringify(strictParse(text))); }
  catch (e) { throw new Error(`manifest.template.json isn't valid: ${e.message}`); }
}

export async function hashesOf(files) {
  const out = {};
  for (const p of Object.keys(files)) out[p] = await sha256(files[p]);
  return out;
}

const blank = (code) => code.replace(/\/\*[\s\S]*?\*\/|(^|[^:"'`\\])\/\/[^\n]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, (m, a) => (a ?? "") + '""');

// Things a sealed app can't have at all. If the app needs one, that's an answer for the person, not a bug to hide.
const IMPOSSIBLE = [
  [/\b(fetch|XMLHttpRequest|WebSocket|EventSource|importScripts|RTCPeerConnection)\b/, "go online"],
  [/\bgetUserMedia\b/, "use the camera or microphone"], [/\bgeolocation\b/, "know the location"],
  [/\b(Audio|AudioContext|speechSynthesis)\b/, "play sound"], [/\b(getContext|OffscreenCanvas)\b/, "draw on a canvas"],
  [/\bNotification\b/, "show notifications"],
];

export async function check({ templateText, files }) {
  const errors = [], warnings = [], cannot = [];
  const bad = (what, fix) => errors.push({ what, fix }), warn = (what, fix) => warnings.push({ what, fix });
  let t;
  try { t = readTemplate(templateText); } catch (e) { bad(e.message, "Fix the JSON. Whole numbers only, no duplicate names, no comments."); return { errors, warnings, cannot, access: [] }; }
  for (const k of Object.keys(t ?? {})) if (!FIELDS.has(k)) bad(`The manifest has a field called ${JSON.stringify(k)}.`, k === "publisher" || k === "files" || k === "author" ? "Remove it. It's filled in when a person signs." : "Remove it. PWX doesn't know it.");
  if (typeof t?.name !== "string" || !t.name.trim() || t.name.length > 60 || /[\p{Cc}\p{Cf}]/u.test(t.name)) bad("The app needs a plain name of up to 60 characters.", 'Set "name".');
  if (t?.runtime !== "strict") bad("The app isn't set to run sealed.", 'Set "runtime": "strict". These tools only make sealed apps.');
  try { validateManifest({ ...t, publisher: NOBODY, files: await hashesOf(files) }); }
  catch (e) {
    const d = String(e.message).replace(/^\w+: /, "");
    bad(`The manifest was refused: ${d}.`, { "bad id": 'Use a reverse web address in lowercase, like "org.example.shopping".', "bad version": 'Use three numbers, like "1.0.0".',
      "bad entry": 'Use "app/main.js".', "entry is not a listed file": `"entry" must name one of: ${Object.keys(files).join(", ") || "(no files yet)"}.`, "unsupported pwx version": 'Set "pwx": "0".' }[d] ?? "See pwx_guide, topic manifest.");
  }
  const caps = t?.capabilities ?? {}, code = files[t?.entry] ? new TextDecoder().decode(files[t.entry]) : null;

  // Ask for nothing that isn't used. A sealed app can only be given storage.
  for (const k of Object.keys(caps)) if (k !== "storage" && !(k === "network" && !caps.network?.connect?.length && (caps.network?.webrtc ?? "none") === "none")) bad(`The app asks for ${k}, which a sealed app can never use.`, `Remove "${k}" from capabilities. If the app truly needs it, tell the person it can't be a sealed PWX app.`);
  if (code !== null) {
    const uses = /\bstore\b/.test(code) && /\bPwxUI\b/.test(code), has = caps.storage?.local === true;
    if (has && !uses) bad("The app asks to keep data but never uses PwxUI.store.", 'Remove "storage" from capabilities, or save the data.');
    if (/PwxUI\s*\.\s*store\b/.test(code) && !has) bad("The app uses PwxUI.store without asking for storage.", 'Add "storage": { "local": true } to capabilities.');
    if (caps.storage?.persistent) warn('"persistent" storage does nothing yet.', "Remove it, so the person isn't asked for something that has no effect.");
    try { new vm.Script(code, { filename: t.entry }); }
    catch (e) { bad(`${t.entry} won't start: ${e.message}${/:(\d+)\n/.exec(e.stack)?.[1] ? ` (line ${/:(\d+)\n/.exec(e.stack)[1]})` : ""}.`, /import|export|await/.test(e.message) ? "It must be one plain script: no import or export, and no await outside a function." : "Fix the syntax."); }
    const bare = blank(code);
    for (const [re, what] of IMPOSSIBLE) if (re.test(bare)) { cannot.push(what); warn(`The code seems to ${what} (${re.exec(bare)[0]}). A sealed app can't.`, "Take it out. If the app is pointless without it, stop and tell the person."); }
    if (/\b(document|window)\s*[.[]|\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b|\binnerHTML\b/.test(bare)) warn("The code seems to use the web page directly. There is no page in a sealed app.", "Build the screen with PwxUI.el and save with PwxUI.store.");
    if (/\b(alert|confirm|prompt)\s*\(/.test(bare)) warn("alert, confirm and prompt don't exist here.", "Show the question on the screen instead.");
    if (/\beval\s*\(|\bnew\s+Function\b/.test(bare)) warn("Code made from text is blocked.", "Write it as normal code.");
    for (const m of new Set([...code.matchAll(/\bel\(\s*["'`]([a-zA-Z0-9]+)["'`]/g)].map((x) => x[1].toLowerCase()))) if (!ALLOWED.tags.includes(m)) bad(`<${m}> isn't allowed.`, `Use one of: ${ALLOWED.tags.join(", ")}.`);
    for (const c of new Set([...code.matchAll(/\bclass:\s*["']([^"']*)["']/g)].flatMap((x) => x[1].split(/\s+/)))) if (c && !ALLOWED.classes.includes(c)) warn(`The class "${c}" has no style.`, `Apps can't add styles. Use: ${ALLOWED.classes.join(", ")}.`);
  }
  for (const p of Object.keys(files)) if (p !== t?.entry) warn(`${p} is packed but a sealed app can't open it.`, "Put what's needed inside the entry file and delete this one.");
  if (/^(org|com|net)\.example\./.test(t?.id ?? "")) warn("The id is still an example.", "Ask the person for their own, like a web address they own, backwards. It can't change later without becoming a different app.");
  return { errors, warnings, cannot: [...new Set(cannot)], access: accessLines(t), template: t };
}
