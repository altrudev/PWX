// Capabilities phase 1: what an update adds, from two verified manifests.
import { test } from "node:test";
import assert from "node:assert/strict";
import { diffAccess, accessLines } from "../lib/pwx-capdiff.mjs";

const m = (caps, runtime = "strict") => ({ runtime, capabilities: caps });
const keys = (ls) => ls.map((l) => l.key);

test("same access: nothing added or removed", () => {
  const a = m({ network: { connect: ["https://a.example"], webrtc: "none" }, storage: { local: true } });
  const d = diffAccess(a, structuredClone(a));
  assert.deepEqual([d.added.length, d.removed.length], [0, 0]);
});
test("a new host is added, and only it", () => {
  const d = diffAccess(m({ network: { connect: ["https://a.example"] } }), m({ network: { connect: ["https://a.example", "https://b.example"] } }));
  assert.deepEqual(keys(d.added), ["network:https://b.example"]);
  assert.equal(d.added[0].text, "Can send data to https://b.example");
  assert.deepEqual(keys(d.kept), ["network:https://a.example"]);
});
test("removed access needs no yes", () => {
  const d = diffAccess(m({ camera: true, network: { connect: ["https://a.example"] } }), m({}));
  assert.deepEqual(d.added, []);
  assert.deepEqual(keys(d.removed).sort(), ["camera", "network:https://a.example"]);
});
test("webrtc widened from peer-only to any counts as new", () => {
  const d = diffAccess(m({ network: { webrtc: "peer-only" } }), m({ network: { webrtc: "any" } }));
  assert.deepEqual(keys(d.added), ["webrtc:any"]);
});
test("storage.local to persistent counts as new", () => {
  const d = diffAccess(m({ storage: { local: true } }), m({ storage: { local: true, persistent: true } }));
  assert.deepEqual(keys(d.added), ["storage:persistent"]);
});
test("strict to standard runtime counts as new", () => {
  const d = diffAccess(m({}), m({}, "standard"));
  assert.deepEqual(keys(d.added), ["runtime:standard"]);
});
test("declared-only capabilities: any change to their value counts as new", () => {
  const d = diffAccess(m({ files: { read: ["text/plain"] } }), m({ files: { read: ["text/plain", "image/png"] } }));
  assert.equal(d.added.length, 1);
  assert.match(d.added[0].key, /^files:/);
  assert.deepEqual(diffAccess(m({ sync: { b: 1, a: 2 } }), m({ sync: { a: 2, b: 1 } })).added, [], "key order doesn't matter");
});
test("camera, microphone, location, notifications each a line", () => {
  assert.deepEqual(keys(accessLines(m({ camera: true, microphone: true, location: true, notifications: true }))), ["camera", "microphone", "location", "notifications"]);
  assert.deepEqual(accessLines(m({ camera: false })), []);
});
