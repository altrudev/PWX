import { test } from "node:test";
import assert from "node:assert/strict";
import { packageFromHash, hashForPackage, senderFrom, LINK_MAX } from "../lib/pwx-link.mjs";

test("a package survives the trip through a link", () => {
  for (const t of ["{}", "a", "ab", "abc", "Картка 🚑 \u0000", "x".repeat(200000)]) assert.equal(packageFromHash(hashForPackage(t)), t);
});
test("other fragments aren't app links", () => { for (const h of ["", "#", "#how", "#App=e30"]) assert.equal(packageFromHash(h), null); });
test("damaged and oversized links are refused", () => {
  for (const h of ["#app=", "#app=e30=", "#app=e+0", "#app=a", "#app=e30%20", "#app=_w"]) assert.throws(() => packageFromHash(h), /damaged/, h);
  assert.throws(() => packageFromHash("#app=" + "A".repeat(LINK_MAX + 1)), /too big/);
});
test("the sender is another site's host name, or nothing", () => {
  assert.equal(senderFrom("https://shop.example/a?b", "https://pwx.example"), "shop.example");
  assert.equal(senderFrom("https://pwx.example/x", "https://pwx.example"), null);
  for (const r of ["", "junk", "file:///x", "data:text/html,x"]) assert.equal(senderFrom(r, "https://pwx.example"), null);
});
