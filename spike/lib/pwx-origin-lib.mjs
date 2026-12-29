// The library files an app origin serves as part of the PWX runtime, at /__pwx/lib/<path>
// (PQX-03 slice 3c, decision D17): what app-origin/bootstrap.js needs to check a package itself,
// v0 (pwx-verify.mjs) and v1 (lib/pqx/package.mjs and everything it imports, the vendored noble
// files included). One list for every place that pins or serves them: tools/pin-runtime.mjs,
// server/serve.mjs, tools/build-site.mjs, local/pwx-local.mjs. tests/origin-lib.test.mjs checks it
// is exactly the import closure of the two entry points, so it can't drift.
export const ORIGIN_LIB = Object.freeze([
  "pwx-verify.mjs",
  "pqx/package.mjs",
  "pqx/canonical.mjs",
  "pqx/errors.mjs",
  "pqx/provider.mjs",
  "pqx/registry.mjs",
  "vendor/noble/curves/abstract/fft.js",
  "vendor/noble/curves/abstract/modular.js",
  "vendor/noble/curves/utils.js",
  "vendor/noble/hashes/_md.js",
  "vendor/noble/hashes/_u64.js",
  "vendor/noble/hashes/hmac.js",
  "vendor/noble/hashes/sha2.js",
  "vendor/noble/hashes/sha3.js",
  "vendor/noble/hashes/utils.js",
  "vendor/noble/post-quantum/_crystals.js",
  "vendor/noble/post-quantum/ml-dsa.js",
  "vendor/noble/post-quantum/slh-dsa.js",
  "vendor/noble/post-quantum/utils.js",
]);
export const ORIGIN_LIB_PREFIX = "/__pwx/lib/";
