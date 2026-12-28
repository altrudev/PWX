# `<pwx-app>` (draft 0)

Runs a signed PWX app inside any web page:

```html
<script src="pwx-app.js"></script>
<pwx-app src="emergency-card.pwx.json" publisher="ed25519:..."></pwx-app>
```

It checks the package with the PWX verifier and runs it in the loader's sealed runtime. If a check fails, nothing runs. Add `keep="https://your-pwx-loader"` for a **Keep this app** button that opens the app in PWX, ready to install (docs/SPEC.md section 5; the loader there must support app links). Add `open` to start the app at once, and `height` to set its height in pixels.

- `pwx-app.js` is built from `pwx-app.src.js`, `../lib/pwx-verify.mjs`, `../loader/sealed-runtime.js` and `../loader/sealed.css`. After changing any of them, run `node embed/build.mjs`.
- `index.html` is the demo, with the one-page spec below it. The app is `../apps/emergency-card`.
- `emergency-card.pwx.json` is signed with the **development key**.
- Test it with `bash tests/run_embed.sh`, and the Keep button with `bash tests/run_keep.sh`.

**Limits:** Strict apps only, and never with network access. What people type stays in the page's memory, where the page could read it, so real use belongs in PWX. A dishonest page can fake the whole box. The tag doesn't check the public log or withdrawn versions. No independent security review yet.
