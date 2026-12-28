# `<pwx-allow>` (draft 0)

One HTML tag around an ordinary form. An AI agent asks to spend, the owner's phone sets the limit, and every answer is a signed receipt.

**This is a demo. Don't use it with real money.** The "phone" is code on the same page, there is no passkey or relay yet, and it has had no independent security review.

- `pwx-allow.js`: the tag and the receipt checker. No dependencies.
- `demo-phone.js`: stands in for the phone. Demo only.
- `index.html`: the demo, with the one-page spec below it. Run `python3 -m http.server` here and open http://localhost:8000
- `test/`: run `node --test spike/allow/test/allow.test.cjs` from the repo root. Set `PWX_VECTORS` to a folder with the receipt test vectors (`testdata/receipts` in github.com/altrudev/umbrella-receipts) to check those too.

Not solved yet: how a site safely learns the phone's public key (pairing), how requests reach the phone, and how much a receipt reveals.
