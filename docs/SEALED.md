# `<pwx-sealed>`: sell a work, resell it, pay the artist each time

**Status: proposal, draft 0, 2026-12-29. Only the escrow contract is built, as a spike tested on a
private chain ([`spike/sealed`](../spike/sealed/README.md)). No security or legal review.** Part of PWX, by Valentyn Rukhaylo. It builds on PAYMENTS.md
(licences, rails, quotes), VISION.md ("Ownership on the record"), SPEC.md (signatures, the public
log) and PQX-DECISIONS.md (signature rules).

## The idea

Each numbered copy is its own sealed file with its own key. What's sold is a **licence** to open
that copy. On a resale the licence moves in the public log, the key passes from the seller's phone
to the buyer's, and the seller and the artist are each paid their own share. The locked key is
released as soon as payment is confirmed. No company sits in the middle, and an owner can open
their copy offline.

**What it promises:** buy from the artist, resell with their agreed share, and check who published
the work. **What it doesn't promise:** that a work can't be copied. Anything shown on a screen can
be recorded.

## Markup

```html
<script src="pwx-sealed.js"></script>
<pwx-sealed src="night-harbour.sealed.json" publisher="ed25519:...">
  <img src="preview.jpg" alt="Night Harbour, preview">
</pwx-sealed>
```

The tag checks the artist's signature, then shows the preview, price, resale terms and a button
that opens PWX. The page never receives the key or the opened work.

## The parts

| Part | What it does |
| --- | --- |
| **Sealed copy** | One file per numbered copy, encrypted with AES-256-GCM in numbered chunks under that copy's own key. A hidden mark with the copy number is put into the work before sealing. The header and last chunk are authenticated, so it can't be cut short unnoticed. Any host can serve it. |
| **Work statement** | Signed by the artist: title, terms, confirmer and backup, and for each copy its number, file hash and the SHA-256 of its key. |
| **Licence** | The right to one numbered copy, held by a key made on the owner's device. |
| **Transfer log** | Run by the artist, or a host they pick, with free PWX software. Append-only, witnessed and mirrored. It decides who owns a copy now. The first valid entry wins. |
| **Escrow contract** | For stablecoin sales. A small public program that pays seller and artist and releases the locked key in one step, or refunds the buyer. It has no owner, no fee, no pause and no upgrades. |
| **Artist's confirmer** | For other payments. Software the artist runs. It signs that the artist's own share arrived, then releases the locked key to the buyer. It never sees the seller's money. The artist also names a **backup**. |

For large works such as films, one file per copy costs storage. A shared file with one key is
possible, but then one leaked key opens every copy, so draft 0 doesn't allow it.

## Terms the artist sets

```json
{
  "v": 0,
  "type": "pwx-sealed-terms",
  "copies": 50,
  "currency": "CAD",
  "price": "100.00",
  "resale": { "allowed": true, "royaltyBps": 1000, "royaltyMin": "10.00", "priceMin": "20.00" },
  "gifts": { "allowed": true, "fee": "0.00" },
  "deviceCheck": false
}
```

- `royaltyBps` is in hundredths of a percent, so 1000 is 10%.
- **Artist's share** = the larger of the percentage (rounded up to the smallest coin) and
  `royaltyMin`. The seller gets the rest. Each pays the fees on their own payment. A price below `royaltyMin` or
  `priceMin` is refused.
- Resales use the artist's currency, so the minimums keep their meaning.
- **Terms are locked per copy.** Each licence names the hash of the terms it was first sold under,
  through every resale. New terms apply only to copies not yet sold.

| Sale at 10%, minimum 10.00 | Price | Seller | Artist |
| --- | --- | --- | --- |
| Artist to Anna | 100.00 | | 100.00 |
| Anna to Ben | 150.00 | 135.00 | 15.00 |
| Ben to Carla | 300.00 | 270.00 | 30.00 |
| A resale at 40.00 | 40.00 | 30.00 | 10.00 |

## The licence

It extends the licence in PAYMENTS.md section 3:

```json
{
  "v": 0,
  "type": "pwx-sealed-licence",
  "id": "<128-bit random>",
  "work": "sha256:<work statement>",
  "terms": "sha256:<terms>",
  "copy": 7,
  "holder": "p256:<device key, one per licence>",
  "recovery": "p256:<optional backup key>"
}
```

`holder` is P-256 rather than PAYMENTS.md's Ed25519, because P-256 is what phone security chips
commonly support. Signatures follow PQX-DECISIONS.md D2, so one kind of statement can't pass as
another.

## Opening a work

1. At purchase, the app receives the copy's key, encrypted to the holder key, and compares its hash
   with the work statement. A wrong key is refused.
2. The app checks the licence and its transfers back to the artist, then opens the copy.
3. From then on it opens offline. No service has to stay alive for an owner to keep their work.
4. When online, the app checks the log. If the copy now belongs to someone else, it deletes the key.

## Resale

**The package is in escrow before anyone pays.** The seller's app locks the copy's key so that only
the buyer can ever read it, and only once payment is confirmed. Every resale starts the same way:

1. **Offer.** The seller signs the price, the buyer's key, the previous log entry, a deadline and
   the way to pay. The copy's key goes in with two layers: the inner one only the buyer can open,
   the outer one is removed on payment.
2. **Lock.** The log records the offer. The copy can't be offered to anyone else.

What happens next depends on how the buyer pays.

| Way to pay | What releases the package | If the seller stalls |
| --- | --- | --- |
| **A. Stablecoin escrow** | the contract, in the same step that pays both people | the buyer is refunded after the deadline |
| **B. Card or PayPal** | the seller's app and the artist's confirmer sign by themselves when the payments show in each account | the copy stays locked |
| **C. Bank transfer** | the seller confirms by hand | the copy stays locked |

### A. Stablecoin escrow

The outer layer is locked with a random secret made by the seller's app. The signed offer carries
the secret's hash.

1. The buyer's app checks the offer and the lock, then deposits the full price in the contract, with
   both shares, both addresses, the hash and the deadline fixed.
2. The seller's app checks the deposit against the offer and waits until the chain treats it as
   final. Then it sends the secret to the contract by itself.
3. If the hash matches, the contract pays the seller and the artist and publishes the secret, all in
   one transaction. The buyer's app uses the secret to remove the outer layer.
4. The log checks that transaction against the terms and names the new owner. The seller's app
   deletes its key.

- Publishing the secret is safe: the inner layer still opens only for the buyer.
- Anyone may send the secret. The money can only go to the two fixed addresses.
- If the coin refuses to pay one person, for example a blocked address, the release still completes
  and the contract holds that share for that address alone. Undoing the release would be worse: the
  secret would already be public, and the buyer could take a refund as well.
- The contract pays what the deposit says. It can't check the royalty, so the seller's app and the
  log must.
- After the deadline the secret no longer works, and the buyer can take a full refund. The seller's
  app never sends the secret in the last hour, so a slow network can't expose it after
  the refund opens.
- The work must be priced in the coin's own currency. Draft 0 does no conversion.
- Amounts and addresses are public on the chain. Buyer and seller each need a
  wallet and pay small network fees.

### B. Card or PayPal, and C. Bank transfer

The buyer makes **two direct payments**: the artist's share to the artist, and the rest to the
seller, each to that person's own account. The outer layer is locked to the artist's confirmer and
its backup.

1. The buyer's app shows both amounts and opens each person's own payment page or details.
2. The seller's app signs "I was paid". The confirmer signs "my share was paid". With B, each reads
   its own account and signs by itself.
3. With both signatures, the log names the new owner and the confirmer removes the outer layer. The
   seller's app deletes its key.

- **Cards can be reversed after the buyer has opened the work.** The seller sets `instantMax` in the
  offer. Up to that price, release is at once. Above it, release waits for a hold period.
- A copy can't be resold during the hold period. A reversed payment returns it to the seller.
- The lock ends without a sale only after the deadline **and** once seller and artist have each
  signed that they received nothing, or returned what they received.

### For every resale

- If the key turns out to be wrong, the seller's signed offer proves it. The artist, who keeps every
  copy's key, can send the right one to the owner named in the log.
- **Gift:** no price. Only `gifts.fee`, if any, is paid, to the artist.
- **First sale:** the same steps, with the artist as seller and one payment.
- **Licensed escrow company (later):** for expensive works, both sides may agree to use one. PWX
  would only read its "paid" notice.

## Rules

- The page is never trusted. Any failed check or unknown format means no.
- The log refuses a first sale of a copy number already sold, or one above `copies`.
- A sale needs every check to pass. Opening a copy already owned never needs a server.
- No person or company receives, holds, splits or forwards money meant for someone else. In a
  stablecoin sale only the contract holds it, and nobody can redirect it.
- The log stores salted fingerprints, not names, titles or prices. Keys are new for each licence.

## Threats

| Threat | Answer | Result |
| --- | --- | --- |
| Selling one copy twice | the first lock in the log wins | blocked by design |
| Skipping the royalty | A: the log checks what the contract paid. B and C: the confirmer must sign. No royalty, no new owner, and the app won't open the copy | blocked by design for an unchanged app |
| A false low price, with cash on the side | `royaltyMin`, `priceMin` | reduced |
| Handing over the phone or recovery key | none | **open** |
| Old owner keeps opening it | their app deletes the key at sale | a changed app can keep it |
| Changed app or rooted phone saves or shares the key | one key per copy, and the mark is inside the file | **that copy leaks, not the edition**; the mark names the copy, and the log shows its owners' keys |
| Screen or camera recording | the mark, if it survives | sometimes traceable |
| Someone removes the mark | none; comparing two copies makes it easier | **open** |
| Artist's stored keys are stolen | keep them offline or in hardware | **open: every copy could leak** |
| Artist disappears | owners hold their own keys | owned copies still open; lost keys can't be reissued |
| Seller is paid but denies it | A: ruled out by design, since payment and release are one step. B and C: the buyer's payment record, and the copy stays locked | B and C: **no arbiter; the buyer may need their bank or a court** |
| Seller locks in a wrong key | the buyer's app spots it; the signed offer proves it; the artist can send the right one | the buyer waits; **open if the artist is gone** |
| A flaw in the escrow contract | small, fixed code; an independent audit before real money | **open: it can't be patched, only replaced for new sales** |
| The coin's issuer freezes an address | the contract holds that share until it's unfrozen | delayed |
| The coin's issuer freezes the contract | none | **open** |
| Artist's confirmer disappears | the backup takes over | resales stop only if both are gone |
| A card buyer reverses payment and stays offline | `instantMax`, the hold period, and the log returns the copy | the buyer can keep opening it until online |
| Someone seals art they didn't make | signature and time stamp show who published it and when | authorship isn't proven |

## Why there are no key keepers

An earlier version split one key among five services that issued weekly passes. Run by one operator,
they'd be one service in practice. They also couldn't stop a changed app from saving the key, and
if they closed, every owner would lose access. Passing the key from owner to owner has the same
limit with changed apps, without the services.

What it gives up: a remote cut-off. No one can switch off an owner who stays offline.

## Decided by Valentyn Rukhaylo, 2026-12-29

- **Google's device check is optional, chosen by the artist.** Android can attest that a key is in
  hardware and the app is unchanged, but the proof rests on Google's root keys. `deviceCheck` is
  off by default, and the buyer sees it before paying.
- **Owners keep their copies for good**, whatever closes. Each owner holds the copy's key, so no
  advance release from the artist is needed.
- **Sales get their own live log**, one per artist, with entries in seconds and single-entry
  lookups. Today's public log is updated at each deploy, and devices download all of it.
- **The recovery key is optional.** With one, the copy's key is also encrypted to it, so an owner
  can move the copy to a new phone. Without one, a lost phone means a lost copy, and the app says
  so before the buyer pays.
- **The artist names a backup confirmer**, such as a second device or someone they trust. It confirms
  only the artist's own share.
- **The package is held in escrow, and released automatically on payment.** Stablecoin escrow is
  built first, then cards with automatic release. Bank transfer stays as the slow option.
- **The design avoids regulated roles from the start.** See the next section.

## Keeping the legal roles clear

PWX is a free format and free software. **ALTRU's only role is to publish it.** Under this spec:

| Role | Who has it | ALTRU's part |
| --- | --- | --- |
| Selling the work | the artist, as the seller of their own work | none |
| Reselling a copy | the owner | none |
| Receiving money | each person receives only their own | none: no payment account, split, fee or commission |
| Escrow contract | nobody controls it once it's published | publishes the code; has no key, fee or control |
| Running the log and confirmer | the artist, or a host they pick | supplies the free software |
| Listing works for sale | the artist's or owner's own page | none: no marketplace, search or promotion |
| Storing sealed files | the artist's own host | none |

**Why no one holds the money.** Under FINTRAC's July 2022 notice, someone provides payment services for
goods when three things are all true: they take payment instructions as an intermediary between
payer and payee, the payer agrees to pay through them, and the payee has an agreement with them to
get the money. A person who only accepts payment for what they supplied to their own customer isn't
covered. Here no one is meant to stand between payer and payee. The Bank of Canada's rules (RPAA) likewise
turn on performing a payment function as a service, and nobody here is meant to do that.

**The escrow contract is the least settled part.** No person holds the money, but how Canadian rules
treat publishing such a contract needs a lawyer's answer. Until then it runs with test money only.

**Resale is granted, not assumed.** A US court (music files) and the EU's top court (e-books) have
ruled against reselling digital copies without the rights holder's permission. So every licence says, in plain words: the artist lets the
owner transfer this copy, any technical copying the transfer needs is allowed, the old owner must
stop using it, and copyright stays with the artist.

**Kept out of PWX:** NFTs, tokens, shares in a work, and any talk of profit or investment. Someone
else can build an NFT link separately, on their own responsibility.

**Artists agree, before sealing,** that they own the rights, that they're the seller, and that sales
tax, refunds and consumer rules are theirs to handle.

**What design can't settle:**
- **Patents.** Others hold patents on nearby ideas. Search before the first release for real sales.
- **A lawyer's written view** on the roles above, the escrow contract and the licence wording, before
  the first sale with real money. This section is research, not legal advice.

If ALTRU ever runs a marketplace, a shared log for a fee, or a payment step, this section no longer
applies and the question starts again.

Source: [FINTRAC notice, 21 July 2022](https://fintrac-canafe.canada.ca/notices-avis/2022-07-21-eng).

## First test: pass or fail

One artwork in 50 copies, three Android devices or emulators, one confirmer with a
backup, the escrow contract on a test network, test money. Tests 1 to 10 run on ways A and B.

1. Artist sells to Anna, Anna to Ben, Ben to Carla. The artist and each seller get the exact amounts due.
2. After each sale, only the new owner can open the copy. The unchanged apps of Anna and Ben
   have deleted the key.
3. Anna signs two offers for the same copy. Exactly one is accepted.
4. A resale with the royalty missing, or one cent short, is refused.
5. With every server off, Carla can still open the copy. The key for copy 7 doesn't open copy 8,
   and the log can't read any key.
6. Payment succeeds but the buyer's app crashes before it gets the key. The buyer still gets the copy.
7. Nobody pays. After the deadline the seller gets the copy back, and can sell it again.
8. The artist changes the terms. Copies already sold keep the old ones.
9. Changing one byte of the file, licence, terms or a transfer makes it fail.
10. Copy 51 of 50 is refused.
11. With the main confirmer off, the backup completes a resale.
12. No person's account in the test ever receives money meant for someone else.
13. Way A: payment and release happen in one transaction, with no tap from the seller.
14. Way A: the seller never sends the secret. The buyer gets the full amount back after the deadline,
    and the secret no longer works.
15. Way A: a wrong secret, a changed address or a changed amount pays nobody.
16. Way B: at or below `instantMax` release is automatic. Above it, release waits.

It passes only if all sixteen do. Until then, no real money and no real buyers.
