# Payments: proposal

**Status: proposal, 2026-12-02. Nothing here is built or tested.** It builds on SPEC.md (manifest,
capabilities, receipts, the release status list), M4.md (the public log and key history),
QUARANTINE.md (sealed apps, encrypted app data), CAPABILITIES.md (update diffs, the capability
broker, the agent profile) and TIME-STAMPS.md (FreeTSA stamps). Legal notes are research, not
legal advice; every one is marked for a lawyer to confirm.

## The idea in one paragraph

A PWX app can be bought, subscribed to or paid per use without a store in between and without an
account. The signed manifest says what the app sells, for how much, and which payment rails the
seller takes. The **loader** (never the app) runs the purchase, shows what each rail reveals,
and receives a **licence**: a small document signed by a key the manifest names, time-stamped by
FreeTSA, bound to a key that never leaves the device. The loader checks the licence offline at
every launch, the same way it checks the package. PWX defines the handshake and the licence; it
doesn't pick a provider and doesn't sit in the money flow.

## What exists today, and what this reuses

- Permissions-Policy turns `payment` off for every app (SPEC.md section 3). That stays: apps never
  call the Payment Request API or a wallet themselves. Payment happens in the loader page.
- The manifest is signed and every field is checked; unknown capability keys reject it.
- Receipts and the release status list already show the pattern this needs: a signed document,
  checked offline, and a whole list downloaded so the loader never says which app it asks about.
- FreeTSA stamps (`lib/pwx-tsa.mjs`, `{ v, statement, tsa }`) are built and checked in the loader.
- Strict apps reach the loader only through the broker (`PwxUI.store` today; CAPABILITIES.md
  phase 4 for the rest). Entitlements go through the same channel.
- The agent profile (CAPABILITIES.md phase 5) gives agents named tools with approvals and budgets.
  Paying is one more acting tool.

## 1. Manifest: the `payments` block

A new top-level field, covered by the signature like everything else:

```json
"payments": {
  "seller": "Example Co.",
  "licenceKeys": ["ed25519:<base64 public key>"],
  "endpoint": "https://pay.example.com/pwx/v0",
  "terms": "sha256-<hash of the terms text served at endpoint/terms>",
  "refunds": { "days": 14 },
  "offers": [
    { "id": "full",    "model": "once",         "price": { "amount": "9.00", "currency": "USD" } },
    { "id": "monthly", "model": "subscription", "price": { "amount": "3.00", "currency": "USD" }, "period": "P1M" },
    { "id": "credits", "model": "metered",      "unit": "request", "price": { "amount": "0.002", "currency": "USD" }, "minTopUp": "5.00" }
  ],
  "rails": [
    { "type": "stablecoin", "asset": "USDC", "chains": ["base"], "payTo": "0x…" },
    { "type": "card",       "provider": "stripe" },
    { "type": "zk-credits", "vault": "ethereum:0x…", "server": "https://zk.example.com" },
    { "type": "http-402",   "scheme": "x402" }
  ],
  "free": ["view", "export"]
}
```

| Field | Rule |
| --- | --- |
| `licenceKeys` | 1–4 Ed25519 keys that may sign licences. They're online keys on the seller's server, so they're **not** the publisher key, which stays offline or in hardware (M4 section 0). Naming them in the signed manifest binds them to the publisher. |
| `endpoint` | `https://` only. The same origin rules as `network.connect` (no IP literals, no local names). The loader talks to it; the app never does. |
| `terms` | Hash of the terms text, so the seller can't change the terms behind a version. |
| `refunds.days` | The seller's own promise, shown before paying (section 6). |
| `offers[].model` | `once`, `subscription` (ISO 8601 `period`) or `metered` (`unit`, prepaid `minTopUp`). Amounts are decimal strings, never floats. |
| `rails` | What the seller accepts. Each type has its own fields (section 2). Unknown rail types are skipped, not rejected, so new rails don't break old loaders. |
| `free` | Optional: named features that never need a licence. Only the app enforces these; they're shown to the user so "free" means something. |

- An update that adds or changes `payments` (a new price, a new rail, a new `licenceKeys` entry) is
  shown as a change, like a new capability (CAPABILITIES.md phase 1). Higher prices and new
  licence keys need the user's yes; a lower price doesn't.
- The app learns its entitlement through the broker: `PwxUI.licence()` returns
  `{ offer, until, remaining }` or `null`. It never sees rail details, payer addresses or keys.
- **v0 limit: Strict apps only.** A Standard app runs on the page and could draw a fake payment
  sheet, so it gets no `payments` block until the loader can show its sheet where an app can't
  draw (open question 1).

## 2. Rails

All optional. A seller lists what it takes; the loader shows the user what each one reveals
before they choose.

### 2.1 Stablecoin (USDC on a low-fee chain)

`{ "type": "stablecoin", "asset": "USDC", "chains": ["base", "tempo"], "payTo": "0x…" }`.
The user pays from their own wallet; the quote carries a memo (the quote id) so the payment can be
matched without an account. On Tempo, fees are typically below USD 0.001 per transfer.
Tempo launched its mainnet in March 2026.

### 2.2 Private prepaid credits (zkAPI style)

`{ "type": "zk-credits", "vault": "ethereum:0x…", "server": "…" }`. The user deposits once into a
vault contract; their device later proves, with a zero-knowledge proof, that a funded note covers
a bounded spend. The server then issues a short-lived, dollar-capped key. Each spend publishes a nullifier, so a second spend of the same note is caught. The
seller learns that a valid payment for an amount happened, not who made it. This is live on
Ethereum mainnet (Groth16 over BN254, Poseidon commitments and nullifiers).
It hides who funded a session, not prompts, responses or network metadata.

In PWX, the zk server's capped key becomes a metered licence (section 3) that the loader holds.

### 2.3 Staked allowance

`{ "type": "staked-allowance", "token": "base:0x…", "perToken": { "amount": "1.00", "currency": "USD" }, "period": "P1D" }`.
The model is Venice's DIEM: each staked DIEM gives $1 of API credit per day, refreshed at
00:00 UTC, and unused credit doesn't roll over. Venice also requires an account with a linked wallet,
so it isn't identity-free as built. For PWX the loader would prove control of a staking address
by signing the quote; the seller checks the stake on chain. Issuing a tradable token raises
securities questions in Canada (section 9).

### 2.4 Card (fallback)

`{ "type": "card", "provider": "stripe" }`. The seller's endpoint answers a quote with a hosted
checkout URL; the loader opens it in a top-level window and waits for the endpoint to confirm.
Familiar and refundable through the card network, and the least private: the card network and
processor see the buyer's name and card.

### 2.5 HTTP 402 (x402 and similar)

`{ "type": "http-402", "scheme": "x402" }`. For pay-per-request APIs, mostly for agents: the
server answers 402 with its terms, the client pays and retries. x402 began at Coinbase in
May 2025. In 2026 the Linux Foundation set up the x402 Foundation,
which became operational on July 14, 2026. Stripe and Tempo's Machine
Payments Protocol (MPP) also uses 402, with session-based billing, and has
supported x402 since June 2026.

**Evaluation for PWX:** 402 suits *metered* use by agents and API calls the loader makes on the
app's behalf. It doesn't fit buying the app itself, where the loader needs a licence it can check
offline. Proposed use: a metered licence's spend runs over 402 when the seller's API speaks it.
The loader pays within the licence's cap, and every 402 payment is a broker call that's recorded
(section 4).

## 3. Licences (entitlements)

```json
{
  "licence": {
    "v": 1,
    "id": "<128-bit random, base64>",
    "app": "org.example.notes",
    "offer": "monthly",
    "holder": "ed25519:<device key, per app>",
    "from": "2026-12-02T18:00:00Z",
    "until": "2027-01-02T18:00:00Z",
    "limits": { "spend": "5.00", "currency": "USD" },
    "rail": "stablecoin",
    "quote": "<quote id>"
  },
  "sig": { "alg": "ed25519", "key": "<one of licenceKeys>", "sig": "…" },
  "stamp": { "v": 1, "statement": "<sha256 of the canonical licence>", "tsa": "<FreeTSA token>" }
}
```

- **Signed** over the canonical JSON by a key in the installed manifest's `licenceKeys`. The loader
  checks it offline at install, at every launch and after every update.
- **Bound to the device.** `holder` is a non-extractable WebCrypto key the loader made for this
  app on this device. A copied licence file is useless without that key. Moving it to another
  device is a new holder key signed by the old one (open question 4).
- **Time-stamped** by FreeTSA (the format and checks of `lib/pwx-stamp.mjs`). The stamp proves the
  licence existed by a time ALTRU and the seller don't control, which matters for disputes and
  for "bought before the price changed".
- **No account, no identity.** The licence names an app, an offer and a device key. No email, no
  name, no payer address.
- **Expiry offline.** `until` is checked against the device clock, with a high-water mark: the
  loader remembers the latest time it has seen from a stamp or the status list, and never
  accepts a clock earlier than that. Winding the clock back doesn't extend a subscription past
  the last trusted time (open question 5).
- **Stored with the app record** in the loader's library, not in app data. It isn't secret; the
  holder key is the secret, and it never leaves the loader.

### Revocation and refunds

The seller publishes a **licence status list**, a signed list of revoked licence ids with a
reason (`refunded`, `chargeback`, `fraud`). The loader downloads it whole from
`endpoint/status`, about once a day, like the release status list. Asking about one licence
would tell the seller which device is using the app.
Every list carries a FreeTSA stamp. Optionally it's logged in the public log, so a seller who
revokes paid licences without cause is caught in public (open question 6).

## 4. Handshake

The same for every rail; only steps 4 and 5 change.

```
User        Loader (verified page)                  Seller endpoint            Rail
 |  Buy  ->  |                                              |                      |
 |           | 1. offer + rails from the verified manifest  |                      |
 |  <- sheet | 2. shows price, terms, what each rail reveals|                      |
 |  pick  -> | 3. makes holder key; POST /quote             |                      |
 |           |    { app, version, offer, rail, holder, nonce } ->                  |
 |           |    <- quote { id, amount, currency, rail params, expires, terms }   |
 |           |       signed by a licenceKey; checked here   |                      |
 |  approve->| 4. pays on the rail ------------------------------------------------>|
 |           | 5. POST /claim { quote id, payment proof, holder signature } ->     |
 |           |                                              | checks settlement <--|
 |           |    <- licence (signed, stamped)              |                      |
 |  <- done  | 6. checks licence offline; stores it; tells the app via the broker  |
```

- **Quotes are signed and short-lived** (15 minutes), and a quote id pays once. The amount in the
  quote must match the manifest's offer, or a top-up within `minTopUp` rules. A seller endpoint
  can't charge more than the signed manifest says.
- **Payment proof per rail:**
  - stablecoin: the transaction hash. The seller checks the transfer, memo and confirmations itself.
  - card: the endpoint's own record of the completed checkout for that quote.
  - zk-credits: the proof and nullifier, checked by the zk server.
  - staked allowance: a signature from the staking address over the quote id.
- **The app never sees the sheet or the rail.** It can ask the loader to start a purchase
  (`PwxUI.buy(offer)`), and the loader shows its own sheet. The app gets `true` or `false`.
- **Network.** Every call goes from the loader page to `endpoint`, which sees the IP address.
  The loader offers to route these calls through a relay the user picks (open question 7).

## 5. Agents as payers

With the agent profile (CAPABILITIES.md phase 5), paying is an acting tool:

```json
"agent": { "tools": { "pay": { "act": true, "cap": { "amount": "20.00", "currency": "USD", "period": "P1D" }, "askAbove": "2.00" } } }
```

- The user sets the cap and the threshold when granting; the manifest only proposes them.
- Below `askAbove`, payments within the cap go through and are recorded. Above it, or past the cap,
  the loader asks.
- **Approval on another device:** the ask can go to the user's phone through an approver such as
  Lullwire Band, whose phone approvals and signed receipts already exist. PWX would define a small approver interface: a signed request
  and a signed yes or no, bound to the quote id. Band would be one approver (open question 8).
- Every agent payment is in the tool-call record (tool, amount, quote id, rail, result), which the
  agent can't edit.

## 6. Refunds, disputes and revocation without a store

- **Refund promise in the signed manifest** (`refunds.days`). A refund is the seller paying back on
  the same rail and listing the licence as `refunded`.
- **Card** payments keep the card network's chargebacks. **Stablecoin** and **zk** payments have
  no chargeback: the loader says so on the sheet before paying.
- **Evidence without a store:** the user holds the signed quote, the payment proof and the
  stamped licence, or the signed quote and proof with no licence. Together they show what was
  promised, what was paid and when, to anyone, including a court or a public monitor.
- **Disputes** have no PWX arbiter. Options: an optional third party the seller names in the
  manifest, or published complaints in the log next to the seller's key history (open question 9).

## 7. Privacy: who can see what

| Party | Card | Stablecoin | zk credits | Staked allowance | HTTP 402 |
| --- | --- | --- | --- | --- | --- |
| **Seller** | name and card details via the processor, amount, IP | payer address, amount, IP | that a paid spend happened, and the amount; IP | staking address, IP | payer address (x402), IP, request content |
| **Payment server / processor** | everything the card shows | the chain itself | the vault deposit, not which spend it funds | the token contract and Venice-style service | facilitator: payer, amount, resource |
| **Chain** | none | sender, receiver, amount, time, forever | the deposit, then unlinkable nullifiers | stake and transfers, forever | as stablecoin |
| **Network** | TLS metadata, IP | as card, plus wallet RPC calls | as card | as card | as card |
| **PWX / ALTRU** | none | none | none | none | none |

- **Minimum data per rail:** the loader sends only the fields in section 4. No email, no device
  name, no app data. A seller that asks for more is asking outside PWX.
- **What nothing here hides:** IP addresses, timing, and what the app does after it's paid for.
  For metered APIs the seller still sees the requests. Recommendation: offer a relay, and Tor
  where it matters, and say plainly on the sheet what each rail reveals.
- **Licence ids are random per purchase**, the status list is downloaded whole, and the holder
  key is per app. One seller can't link two of the user's apps through PWX.

## 8. Threat model

| Threat | Defence | Status |
| --- | --- | --- |
| A fake seller endpoint, or a host that swaps it | `endpoint` and `licenceKeys` come from the signed manifest; quotes and licences must be signed by a `licenceKey` | design |
| A seller charges more than the manifest says | the loader refuses a quote above the signed offer | design |
| A forged licence | Ed25519 signature by a `licenceKey`, checked offline at every launch | design |
| A licence copied to another device | bound to a non-extractable holder key | design; a full copy of the browser profile with its keys is not stopped |
| A payment proof replayed for a second licence | quote ids pay once; stablecoin memo bound to the quote | design |
| zk credits spent twice | nullifiers | built in zkAPI (not by PWX) |
| A seller takes money and sends no licence | signed quote + payment proof + FreeTSA time = public evidence | detection only |
| A seller revokes paid licences | revocations need a reason, carry a stamp and can be logged | detection only (open question 6) |
| An app fakes a payment sheet to phish | payment runs only in the loader; Strict apps can't draw on the page; Standard apps excluded in v0 | design |
| A stolen licence key mints licences | licence keys are named in the signed manifest; the seller rotates them in a new release; the public log shows when | **open**: no licence-key revocation before an update ships (open question 3) |
| An agent overspends | user-set cap and threshold, approvals on another device, a record it can't edit | design |
| A device clock wound back | high-water mark from stamps and status lists | reduced, not closed |
| Tracking through payments | per-app holder keys, random licence ids, whole-list status checks, optional relay | reduced; chain analysis and card details remain per rail |
| A replaced loader (compromised host) runs the payment sheet | the Quarantine lockdown; licences and holder keys are app data, encrypted at rest | **reduced, not closed**: the same gap as any hosted page; pwx-local closes it |

## 9. Rails compared

Fees are typical figures, not quotes. Legal notes are research for Canada, for a lawyer to confirm.

| | Privacy | Fees | UX | Refunds | Canada: legal and KYC notes |
| --- | --- | --- | --- | --- | --- |
| **Card (Stripe)** | lowest: name and card | card rates | familiar | chargebacks | The processor carries the licensing; the seller is a normal merchant. Stripe's stablecoin acceptance is for US businesses only, so a Canadian seller takes cards, not stablecoins, through Stripe. |
| **USDC on Base / Tempo** | pseudonymous, public forever | sub-cent to cents | needs a wallet | seller's goodwill | USDC is one of the stablecoins Canadian trading platforms may offer. The Stablecoin Act received royal assent in March 2026, and its regulations were proposed in October 2026. A seller taking USDC for its own app is a merchant; **anyone handling payments for other sellers** risks being an MSB. FINTRAC treats payment services for goods and services as remitting funds or dealing in virtual currency. |
| **zk credits** | highest for the payer | Ethereum fees on deposit, then off-chain | needs a wallet once; then invisible | none built in | The same MSB question for whoever runs a shared vault for many sellers. A seller running its own is closest to a merchant. Untested by regulators. |
| **Staked allowance** | pseudonymous (staking address) | gas to stake | needs tokens | none | Issuing a tradable token may be a securities matter; not for v0. |
| **HTTP 402** | as stablecoin | as stablecoin | invisible to agents | none | As stablecoin. The x402 "facilitator" role may be a payment service. |

Two Canadian rules apply to **any** service that holds or moves money for others, including if
ALTRU ever ran a shared payment server:
- **FINTRAC:** MSBs must register before operating, and keep a record when they receive virtual
  currency worth $10,000 or more.
- **RPAA:** payment service providers must register with the Bank of Canada before performing
  retail payment activities, in force since September 8, 2025.

**Proposed position:** PWX ships only the handshake and the loader side. Each seller runs its own
endpoint and is the merchant of record. ALTRU runs no shared payment server unless a lawyer has
looked at it first.

## 10. Reference flows

### 10.1 Stablecoin (USDC on Base), one-time purchase

1. The manifest offers `full` at 9.00 USD with rail `stablecoin` (`USDC`, `base`, `payTo`).
2. The user taps Buy. The sheet says the payment is public on Base, can't be charged back, and
   is refundable within 14 days by the seller's promise.
3. The loader makes a holder key, then POSTs `/quote`. It gets back
   `{ id: "q_…", amount: "9.00", asset: "USDC", chain: "base", payTo, memo: "q_…", expires }`,
   signed by a licence key, and checks the signature.
4. The loader opens the user's wallet with a transfer request (EIP-681 link or an injected
   provider in the loader page only; open question 2). The memo carries the quote id.
5. The loader POSTs `/claim { quote: "q_…", tx: "0x…", holderSig }`. The endpoint waits for the
   confirmations it requires, checks amount, asset, receiver and memo, and returns the signed,
   stamped licence.
6. The loader checks the licence and stores it. `PwxUI.licence()` now returns `{ offer: "full" }`.

The seller runs, at minimum: `/quote`, `/claim`, `/status`, `/terms`, a Base RPC to read
transfers, a licence key and a FreeTSA client.

### 10.2 Card (Stripe), monthly subscription

1. The manifest offers `monthly` at 3.00 USD every `P1M` with rail `card`.
2. The sheet says the processor will see the name and card, and that chargebacks apply.
3. POST `/quote` returns `{ id, amount, checkout: "https://checkout.stripe.com/…", expires }`, signed.
4. The loader opens the checkout URL in a new top-level window; the app frame is untouched. The
   user pays.
5. The loader polls POST `/claim { quote, holderSig }` until the endpoint has the completed
   checkout for that quote, from its own webhook. It returns a licence valid to the end of the
   period.
6. **Renewal:** near `until`, the loader asks `/claim` for a renewed licence for the same holder.
   The endpoint issues one if the subscription is still paid. Cancelling is done with the
   processor or the seller. A refund or chargeback puts the licence id on `/status`.

## 11. Open questions

1. **Standard apps:** keep payments Strict-only, or find a sheet a Standard app provably can't
   draw over?
2. **Wallets in the loader:** EIP-681 links and WalletConnect-style pairing work without injecting
   anything into the loader page. An injected browser-extension provider would run code in the
   loader origin. Which do we allow?
3. **Licence key compromise:** list `licenceKeys` in the publisher's key history (M4) so they can
   be revoked from the log without a new release, or keep them only in the manifest?
4. **Moving a licence to another device:** signed hand-over from the old holder key, a per-licence
   seat count, or "buy per device"?
5. **Offline subscriptions:** how long a subscription keeps working without any trusted time,
   compared with the 30 days the release status list allows.
6. **Licence revocations in the public log:** public accountability against a new way for sellers
   to be tracked or mass-revoke. Default on or off?
7. **Relay for payment calls:** ship a default relay (who runs it?), support Oblivious HTTP, or
   only document Tor?
8. **Approver interface:** the shape of a signed approval request and answer, and whether Lullwire
   Band's existing phone approvals can speak it without changes.
9. **Disputes:** stay out of disputes entirely, name an optional arbiter in the manifest, or
   allow public complaints in the log?
10. **Taxes:** sales tax and VAT depend on where the buyer is. A licence carries no address, so
    the seller has to ask for a region at quote time. That's a privacy cost to state plainly.
11. **Legal review (Canada)** before anything ships. Is a seller taking USDC directly only a
    merchant? Is a seller-run zk vault an MSB? What does a shared relay need? Plus the RPAA
    position for any ALTRU-run service.
12. **Which rail first:** proposed: the card rail, because it's the widest; then stablecoin; zk
    credits once a seller wants them. 402 for agents comes with the agent profile.

## Sources (checked 2026-12-02)

- x402: [Coinbase whitepaper](https://x402.org/x402-whitepaper.pdf), [specification v2](https://raw.githubusercontent.com/x402-foundation/x402/main/specs/x402-specification-v2.md), [Decrypt: x402 Foundation](https://decrypt.co/382551/what-is-x402-how-ai-agents-pay-with-crypto)
- zkAPI: [Ethereum Foundation, 2026-10-01](https://blog.ethereum.org/2026/10/01/introducing-zkapi), [Cryptonomist](https://en.cryptonomist.ch/2026/10/03/private-metered-api-payments/), [Altcoin Buzz](https://www.altcoinbuzz.io/zkapi-lets-ethereum-users-pay-for-apis-without-identity)
- Venice DIEM: [Venice docs](https://docs.venice.ai/overview/vvv-diem)
- Tempo and MPP: [Stripe docs](https://docs.stripe.com/stablecoins/ecosystem/tempo), [Everstake](https://everstake.one/resources/blog/what-is-tempo-stripe-and-paradigms-stablecoin-payments-blockchain-explained)
- Stripe stablecoin acceptance: [Stripe docs](https://docs.stripe.com/payments/stablecoin-payments)
- Canada: [FINTRAC, MSBs](https://www.fintrac-canafe.gc.ca/msb-esm/intro-eng/), [FINTRAC, records](https://fintrac-canafe.canada.ca/guidance-directives/recordkeeping-document/record/msb-eng), [Bank of Canada, RPAA](https://www.bankofcanada.ca/?p=234808), [Canada Gazette: Stablecoin Regulations](https://gazette.gc.ca/rp-pr/p1/2026/2026-10-24/html/reg1-eng.html), [Blakes: specified stablecoins](https://www.blakes.com/insights/trading-in-stablecoins-in-canada-new-osc-decision-offers-relief-from-registration/)
