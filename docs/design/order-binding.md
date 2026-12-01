# Binding a SPIN card number to one order

Status: option 1 is built for the Pay Envelope API in Spin-Core 0.17 (red-team
pass 5): `orderRef` on create, in the customer's signed intent, and required on
resolve. Not yet enforceable on card-network authorizations (Stripe Issuing),
which don't reliably carry the merchant's order reference. Red-team pass 4, item 3.

## The attack

A SPIN card number is locked to one merchant, one exact amount, currency,
channel and a short time window, and works once. A skimmer on the merchant's
own checkout page (Magecart-style) can still copy the number as it's typed and
race it: buy from the same merchant, for the same amount, shipped to the
attacker, before the real order is charged. Whoever is charged first wins. The
customer's real order then fails, so it's noticed, but the attacker has the
goods.

A second, related gap: on real card networks, "the merchant" is identified by
data in the authorization (merchant id, name, category). Payment facilitators
such as Stripe, Square and Shopify put many sellers behind shared ids. If SPIN's
merchant lock resolves to the facilitator, a thief selling through the same
facilitator might pass.

## Options

1. **Merchant-signed order reference (strongest, needs merchants).** The
   merchant's checkout gets an order id and signs `(order id, amount, currency,
   merchant)` with a key enrolled at SPIN. The customer's approval covers that
   order id. At authorization, SPIN requires the order id to appear in the
   authorization data (for Stripe Issuing: `merchant_data` and, where present,
   the network's transaction or order reference) and match. A raced purchase
   has a different order id and is declined.
   *Cost:* merchant integration; network fields for order references vary and
   are not always passed through.
2. **Payment method token instead of a typed number.** For merchants that
   accept network tokens, SPIN provisions a token for the one transaction, so
   there is no number on the page to skim. *Cost:* depends on merchant and
   network support.
3. **Exact-match plus first-use review (no merchant change).** Keep today's
   binding, and when an approved number's first authorization comes from a
   different device fingerprint, IP region or shipping country than the
   approval (data Stripe Issuing provides in part), hold it for the customer to
   confirm. *Cost:* friction, partial coverage.
4. **Shorter windows.** Issue the number at the last moment of checkout with a
   window of seconds. Narrows the race; doesn't close it.

## Recommendation

- Now: option 4 by default (the API already supports 10-second windows), and
  record during the Stripe Issuing pilot exactly what merchant and order data
  real authorizations carry, including through facilitators.
- First merchant integrations: option 1 (built: pass `orderRef` when creating the
  envelope and when charging it).
- Don't claim protection against checkout-page skimming until option 1 or 2 is
  live. Today's claim stands: a stolen SPIN number fails at every other
  merchant and amount.
