/**
 * Red-team pass 5: binding a card number to one order.
 *
 * The attack: a skimmer on the merchant's own checkout page copies the SPIN
 * number as it's typed and races it at the same merchant, for the same
 * amount, on a different order shipped to the thief. Without order binding
 * the first charge wins. With it, the number works only for the order the
 * customer approved, and the thief's attempt doesn't burn the customer's.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MemoryPayEnvelopeStore,
  MemoryPayerKeyStore,
  PayEnvelopeIdempotencyConflictError,
  PayEnvelopeIntentError,
  PayEnvelopeService,
  canonicalIntent,
  isWellFormedIntent,
} from "../src/index.js";
import { describeIntent } from "../src/approval/index.js";
import { RP, ed25519Device, intentFor } from "./helpers/customer-device.js";
import { payEnvelopeStoreConformance } from "../src/testing/index.js";

const secrets = { hmac: "h".repeat(64), jws: "j".repeat(64) };
const owner = { userId: "integrator", payKeyId: "key_live" };
const req = { merchantId: "coffee-co", amount: 450, currency: "USD", channel: "CNP" };

function setup() {
  const payerKeys = new MemoryPayerKeyStore();
  const store = new MemoryPayEnvelopeStore();
  const service = new PayEnvelopeService({ store, secrets, payerKeys, webauthn: RP });
  return { payerKeys, store, service };
}

test("the thief's order at the real merchant is declined; the customer's order still goes through", async () => {
  const { service, store } = setup();
  const env = await service.create({ ...req, orderRef: "order-1001" }, owner);
  // Skimmed and raced: same merchant, same amount, the thief's own order.
  const thief = await service.resolve({ presentation: env.presentation, txnContext: { ...req, orderRef: "order-2002" } }, { callerMerchantId: "coffee-co" });
  assert.equal(thief.decision, "DECLINE");
  assert.equal(thief.reasonCode, "CONTEXT_MISMATCH");
  // Leaving the order out doesn't get around it.
  const bare = await service.resolve({ presentation: env.presentation, txnContext: { ...req } }, { callerMerchantId: "coffee-co" });
  assert.equal(bare.decision, "DECLINE");
  // Not burned: the customer's real order is charged.
  const real = await service.resolve({ presentation: env.presentation, txnContext: { ...req, orderRef: "order-1001" } }, { callerMerchantId: "coffee-co" });
  assert.equal(real.decision, "APPROVE");
  assert.equal(store.envelopes.get(env.envelopeId)?.orderRef, "order-1001");
});

test("unbound envelopes behave as before", async () => {
  const { service } = setup();
  const env = await service.create({ ...req }, owner);
  const r = await service.resolve({ presentation: env.presentation, txnContext: { ...req, orderRef: "anything" } }, { callerMerchantId: "coffee-co" });
  assert.equal(r.decision, "APPROVE");
});

test("the customer's signature covers the order", async () => {
  const { service, payerKeys } = setup();
  const d = ed25519Device("alice");
  payerKeys.add(d.key);
  const opts = (si: ReturnType<typeof d.sign>) => ({ signedIntent: si, requireCustomerSignature: true });
  // Signed for order-1001: creating it for another order, or for no order, is refused.
  const si1 = d.sign(intentFor("alice", { orderRef: "order-1001" }));
  await assert.rejects(service.create({ ...req, orderRef: "order-2002" }, owner, opts(si1)), (e: unknown) => e instanceof PayEnvelopeIntentError && e.code === "intent_mismatch");
  const si2 = d.sign(intentFor("alice", { orderRef: "order-1001" }));
  await assert.rejects(service.create({ ...req }, owner, opts(si2)), (e: unknown) => e instanceof PayEnvelopeIntentError && e.code === "intent_mismatch");
  // Signed with no order: binding one afterwards is refused too (the approval didn't say so).
  const si3 = d.sign(intentFor("alice"));
  await assert.rejects(service.create({ ...req, orderRef: "order-1001" }, owner, opts(si3)), (e: unknown) => e instanceof PayEnvelopeIntentError && e.code === "intent_mismatch");
  const si4 = d.sign(intentFor("alice", { orderRef: "order-1001" }));
  const env = await service.create({ ...req, orderRef: "order-1001" }, owner, opts(si4));
  assert.ok(env.presentation.pan);
  // The approval screen shows which order.
  assert.ok(describeIntent(si4.intent, { name: "Coffee Co.", verified: true }).details.includes("Order order-1001"));
});

test("old intents keep their exact bytes; malformed order refs are refused", async () => {
  const plain = intentFor("alice");
  assert.equal(canonicalIntent(plain), JSON.stringify([1, "alice", "coffee-co", 450, "USD", "CNP", plain.expiresAt, plain.nonce]));
  assert.equal(isWellFormedIntent({ ...plain, orderRef: "" }), false);
  assert.equal(isWellFormedIntent({ ...plain, orderRef: "has space" }), false);
  assert.equal(isWellFormedIntent({ ...plain, orderRef: "x".repeat(129) }), false);
  assert.equal(isWellFormedIntent({ ...plain, orderRef: "ORD-77/81" }), true);
  const { service } = setup();
  await assert.rejects(service.create({ ...req, orderRef: "bad ref" }, owner), RangeError);
});

test("idempotent retries must name the same order", async () => {
  const { service } = setup();
  await service.create({ ...req, orderRef: "order-1", idempotencyKey: "k1" }, owner);
  await assert.rejects(service.create({ ...req, orderRef: "order-2", idempotencyKey: "k1" }, owner), PayEnvelopeIdempotencyConflictError);
});

test("the in-memory store keeps the order (store conformance)", async () => {
  for (const c of payEnvelopeStoreConformance({ makeStore: async () => new MemoryPayEnvelopeStore(), ids: { userA: "u_a", userB: "u_b", keyA: "k_a", keyB: "k_b" } }).filter((c) => /order/.test(c.name))) {
    await c.run();
  }
});
