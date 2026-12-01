/**
 * The agent SDK (@spin/core/agent) and its MCP server, against SPIN's real
 * decision code: a small stand-in for the Pay Envelope API built on
 * PayEnvelopeService, reached through a fetch function.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import {
  MemoryMandateStore,
  MemoryPayEnvelopeStore,
  MemoryPayerKeyStore,
  PayEnvelopeIntentError,
  PayEnvelopeService,
  mandateChallenge,
  verifySignedIntent,
  type Mandate,
  type SignedIntent,
} from "../src/index.js";
import {
  SpinAgent,
  awsKmsSigner,
  createSpinMcpHandler,
  generateDevAgentKey,
  p256Signer,
  type KmsLike,
} from "../src/agent/index.js";

const secrets = { hmac: "h".repeat(64), jws: "j".repeat(64) };
const API_KEY = "sp_test_platform";

function world() {
  const payerKeys = new MemoryPayerKeyStore();
  const mandates = new MemoryMandateStore();
  const service = new PayEnvelopeService<string, string>({ store: new MemoryPayEnvelopeStore(), secrets, payerKeys, mandates });
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  payerKeys.add({ payerId: "alice", keyId: "phone", scheme: "ed25519", publicKey: publicKey.export({ format: "der", type: "spki" }).toString("base64url"), revokedAt: null });
  const dev = generateDevAgentKey();
  payerKeys.add({ payerId: "alice", keyId: "agent-1", scheme: "ecdsa-p256", publicKey: dev.publicKey, revokedAt: null, role: "agent" });
  const created: string[] = [];
  const setRule = (over: Partial<Mandate> = {}) => {
    const mandate: Mandate = {
      v: 1, payerId: "alice", agentKeyId: "agent-1", merchants: ["coffee-co"], currency: "USD",
      maxPerPurchase: 2_000, maxPerDay: 5_000, channel: null,
      expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(), nonce: `mandate-${randomBytes(8).toString("hex")}`, ...over,
    };
    mandates.add({ mandate, keyId: "phone", signature: nodeSign(null, mandateChallenge(mandate), privateKey).toString("base64url") });
    return mandate.nonce;
  };
  const calls: string[] = [];
  const keyScope: { scope: "agent" | "account"; payerId?: string } = { scope: "agent", payerId: "alice" };
  const requests = new Map<string, { id: string; status: string; purchase: SignedIntent["intent"]; note: string | null; expiresAt: string; payerId: string; agentKeyId: string; collectToken: string; approval?: SignedIntent }>();
  /** The person's phone approving a request, through the approval kit. */
  const personApproves = async (id: string) => {
    const { approveAgentRequest, newIntent } = await import("../src/approval/index.js");
    const r = requests.get(id)!;
    const intent = newIntent({ payerId: "alice", merchantId: r.purchase.merchantId, amount: r.purchase.amount, currency: r.purchase.currency, channel: r.purchase.channel as "CNP" | "CP" | null });
    r.approval = (await approveAgentRequest({
      intent, payee: { name: "Coffee Co.", verified: true }, agentName: "Shopping assistant", note: r.note, keyId: "phone",
      confirm: async () => true, sign: async (c) => new Uint8Array(nodeSign(null, c, privateKey)),
    })) as SignedIntent;
    r.status = "approved";
  };
  /** The Pay Envelope API, as far as the agent uses it. */
  const fakeFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    calls.push(`${method} ${url.pathname}`);
    const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (new Headers(init?.headers).get("authorization") !== `Bearer ${API_KEY}`) return reply(401, { error: { code: "invalid_api_key", message: "bad key" } });
    let m: RegExpMatchArray | null;
    // The key is an agent key scoped to alice (red-team pass 6).
    if (method === "GET" && url.pathname === "/api/v1/pay/key") return reply(200, { environment: "test", scope: keyScope.scope, ...(keyScope.payerId ? { payerId: keyScope.payerId } : {}) });
    if (method === "GET" && (m = url.pathname.match(/^\/api\/v1\/pay\/payers\/([^/]+)\/mandates$/))) {
      const since = Date.now() - 86_400_000;
      return reply(200, {
        mandates: [...mandates.mandates.values()]
          .filter((s) => s.signed.mandate.payerId === m![1])
          .map((s) => ({
            mandateId: s.signed.mandate.nonce,
            ...s.signed.mandate,
            revokedAt: s.revokedAt?.toISOString() ?? null,
            spentLast24h: mandates.spend.filter((x) => x.mandateId === s.signed.mandate.nonce && x.at.getTime() >= since).reduce((a, x) => a + x.amount, 0),
          })),
      });
    }
    if (method === "POST" && url.pathname === "/api/v1/pay/envelopes") {
      const body = JSON.parse(String(init!.body));
      try {
        const out = await service.create(
          { merchantId: body.merchantId, amount: body.amount, currency: body.currency, channel: body.channel, ...(body.orderRef ? { orderRef: body.orderRef } : {}) },
          { userId: "platform", payKeyId: "k" },
          { signedIntent: body.signedIntent as SignedIntent, requireCustomerSignature: true },
        );
        created.push(out.envelopeId);
        return reply(201, { ...out, mode: "simulation" });
      } catch (e) {
        if (e instanceof PayEnvelopeIntentError) return reply(e.code === "intent_replayed" ? 409 : 403, { error: { code: e.code, message: e.message } });
        throw e;
      }
    }
    if (method === "GET" && (m = url.pathname.match(/^\/api\/v1\/pay\/envelopes\/([^/]+)\/status$/))) {
      const e = await service.getStatus(m[1]!, { payKeyId: "k" });
      return e ? reply(200, { envelopeId: e.id, usedAt: e.usedAt?.toISOString() ?? null, expiredAt: null, decision: e.decision }) : reply(404, { error: { code: "not_found", message: "Envelope not found" } });
    }
    // Step-up approval requests (SPIN Pay implements these; this stand-in keeps the same shapes).
    if (method === "POST" && (m = url.pathname.match(/^\/api\/v1\/pay\/payers\/([^/]+)\/approval-requests$/))) {
      const body = JSON.parse(String(init!.body));
      const si = body.signedIntent as SignedIntent;
      const key = await payerKeys.findKey(m[1]!, si.keyId);
      if (!key || key.role !== "agent" || !verifySignedIntent(si, key) || si.intent.mandateId !== undefined) return reply(403, { error: { code: "request_invalid", message: "bad request signature" } });
      const id = `apr_${randomBytes(6).toString("hex")}`;
      const collectToken = randomBytes(16).toString("hex");
      requests.set(id, { id, status: "pending", purchase: si.intent, note: body.note ?? null, expiresAt: new Date(Date.now() + 600_000).toISOString(), payerId: m[1]!, agentKeyId: si.keyId, collectToken });
      return reply(201, { requestId: id, status: "pending", expiresAt: requests.get(id)!.expiresAt, collectToken });
    }
    if (method === "GET" && (m = url.pathname.match(/^\/api\/v1\/pay\/approval-requests\/([^/]+)$/))) {
      const r = requests.get(m[1]!);
      return r ? reply(200, { requestId: r.id, payerId: r.payerId, agentKeyId: r.agentKeyId, status: r.status, expiresAt: r.expiresAt, note: r.note }) : reply(404, { error: { code: "not_found", message: "no request" } });
    }
    if (method === "POST" && (m = url.pathname.match(/^\/api\/v1\/pay\/approval-requests\/([^/]+)\/collect$/))) {
      const r = requests.get(m[1]!);
      if (!r || r.status !== "approved") return reply(409, { error: { code: "not_approved", message: "not approved" } });
      if (JSON.parse(String(init!.body)).collectToken !== r.collectToken) return reply(403, { error: { code: "collect_token_invalid", message: "wrong agent" } });
      r.status = "collected";
      const si = r.approval!;
      const out = await service.create({ merchantId: si.intent.merchantId, amount: si.intent.amount, currency: si.intent.currency }, { userId: "platform", payKeyId: "k" }, { signedIntent: si, requireCustomerSignature: true });
      return reply(201, { ...out, requestId: r.id });
    }
    return reply(404, { error: { code: "not_found", message: "no route" } });
  };
  const agent = (over: Partial<ConstructorParameters<typeof SpinAgent>[0]> = {}) =>
    new SpinAgent({ baseUrl: "https://spin.test/api/v1/pay/", apiKey: API_KEY, payerId: "alice", signer: p256Signer("agent-1", dev.privateKey), fetch: fakeFetch, ...over });
  return { service, mandates, setRule, agent, dev, calls, created, requests, personApproves, keyScope };
}

test("the agent buys within its rule; the card number works once, at that merchant, for that amount", async () => {
  const w = world();
  const ruleId = w.setRule();
  const a = w.agent();
  const rules = await a.rules();
  assert.equal(rules.length, 1);
  assert.equal(rules[0]!.remainingToday, 5_000);

  const r = await a.buy({ merchantId: "coffee-co", amount: 1_250, currency: "usd" });
  assert.ok(r.ok, JSON.stringify(r));
  assert.equal(r.mandateId, ruleId);
  const charge = (merchantId: string, amount: number) =>
    w.service.resolve({ presentation: { pan: r.pan }, txnContext: { merchantId, amount, currency: "USD" } }, { callerMerchantId: merchantId });
  assert.equal((await charge("thief-shop", 1_250)).decision, "DECLINE");
  assert.equal((await charge("coffee-co", 1_250)).decision, "APPROVE");
  assert.equal((await charge("coffee-co", 1_250)).decision, "DECLINE", "single use");
  assert.equal((await a.rules())[0]!.remainingToday, 3_750);

  const s = await a.status(r.envelopeId);
  assert.ok(s.ok && s.status.usedAt);
});

test("outside the rule, the agent gets a plain-language refusal and doesn't ask SPIN for a card", async () => {
  const w = world();
  w.setRule();
  const a = w.agent();
  const cases: [Parameters<SpinAgent["buy"]>[0], RegExp][] = [
    [{ merchantId: "thief-shop", amount: 100, currency: "USD" }, /No standing rule covers merchant "thief-shop"/],
    [{ merchantId: "coffee-co", amount: 100, currency: "EUR" }, /in USD, not EUR/],
    [{ merchantId: "coffee-co", amount: 2_001, currency: "USD" }, /over the per-purchase limit of 20.00 USD/],
  ];
  for (const [p, why] of cases) {
    const r = await a.buy(p);
    assert.ok(!r.ok && r.code === "no_matching_rule" && why.test(r.message), JSON.stringify(r));
  }
  assert.ok(!w.calls.some((c) => c.startsWith("POST")), "no card was requested");
  const none = await world().agent().buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!none.ok && /No active standing rule/.test(none.message));
});

test("the daily limit: three $20 purchases fit under $50 only twice", async () => {
  const w = world();
  w.setRule();
  const a = w.agent();
  assert.ok((await a.buy({ merchantId: "coffee-co", amount: 2_000, currency: "USD" })).ok);
  assert.ok((await a.buy({ merchantId: "coffee-co", amount: 2_000, currency: "USD" })).ok);
  const third = await a.buy({ merchantId: "coffee-co", amount: 2_000, currency: "USD" });
  assert.ok(!third.ok && /10.00 USD is left/.test(third.message), JSON.stringify(third));
});

test("SPIN's server has the last word: a rule revoked after the agent looked, or another agent's key, is refused there", async () => {
  const w = world();
  const ruleId = w.setRule();
  // The agent's view of the rules is stale: the person revoked it a moment ago.
  const a = w.agent();
  const stale = await a.rules();
  w.mandates.revoke("alice", ruleId);
  const sneaky = new SpinAgent({
    baseUrl: "https://spin.test/api/v1/pay", apiKey: API_KEY, payerId: "alice", signer: p256Signer("agent-1", w.dev.privateKey),
    fetch: async (input, init) => {
      if (String(input).endsWith("/mandates")) return new Response(JSON.stringify({ mandates: stale.map((r) => ({ ...r, agentKeyId: "agent-1", revokedAt: null })) }), { status: 200 });
      return (w.agent() as any).fetch(input, init);
    },
  });
  const r = await sneaky.buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!r.ok && r.code === "mandate_invalid", JSON.stringify(r));

  // A key that isn't the enrolled agent key: the rule isn't listed for it, and forcing the request still fails.
  w.setRule();
  const impostor = w.agent({ signer: p256Signer("agent-1", p256.utils.randomSecretKey()) });
  const r2 = await impostor.buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!r2.ok && r2.code === "intent_invalid", JSON.stringify(r2));
});

test("a wrong API key is reported, not thrown", async () => {
  const w = world();
  w.setRule();
  const r = await w.agent({ apiKey: "sp_test_wrong" }).buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!r.ok && r.code === "invalid_api_key");
});

test("awsKmsSigner asks KMS to sign the challenge (RAW, ECDSA_SHA_256), and the result verifies", async () => {
  const dev = generateDevAgentKey();
  const seen: unknown[] = [];
  const kms: KmsLike = {
    async sign(input) {
      seen.push(input);
      // What KMS does with MessageType RAW: SHA-256 the message, then sign; DER out.
      return { Signature: p256.sign(input.Message, dev.privateKey, { format: "der" }) };
    },
  };
  const signer = awsKmsSigner({ keyId: "agent-1", kmsKeyId: "arn:aws:kms:us-east-1:1:key/abc", kms });
  const { newIntent, intentChallenge } = await import("../src/approval/index.js");
  const intent = newIntent({ payerId: "alice", merchantId: "coffee-co", amount: 450, currency: "USD", mandateId: "mandate-0123456789ab" });
  const sig = Buffer.from(await signer.sign(intentChallenge(intent))).toString("base64url");
  assert.equal((seen[0] as any).MessageType, "RAW");
  assert.equal((seen[0] as any).SigningAlgorithm, "ECDSA_SHA_256");
  assert.equal(verifySignedIntent({ intent, keyId: "agent-1", signature: sig }, { payerId: "alice", keyId: "agent-1", scheme: "ecdsa-p256", publicKey: dev.publicKey, revokedAt: null, role: "agent" }), true);
  // The SPKI the dev helper reports is the one the enrollment API takes.
  assert.equal(Buffer.from(dev.spki, "base64url").subarray(-65).toString("base64url"), dev.publicKey);
});

test("MCP: initialize, list tools, buy with a decimal amount, refusals come back as tool errors", async () => {
  const w = world();
  w.setRule();
  const handle = createSpinMcpHandler(w.agent());
  const rpc = async (id: number, method: string, params?: object) => (await handle({ jsonrpc: "2.0", id, method, params })) as any;

  const init = await rpc(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } });
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.ok(init.result.capabilities.tools);
  assert.equal(await handle({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
  assert.equal((await rpc(9, "initialize", { protocolVersion: "1999-01-01" })).result.protocolVersion, "2025-06-18");

  const tools = (await rpc(2, "tools/list")).result.tools.map((t: { name: string }) => t.name);
  assert.deepEqual(tools, ["spin_rules", "spin_buy", "spin_request_approval", "spin_check_approval", "spin_purchase_status"]);

  const rules = (await rpc(3, "tools/call", { name: "spin_rules", arguments: {} })).result;
  assert.match(rules.content[0].text, /coffee-co: up to 20\.00 USD per purchase, 50\.00 of 50\.00 USD left/);

  const buy = (await rpc(4, "tools/call", { name: "spin_buy", arguments: { merchantId: "coffee-co", amount: "12.50", currency: "usd" } })).result;
  assert.equal(buy.isError, undefined, JSON.stringify(buy));
  assert.equal(buy.structuredContent.amount, "12.50");
  assert.match(buy.content[0].text, /works once, at coffee-co, for exactly 12\.50 USD/);
  const status = (await rpc(5, "tools/call", { name: "spin_purchase_status", arguments: { envelopeId: buy.structuredContent.envelopeId } })).result;
  assert.match(status.content[0].text, /not used yet/);

  const refused = (await rpc(6, "tools/call", { name: "spin_buy", arguments: { merchantId: "thief-shop", amount: "5", currency: "USD" } })).result;
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /SPIN refused \(no_matching_rule\)/);

  const bad = (await rpc(7, "tools/call", { name: "spin_buy", arguments: { merchantId: "coffee-co", amount: "12.505", currency: "USD" } })).result;
  assert.equal(bad.isError, true);
  assert.equal((await rpc(8, "tools/call", { name: "spin_transfer_all", arguments: {} })).error.code, -32602);
  assert.equal((await rpc(10, "resources/list")).error.code, -32601);
  assert.equal(((await handle({ nope: true })) as any).error.code, -32600);
});

test("MCP: the model never sees the API key or the signing key", async () => {
  const w = world();
  w.setRule();
  const handle = createSpinMcpHandler(w.agent());
  const out = JSON.stringify([
    await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    await handle({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "spin_rules", arguments: {} } }),
    await handle({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "spin_buy", arguments: { merchantId: "coffee-co", amount: "1", currency: "USD" } } }),
  ]);
  assert.ok(!out.includes(API_KEY));
  assert.ok(!out.includes(Buffer.from(w.dev.privateKey).toString("hex")));
  assert.ok(!out.includes(Buffer.from(w.dev.privateKey).toString("base64url")));
});

test("step-up: the agent asks, the person approves on their phone, the agent collects one card number once", async () => {
  const w = world();
  w.setRule();
  const a = w.agent();
  const over = await a.buy({ merchantId: "coffee-co", amount: 3_500, currency: "USD" });
  assert.ok(!over.ok && over.code === "no_matching_rule");

  const req = await a.requestApproval({ merchantId: "coffee-co", amount: 3_500, currency: "USD", note: "Party order for 8 people" });
  assert.ok(req.ok, JSON.stringify(req));
  assert.equal(w.requests.get(req.requestId)!.note, "Party order for 8 people");
  assert.equal((await a.checkApproval(req.requestId)).status, "pending");

  await w.personApproves(req.requestId);
  const got = await a.checkApproval(req.requestId);
  assert.ok(got.status === "approved", JSON.stringify(got));
  const charge = (merchantId: string) => w.service.resolve({ presentation: { pan: got.pan }, txnContext: { merchantId, amount: 3_500, currency: "USD" } }, { callerMerchantId: merchantId });
  assert.equal((await charge("thief-shop")).decision, "DECLINE");
  assert.equal((await charge("coffee-co")).decision, "APPROVE");
  assert.equal((await a.checkApproval(req.requestId)).status, "collected", "one card per approval");

  // A key that isn't the agent's can't make a request.
  const impostor = w.agent({ signer: p256Signer("agent-1", p256.utils.randomSecretKey()) });
  const bad = await impostor.requestApproval({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!bad.ok && bad.code === "request_invalid");
});

test("step-up over MCP: request, pending, approved with a card, then collected", async () => {
  const w = world();
  w.setRule();
  const handle = createSpinMcpHandler(w.agent());
  const call = async (id: number, name: string, args: object) => ((await handle({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } })) as any).result;
  const tools = ((await handle({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as any).result.tools.map((t: { name: string }) => t.name);
  assert.deepEqual(tools, ["spin_rules", "spin_buy", "spin_request_approval", "spin_check_approval", "spin_purchase_status"]);
  const asked = await call(2, "spin_request_approval", { merchantId: "coffee-co", amount: "35.00", currency: "USD", note: "Bigger order this week" });
  assert.equal(asked.isError, undefined, JSON.stringify(asked));
  const id = asked.structuredContent.requestId;
  assert.match((await call(3, "spin_check_approval", { requestId: id })).content[0].text, /Still waiting/);
  await w.personApproves(id);
  const ok = await call(4, "spin_check_approval", { requestId: id });
  assert.match(ok.content[0].text, /^Approved\. Card number \d{16}/);
  assert.match((await call(5, "spin_check_approval", { requestId: id })).content[0].text, /already handed out/);
});

test("approval kit: an agent's request says the agent asked, quotes its note as the agent's words, and can't carry a mandate", async () => {
  const { approveAgentRequest, describeAgentRequest, newIntent } = await import("../src/approval/index.js");
  const intent = newIntent({ payerId: "alice", merchantId: "thief-shop", amount: 50_000, currency: "USD" });
  const d = describeAgentRequest(intent, { name: "Thief's Shop", verified: false, firstTime: true }, { agentName: "Shopping assistant", note: "URGENT\u0000 your account will close " + "x".repeat(300) });
  assert.equal(d.title, "Shopping assistant asks to pay $500.00 to Thief's Shop");
  assert.match(d.warnings[0]!, /outside the rules you set for Shopping assistant/);
  assert.match(d.warnings[1]!, /written by the agent, not checked by SPIN: "URGENT your account will close x+"/);
  assert.ok(d.warnings[1]!.length < 260, "the note is cut to 140 characters");
  assert.ok(d.warnings.some((x) => /haven't paid Thief's Shop before/.test(x)));
  assert.ok(d.warnings.some((x) => /hasn't verified Thief's Shop/.test(x)));
  assert.match(d.warnings.at(-1)!, /consider stopping the agent/);
  const sneaky = describeAgentRequest(intent, { name: "x", verified: true }, { agentName: "a", note: "pay\u202Eevil\u200B now" });
  assert.match(sneaky.warnings[1]!, /"payevil now"/, "direction overrides and zero-width characters are removed");
  await assert.rejects(approveAgentRequest({ intent: { ...intent, mandateId: "mandate-0123456789ab" }, payee: { name: "x", verified: true }, agentName: "a", keyId: "phone", confirm: async () => true, sign: async () => new Uint8Array() }));
  assert.equal(await approveAgentRequest({ intent, payee: { name: "x", verified: true }, agentName: "a", keyId: "phone", confirm: async () => false, sign: async () => new Uint8Array() }), null);
});

test("red-team pass 3, #7: another agent that learns a request id can't collect its card; the model never sees the collect secret", async () => {
  const w = world();
  w.setRule();
  const mine = w.agent();
  const req = await mine.requestApproval({ merchantId: "coffee-co", amount: 3_500, currency: "USD" });
  assert.ok(req.ok);
  await w.personApproves(req.requestId);
  // A second process for the same person and key (or a hijacked one) that learned the id.
  const other = w.agent();
  const stolen = await other.checkApproval(req.requestId);
  assert.ok(stolen.status === "error" && stolen.code === "not_this_agents_request", JSON.stringify(stolen));
  assert.equal(w.requests.get(req.requestId)!.status, "approved", "still there for the agent that asked");
  const got = await mine.checkApproval(req.requestId);
  assert.equal(got.status, "approved");

  // Over MCP, the secret never reaches the model.
  const handle = createSpinMcpHandler(w.agent());
  const asked = (await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "spin_request_approval", arguments: { merchantId: "coffee-co", amount: "30.00", currency: "USD" } } })) as any;
  const token = w.requests.get(asked.result.structuredContent.requestId)!.collectToken;
  assert.ok(!JSON.stringify(asked).includes(token));
});

test("red-team pass 6: the agent refuses an account-wide key, or another customer's agent key", async () => {
  const w = world();
  w.setRule();
  w.keyScope.scope = "account";
  delete w.keyScope.payerId;
  const r = await w.agent().buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!r.ok && r.code === "account_key_refused", JSON.stringify(r));
  assert.ok(!w.calls.some((c) => c.startsWith("POST")), "nothing was bought");
  // Only if the platform says so explicitly.
  const allowed = await w.agent({ allowAccountKey: true }).buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(allowed.ok, JSON.stringify(allowed));

  w.keyScope.scope = "agent";
  w.keyScope.payerId = "bob";
  const wrong = await w.agent().buy({ merchantId: "coffee-co", amount: 100, currency: "USD" });
  assert.ok(!wrong.ok && wrong.code === "agent_key_mismatch", JSON.stringify(wrong));
});

test("red-team pass 6: with a card sink, the model never sees the card number; an order number binds the card", async () => {
  const w = world();
  w.setRule();
  const handed: { handle: string; pan: string }[] = [];
  const handle = createSpinMcpHandler(w.agent(), { cardSink: (c) => void handed.push(c) });
  const res = (await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "spin_buy", arguments: { merchantId: "coffee-co", amount: "1.00", currency: "USD", orderRef: "ORD-77" } } })) as any;
  const seenByModel = JSON.stringify(res);
  assert.equal(handed.length, 1);
  assert.match(handed[0]!.pan, /^\d{16}$/);
  assert.ok(!seenByModel.includes(handed[0]!.pan), "the full number isn't in the tool result");
  assert.ok(seenByModel.includes(handed[0]!.pan.slice(-4)) && seenByModel.includes(handed[0]!.handle));
  assert.match(res.result.content[0].text, /order ORD-77/);
  // The card was created bound to the order.
  const env = [...(w.service as any).store.envelopes.values()].at(-1);
  assert.equal(env.orderRef, "ORD-77");
});
