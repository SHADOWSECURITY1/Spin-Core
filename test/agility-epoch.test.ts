/**
 * Two controls for the day an algorithm or a key can no longer be trusted:
 *   - crypto agility: every sealed or signed thing names its algorithm, and
 *     one policy says which are accepted, so retiring one is configuration;
 *   - key epochs: advancing the epoch voids everything issued before, at once.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import {
  DEFAULT_CRYPTO_POLICY,
  DataKeyService,
  MemoryDataAccessStore,
  MemoryEpochStore,
  dataKeyFingerprint,
  dataKeyringSet,
  formatEpochFloor,
  newId,
  newReadRequest,
  parseEpochFloor,
  readMandateChallenge,
  readRequestChallenge,
  recordSuiteOf,
  retire,
  softwareDataKeyring,
  verifyAuditChain,
  type CryptoPolicy,
  type DataKeyring,
  type EpochState,
  type ReadMandate,
  type SealedRecord,
  type SignedReadMandate,
} from "../src/data/index.js";
import {
  MemoryMandateStore,
  MemoryPayEnvelopeStore,
  MemoryPayerKeyStore,
  PayEnvelopeIntentError,
  PayEnvelopeService,
  intentChallenge,
  mandateChallenge,
  verifyReceipt,
  type CustomerIntent,
  type Mandate,
  type PayerKey,
  type SignedIntent,
  type SignedMandate,
} from "../src/index.js";
import { newIntent } from "../src/approval/index.js";
import { epochStoreConformance } from "../src/testing/index.js";
import { RP, ed25519Signer, openOnDevice, passkeySigner, type SigningDevice } from "./helpers/data-device.js";

// ── Envelope for Data ────────────────────────────────────────────────────────

function dataWorld(over: Partial<ConstructorParameters<typeof DataKeyService>[0]> = {}, shared: { store?: MemoryDataAccessStore; keyring?: DataKeyring; officer?: SigningDevice } = {}) {
  let now = new Date("2026-12-21T15:00:00Z");
  const clock = () => now;
  const store = shared.store ?? new MemoryDataAccessStore(clock);
  const officer = shared.officer ?? passkeySigner("privacy-officer");
  const keyring = shared.keyring ?? softwareDataKeyring(randomBytes(32));
  const service = new DataKeyService({ store, authorities: [officer.key], keyring, webauthn: RP, now: clock, ...over });
  const grant = (reader: SigningDevice, more: Partial<ReadMandate> = {}) => {
    const mandate: ReadMandate = {
      v: 1, mandateId: newId("rm"), readerId: reader.key.ownerId, readerKeyId: reader.key.keyId,
      readerKeyFingerprint: dataKeyFingerprint(reader.key), readerBoxKey: reader.box.publicKey,
      collections: ["patients"], purposes: ["treatment"], maxPerHour: 10, maxPerDay: 50,
      expiresAt: new Date(now.getTime() + 30 * 86_400_000).toISOString(), ...more,
    };
    const signed: SignedReadMandate = { mandate, keyId: officer.key.keyId, ...officer.prove(readMandateChallenge(mandate)) };
    store.addReaderKey(reader.key);
    store.addMandate(signed);
    return mandate;
  };
  const read = (reader: SigningDevice, m: ReadMandate, row: SealedRecord) => {
    const request = newReadRequest({ readerId: reader.key.ownerId, keyId: reader.key.keyId, mandateId: m.mandateId, collection: row.collection, recordId: row.recordId, purpose: "treatment", now });
    return service.release({ request, ...reader.prove(readRequestChallenge(request)) }, row);
  };
  const reason = async (reader: SigningDevice, m: ReadMandate, row: SealedRecord) => {
    const r = await read(reader, m, row);
    return r.ok ? "ok" : r.reason;
  };
  return { store, service, officer, keyring, grant, read, reason, clock, advance: (ms: number) => (now = new Date(now.getTime() + ms)) };
}

test("records name their suite, and the name is bound to the record key: relabeling one gets nothing released", async () => {
  const w = dataWorld();
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const row = await w.service.seal("patients", "p1", "Alice: asthma");
  assert.equal(row.suite, "aes256gcm-pad256");
  assert.equal(openOnDevice(nurse, row, await w.read(nurse, m, row)), "Alice: asthma");
  // Someone with write access to the database relabels the record to slip past a policy.
  assert.equal(await w.reason(nurse, m, { ...row, suite: "xchacha20poly1305-pad256" }), "key_unavailable");
  const { suite: _s, ...unlabeled } = row;
  assert.equal(await w.reason(nurse, m, unlabeled), "key_unavailable");
});

test("a second, unrelated cipher works end to end", async () => {
  const policy: CryptoPolicy = { ...DEFAULT_CRYPTO_POLICY, id: "xchacha", sealWith: "xchacha20poly1305-pad256" };
  const w = dataWorld({ policy });
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const row = await w.service.seal("patients", "p1", "Bob: anemia");
  assert.equal(row.suite, "xchacha20poly1305-pad256");
  const r = await w.read(nurse, m, row);
  assert.equal(openOnDevice(nurse, row, r), "Bob: anemia");
  // Bound to its row like every other record.
  assert.throws(() => openOnDevice(nurse, { ...row, recordId: "p2" }, r));
});

test("retiring a cipher is a policy change: its records are refused until resealed, and resealing moves them", async () => {
  const before = dataWorld();
  const nurse = ed25519Signer("nurse");
  const row = await before.service.seal("patients", "p1", "Carol: diabetes");

  // AES-GCM is found weak. Same store, same keyring, new policy.
  const policy = retire(DEFAULT_CRYPTO_POLICY, "spin-no-aes-gcm", { recordSuites: ["aes256gcm-pad256", "aes256gcm"], sealWith: "xchacha20poly1305-pad256" });
  const after = dataWorld({ policy }, before);
  const m = after.grant(nurse);
  assert.equal(await after.reason(nurse, m, row), "algorithm_retired");

  const moved = await after.service.reseal(row);
  assert.equal(recordSuiteOf(moved), "xchacha20poly1305-pad256");
  assert.notEqual(moved.wrappedKey, row.wrappedKey);
  assert.equal(openOnDevice(nurse, moved, await after.read(nurse, m, moved)), "Carol: diabetes");
  assert.throws(() => retire(DEFAULT_CRYPTO_POLICY, "bad", { recordSuites: ["aes256gcm-pad256"] }), RangeError, "must name what to seal with instead");
});

test("retiring a signature scheme refuses every key of that kind, readers and authorities alike", async () => {
  const noEd = retire(DEFAULT_CRYPTO_POLICY, "spin-no-ed25519", { signatures: ["ed25519"] });
  const w = dataWorld({ policy: noEd });
  const row = await w.service.seal("patients", "p1", "x");
  const appKey = ed25519Signer("nurse");
  const passkey = passkeySigner("doctor");
  assert.equal(await w.reason(appKey, w.grant(appKey), row), "algorithm_retired");
  assert.equal(await w.reason(passkey, w.grant(passkey), row), "ok");

  // The authority's own kind of key is retired: nothing it signed counts.
  const noPasskeys = dataWorld({ policy: retire(DEFAULT_CRYPTO_POLICY, "spin-no-es256", { signatures: ["webauthn-es256"] }) });
  const row2 = await noPasskeys.service.seal("patients", "p1", "x");
  assert.equal(await noPasskeys.reason(appKey, noPasskeys.grant(appKey), row2), "mandate_invalid");
});

test("rotating the wrapping key: rewrap moves record keys without touching the records", async () => {
  const oldKey = softwareDataKeyring(randomBytes(32));
  const first = dataWorld({}, { keyring: oldKey });
  const nurse = ed25519Signer("nurse");
  const a = await first.service.seal("patients", "pA", "A");
  const b = await first.service.seal("patients", "pB", "B");

  const newKey = softwareDataKeyring(randomBytes(32));
  const rotating = dataWorld({}, { store: first.store, officer: first.officer, keyring: dataKeyringSet(newKey, oldKey) });
  const a2 = await rotating.service.rewrap(a);
  assert.equal(a2.ciphertext, a.ciphertext);
  assert.notEqual(a2.kekId, a.kekId);

  // The old wrapping key is destroyed. What was moved opens; what wasn't is gone.
  const done = dataWorld({}, { store: first.store, officer: first.officer, keyring: newKey });
  const m = done.grant(nurse);
  assert.equal(openOnDevice(nurse, a2, await done.read(nurse, m, a2)), "A");
  assert.equal(await done.reason(nurse, m, b), "key_unavailable");
});

test("advancing the epoch voids every read mandate signed before, and the authority signs again", async () => {
  const epochs = new MemoryEpochStore();
  const w = dataWorld({ epochs });
  const nurse = ed25519Signer("nurse");
  const doctor = passkeySigner("doctor");
  const row = await w.service.seal("patients", "p1", "Dan: migraine");
  const mNurse = w.grant(nurse);
  const mDoctor = w.grant(doctor, { epoch: 0 });
  assert.equal(await w.reason(nurse, mNurse, row), "ok");
  assert.equal(await w.reason(doctor, mDoctor, row), "ok");

  // An approver's laptop may be compromised; nobody knows what was granted from it.
  w.advance(60_000);
  const next = await w.service.advanceEpoch("ciso", "privacy officer's laptop stolen");
  assert.equal(next.epoch, 1);
  assert.equal(await w.reason(nurse, mNurse, row), "epoch_revoked");
  assert.equal(await w.reason(doctor, mDoctor, row), "epoch_revoked");

  const again = w.grant(nurse, { epoch: (await w.service.currentEpoch()).epoch });
  assert.equal(openOnDevice(nurse, row, await w.read(nurse, again, row)), "Dan: migraine");

  // It's in the tamper-evident log, with who and why.
  const log = w.store.audit;
  assert.ok(verifyAuditChain(log).ok);
  const entry = log.find((e) => e.action === "advance_epoch");
  assert.match(entry?.note ?? "", /epoch 1 by ciso: privacy officer's laptop stolen/);
  await assert.rejects(w.service.advanceEpoch("", "no name"), RangeError);
});

test("rollback: restoring an old database doesn't bring voided mandates back when the floor is set", async () => {
  const epochs = new MemoryEpochStore();
  const w = dataWorld({ epochs });
  const nurse = ed25519Signer("nurse");
  const row = await w.service.seal("patients", "p1", "x");
  const old = w.grant(nurse);
  const next = await w.service.advanceEpoch("ciso", "incident 42");

  // The attacker restores the epoch table from before the incident.
  const restored = new MemoryEpochStore();
  const fooled = dataWorld({ epochs: restored }, w);
  assert.equal(await fooled.reason(nurse, old, row), "ok", "without a floor the old mandate works again");
  const floor = parseEpochFloor(formatEpochFloor(next))!;
  const safe = dataWorld({ epochs: restored, epochFloor: floor }, w);
  assert.equal(await safe.reason(nurse, old, row), "epoch_revoked");

  assert.equal(parseEpochFloor(undefined), null);
  assert.throws(() => parseEpochFloor("three"), RangeError);
  assert.deepEqual(parseEpochFloor("3@2026-12-21T10:00:00Z"), { epoch: 3, since: new Date("2026-12-21T10:00:00Z") });
});

test("the epoch only moves forward, one step at a time", async () => {
  const epochs = new MemoryEpochStore();
  assert.equal(await epochs.advance({ epoch: 2, since: new Date(), by: "a", reason: "skip" }), false);
  assert.equal(await epochs.advance({ epoch: 1, since: new Date(), by: "a", reason: "first" }), true);
  assert.equal(await epochs.advance({ epoch: 1, since: new Date(), by: "b", reason: "same step again" }), false);
  assert.equal((await epochs.current())?.epoch, 1);
});

// ── SPIN Pay ─────────────────────────────────────────────────────────────────

const secrets = { hmac: "h".repeat(64), jws: "j".repeat(64) };
const b64 = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");

function payWorld(over: Partial<ConstructorParameters<typeof PayEnvelopeService>[0]> = {}) {
  let now = new Date("2026-12-21T15:00:00Z");
  const clock = () => now;
  const payerKeys = new MemoryPayerKeyStore();
  const mandates = new MemoryMandateStore(clock);
  const epochs = new MemoryEpochStore();
  const service = new PayEnvelopeService({ store: new MemoryPayEnvelopeStore(), secrets, payerKeys, mandates, epochs, now: clock, ...over });
  const ed = generateKeyPairSync("ed25519");
  const phone: PayerKey = { payerId: "alice", keyId: "phone", scheme: "ed25519", publicKey: ed.publicKey.export({ format: "der", type: "spki" }).toString("base64url"), revokedAt: null };
  const agentPriv = p256.utils.randomSecretKey();
  const bot: PayerKey = { payerId: "alice", keyId: "agent-1", scheme: "ecdsa-p256", publicKey: b64(p256.getPublicKey(agentPriv, false)), revokedAt: null, role: "agent" };
  payerKeys.add(phone);
  payerKeys.add(bot);
  const rule = (): SignedMandate => {
    const mandate: Mandate = { v: 1, payerId: "alice", agentKeyId: "agent-1", merchants: ["coffee-co"], currency: "USD", maxPerPurchase: 2_000, maxPerDay: 5_000, channel: "CNP", expiresAt: new Date(now.getTime() + 30 * 86_400_000).toISOString(), nonce: `mandate-${randomBytes(8).toString("hex")}` };
    return { mandate, keyId: "phone", signature: b64(nodeSign(null, mandateChallenge(mandate), ed.privateKey)) };
  };
  const intent = (mandateId?: string): CustomerIntent => {
    const i = newIntent({ payerId: "alice", merchantId: "coffee-co", amount: 1_000, currency: "USD", channel: "CNP", ...(mandateId ? { mandateId } : {}) });
    return { ...i, expiresAt: new Date(now.getTime() + 300_000).toISOString() };
  };
  const byPhone = (i: CustomerIntent): SignedIntent => ({ intent: i, keyId: "phone", signature: b64(nodeSign(null, intentChallenge(i), ed.privateKey)) });
  const byAgent = (i: CustomerIntent): SignedIntent => ({ intent: i, keyId: "agent-1", signature: b64(p256.sign(intentChallenge(i), agentPriv, { format: "der" })) });
  const create = (si?: SignedIntent) =>
    service.create({ merchantId: "coffee-co", amount: 1_000, currency: "USD", channel: "CNP" }, { userId: "u", payKeyId: "k" }, si ? { signedIntent: si, requireCustomerSignature: true } : {});
  const charge = (pan: string) => service.resolve({ presentation: { pan }, txnContext: { merchantId: "coffee-co", amount: 1_000, currency: "USD", channel: "CNP" } });
  return { service, mandates, epochs, rule, intent, byPhone, byAgent, create, charge, clock, advance: (ms: number) => (now = new Date(now.getTime() + ms)) };
}

const rejects = (p: Promise<unknown>, code: string) => assert.rejects(p, (e: unknown) => e instanceof PayEnvelopeIntentError && e.code === code);

test("advancing the epoch voids every live card number at once; new ones work", async () => {
  const w = payWorld();
  const stolen = await w.create();
  const alsoLive = await w.create();
  w.advance(5_000);
  const next = await w.service.advanceEpoch("cto", "card-number key may be exposed");
  assert.equal(next.epoch, 1);

  const r = await w.charge(stolen.presentation.pan);
  assert.deepEqual([r.decision, r.reasonCode], ["DECLINE", "REVOKED"]);
  assert.equal((await w.charge(alsoLive.presentation.pan)).reasonCode, "REVOKED");
  // The receipt issued with it no longer verifies for anyone who checks the epoch.
  assert.ok(verifyReceipt(secrets.jws, stolen.receiptJws, { now: w.clock() }));
  assert.equal(verifyReceipt(secrets.jws, stolen.receiptJws, { now: w.clock(), notBefore: next.since }), null);

  w.advance(1_000);
  const fresh = await w.create();
  assert.equal((await w.charge(fresh.presentation.pan)).decision, "APPROVE");
  assert.ok(verifyReceipt(secrets.jws, fresh.receiptJws, { now: w.clock(), notBefore: next.since }));
});

test("a floor from configuration voids card numbers even if the epoch table is rolled back", async () => {
  const before = payWorld();
  const old = await before.create();
  const floor: EpochState = { epoch: 4, since: new Date(before.clock().getTime() + 1_000) };
  // Same envelopes, no epoch rows at all, but the floor is configured.
  const w = payWorld({ store: (before.service as unknown as { store: MemoryPayEnvelopeStore }).store, epochs: new MemoryEpochStore(), epochFloor: floor });
  assert.equal((await w.charge(old.presentation.pan)).reasonCode, "REVOKED");
  assert.equal((await w.service.currentEpoch()).epoch, 4);
});

test("advancing the epoch voids AI-agent mandates until the customer approves again", async () => {
  const w = payWorld();
  const m = w.rule();
  w.mandates.add(m);
  await w.create(w.byAgent(w.intent(m.mandate.nonce)));

  w.advance(5_000);
  await w.service.advanceEpoch("cto", "agent platform breach");
  w.advance(1_000);
  await rejects(w.create(w.byAgent(w.intent(m.mandate.nonce))), "mandate_invalid");

  const again = w.rule();
  w.mandates.add(again);
  const out = await w.create(w.byAgent(w.intent(again.mandate.nonce)));
  assert.equal((await w.charge(out.presentation.pan)).decision, "APPROVE");
  // A person's own approval was never a standing grant: it still works.
  await w.create(w.byPhone(w.intent()));
});

test("retiring a signature scheme for payments refuses approvals signed with it, and only those", async () => {
  const w = payWorld({ policy: retire(DEFAULT_CRYPTO_POLICY, "spin-no-p256", { signatures: ["ecdsa-p256"] }) });
  const m = w.rule();
  w.mandates.add(m);
  await rejects(w.create(w.byAgent(w.intent(m.mandate.nonce))), "algorithm_retired");
  await w.create(w.byPhone(w.intent()));
  assert.equal(w.service.cryptoPolicy.id, "spin-no-p256");

  // The scheme the customer used to sign the mandate is retired: the mandate doesn't count.
  const noEd = payWorld({ policy: retire(DEFAULT_CRYPTO_POLICY, "spin-no-ed25519", { signatures: ["ed25519"] }) });
  const m2 = noEd.rule();
  noEd.mandates.add(m2);
  await rejects(noEd.create(noEd.byAgent(noEd.intent(m2.mandate.nonce))), "algorithm_retired");
});

for (const c of epochStoreConformance({ makeStore: () => new MemoryEpochStore() })) {
  test(`MemoryEpochStore ${c.name}`, c.run);
}
