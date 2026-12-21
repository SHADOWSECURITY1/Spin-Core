/**
 * Record now, decrypt later: an attacker records key deliveries today and
 * waits for a quantum computer that breaks X25519. Since 0.19 a delivery is
 * sealed with X25519 and ML-KEM-768 together, so that recording stays shut.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  DataEnvelopeError,
  DataKeyService,
  MemoryDataAccessStore,
  b64u,
  dataKeyFingerprint,
  isPostQuantumBoxKey,
  isWellFormedReadMandate,
  newBoxKeyPair,
  newClassicalBoxKeyPair,
  newId,
  newReadRequest,
  openDeliveredKey,
  readMandateChallenge,
  readRequestChallenge,
  sealKeyForReader,
  softwareDataKeyring,
  type ReadMandate,
  type SealedRecord,
  type SignedReadMandate,
} from "../src/data/index.js";
import { RP, ed25519Signer, openOnDevice, passkeySigner, type SigningDevice } from "./helpers/data-device.js";

const CTX = { collection: "patients", recordId: "p1", readerId: "nurse" };
const X = 32;

function world(service: Partial<ConstructorParameters<typeof DataKeyService>[0]> = {}) {
  const now = new Date("2026-12-16T15:00:00Z");
  const store = new MemoryDataAccessStore(() => now);
  const officer = passkeySigner("privacy-officer");
  const svc = new DataKeyService({ store, authorities: [officer.key], keyring: softwareDataKeyring(randomBytes(32)), webauthn: RP, now: () => now, ...service });
  const grant = (reader: SigningDevice, boxKey: string) => {
    const mandate: ReadMandate = {
      v: 1, mandateId: newId("rm"), readerId: reader.key.ownerId, readerKeyId: reader.key.keyId,
      readerKeyFingerprint: dataKeyFingerprint(reader.key), readerBoxKey: boxKey,
      collections: ["patients"], purposes: ["treatment"], maxPerHour: 10, maxPerDay: 50,
      expiresAt: new Date(now.getTime() + 86_400_000).toISOString(),
    };
    assert.ok(isWellFormedReadMandate(mandate));
    const signed: SignedReadMandate = { mandate, keyId: officer.key.keyId, ...officer.prove(readMandateChallenge(mandate)) };
    store.addReaderKey(reader.key);
    store.addMandate(signed);
    return mandate;
  };
  const ask = (reader: SigningDevice, m: ReadMandate, row: SealedRecord) => {
    const request = newReadRequest({ mandateId: m.mandateId, readerId: reader.key.ownerId, keyId: reader.key.keyId, collection: row.collection, recordId: row.recordId, purpose: "treatment", now });
    return { request, ...reader.prove(readRequestChallenge(request)) };
  };
  return { service: svc, grant, ask };
}

test("new device keys are hybrid, and a delivery opens only with both halves of the private key", () => {
  const device = newBoxKeyPair();
  assert.ok(isPostQuantumBoxKey(device.publicKey));
  assert.equal(b64u.decode(device.publicKey).length, 32 + 1184);
  const recordKey = randomBytes(32);
  const sealed = sealKeyForReader(recordKey, device.publicKey, CTX);
  assert.equal(b64u.decode(sealed).length, 32 + 1088 + 12 + 48);
  assert.deepEqual(Buffer.from(openDeliveredKey(sealed, device.privateKey, CTX)), recordKey);

  // A quantum computer breaks X25519: the attacker has the device's X25519
  // private key and the recording, but not the ML-KEM key.
  const stranger = newBoxKeyPair();
  const brokeX25519 = new Uint8Array(device.privateKey);
  brokeX25519.set(stranger.privateKey.subarray(X), X);
  assert.throws(() => openDeliveredKey(sealed, brokeX25519, CTX), DataEnvelopeError);
  // The X25519-only path gets nothing out of it either.
  assert.throws(() => openDeliveredKey(sealed, device.privateKey.subarray(0, X), CTX), DataEnvelopeError);

  // And the other way round: a flaw in ML-KEM alone isn't enough.
  const brokeMlKem = new Uint8Array(device.privateKey);
  brokeMlKem.set(stranger.privateKey.subarray(0, X), 0);
  assert.throws(() => openDeliveredKey(sealed, brokeMlKem, CTX), DataEnvelopeError);
});

test("a hybrid delivery is bound to the record, the reader and every byte sent", () => {
  const device = newBoxKeyPair();
  const sealed = sealKeyForReader(randomBytes(32), device.publicKey, CTX);
  assert.throws(() => openDeliveredKey(sealed, device.privateKey, { ...CTX, recordId: "p2" }), DataEnvelopeError);
  assert.throws(() => openDeliveredKey(sealed, device.privateKey, { ...CTX, readerId: "attacker" }), DataEnvelopeError);
  const raw = b64u.decode(sealed);
  for (const at of [0, 40, 32 + 1088, raw.length - 1]) {
    const bent = new Uint8Array(raw);
    bent[at]! ^= 1;
    assert.throws(() => openDeliveredKey(b64u.encode(bent), device.privateKey, CTX), DataEnvelopeError, `byte ${at}`);
  }
});

test("no downgrade: a hybrid device refuses a delivery sealed with X25519 alone", () => {
  const device = newBoxKeyPair();
  const xOnlyPublic = b64u.encode(b64u.decode(device.publicKey).subarray(0, X));
  const downgraded = sealKeyForReader(randomBytes(32), xOnlyPublic, CTX);
  assert.throws(() => openDeliveredKey(downgraded, device.privateKey, CTX), DataEnvelopeError);
});

test("the key service refuses mandates with an X25519-only device key unless told to allow them", async () => {
  const nurse = ed25519Signer("nurse");
  const old = newClassicalBoxKeyPair();
  assert.ok(!isPostQuantumBoxKey(old.publicKey));

  const w = world();
  const row = await w.service.seal("patients", "p1", "Alice: asthma");
  const refused = await w.service.release(w.ask(nurse, w.grant(nurse, old.publicKey), row), row);
  assert.deepEqual([refused.ok, !refused.ok && refused.reason], [false, "algorithm_retired"]);
  const ok = await w.service.release(w.ask(nurse, w.grant(nurse, nurse.box.publicKey), row), row);
  assert.equal(openOnDevice(nurse, row, ok), "Alice: asthma");

  // Devices enrolled before 0.19 keep working only where the operator opts in.
  const legacy = world({ allowClassicalDelivery: true });
  const rowL = await legacy.service.seal("patients", "p1", "Bob: anemia");
  const r = await legacy.service.release(legacy.ask(nurse, legacy.grant(nurse, old.publicKey), rowL), rowL);
  assert.equal(openOnDevice({ ...nurse, box: old }, rowL, r), "Bob: anemia");
});

test("a box key of any other size is not a well-formed mandate", () => {
  const base = { v: 1, mandateId: "rm_1", readerId: "nurse", readerKeyId: "k", readerKeyFingerprint: "A".repeat(43), collections: ["patients"], purposes: ["treatment"], maxPerHour: 1, maxPerDay: 1, expiresAt: "2027-01-01T00:00:00Z" };
  assert.ok(isWellFormedReadMandate({ ...base, readerBoxKey: newBoxKeyPair().publicKey }));
  assert.ok(!isWellFormedReadMandate({ ...base, readerBoxKey: "A".repeat(44) }));
  assert.ok(!isWellFormedReadMandate({ ...base, readerBoxKey: "A".repeat(1621) }));
});
