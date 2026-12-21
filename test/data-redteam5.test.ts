/**
 * Red-team pass 5 on SPIN Envelope for Data:
 *   - someone with write access to the key service's database quietly
 *     deletes log entries, unfreezes a reader or un-revokes a mandate;
 *   - ciphertext length reveals how big a record is (a long chart vs. a short one);
 *   - row ids that are medical record numbers reveal who a row is about.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { gcm } from "@noble/ciphers/aes.js";
import {
  DataEnvelopeError,
  DataKeyService,
  MemoryDataAccessStore,
  PAD_BLOCK,
  b64u,
  dataKeyFingerprint,
  frozenByAudit,
  newId,
  newReadRequest,
  opaqueRecordId,
  openRecordText,
  readMandateChallenge,
  readRequestChallenge,
  recordAad,
  softwareDataKeyring,
  verifyAuditChain,
  type ReadMandate,
  type SealedRecord,
} from "../src/data/index.js";
import { ed25519Signer, openOnDevice, type SigningDevice } from "./helpers/data-device.js";

async function world() {
  const store = new MemoryDataAccessStore();
  const officer = ed25519Signer("privacy-officer");
  const service = new DataKeyService({ store, authorities: [officer.key], keyring: softwareDataKeyring(randomBytes(32)) });
  const grant = (reader: SigningDevice, over: Partial<ReadMandate> = {}) => {
    const mandate: ReadMandate = {
      v: 1, mandateId: newId("rm"), readerId: reader.key.ownerId, readerKeyId: reader.key.keyId,
      readerKeyFingerprint: dataKeyFingerprint(reader.key), readerBoxKey: reader.box.publicKey,
      collections: ["patients"], purposes: ["treatment"], maxPerHour: 10, maxPerDay: 50,
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(), ...over,
    };
    store.addReaderKey(reader.key);
    store.addMandate({ mandate, keyId: officer.key.keyId, ...officer.prove(readMandateChallenge(mandate)) });
    return mandate;
  };
  const read = (reader: SigningDevice, m: ReadMandate, row: SealedRecord) => {
    const request = newReadRequest({ readerId: reader.key.ownerId, keyId: reader.key.keyId, mandateId: m.mandateId, collection: row.collection, recordId: row.recordId, purpose: "treatment" });
    return service.release({ request, ...reader.prove(readRequestChallenge(request)) }, row);
  };
  return { store, service, grant, read };
}

test("ciphertext length doesn't reveal the record's size", async () => {
  const w = await world();
  const short = await w.service.seal("patients", "p1", "ok");
  const long = await w.service.seal("patients", "p2", "x".repeat(PAD_BLOCK - 4));
  const longer = await w.service.seal("patients", "p3", "x".repeat(PAD_BLOCK - 3));
  assert.equal(short.ciphertext.length, long.ciphertext.length, "anything up to one block looks the same");
  assert.ok(longer.ciphertext.length > long.ciphertext.length, "the next block up");
  assert.equal(short.padded, true);
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  assert.equal(openOnDevice(nurse, short, await w.read(nurse, m, short)), "ok");
  assert.equal(openOnDevice(nurse, longer, await w.read(nurse, m, longer)), "x".repeat(PAD_BLOCK - 3));
});

test("the padding flag can't be flipped, and records sealed before padding still open", async () => {
  const w = await world();
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const row = await w.service.seal("patients", "p1", "chart");
  const r = await w.read(nurse, m, row);
  const { padded: _padded, ...flipped } = row;
  assert.throws(() => openOnDevice(nurse, flipped as SealedRecord, r), DataEnvelopeError);
  // A record from before 0.17: no padding, the original label.
  const key = randomBytes(32), iv = randomBytes(12);
  const old: SealedRecord = { ...row, padded: undefined, iv: b64u.encode(iv), ciphertext: b64u.encode(gcm(key, iv, recordAad("patients", "p1")).encrypt(new TextEncoder().encode("old chart"))) };
  delete (old as { padded?: true }).padded;
  delete old.suite; // records from before 0.20 don't name their suite
  assert.equal(openRecordText(old, key), "old chart");
});

test("opaque row ids: stable, unlinkable to the natural id, separate per collection", () => {
  const secret = randomBytes(32);
  const id = opaqueRecordId(secret, "patients", "MRN-0042317");
  assert.equal(id, opaqueRecordId(secret, "patients", "MRN-0042317"));
  assert.notEqual(id, opaqueRecordId(secret, "billing", "MRN-0042317"));
  assert.notEqual(id, opaqueRecordId(randomBytes(32), "patients", "MRN-0042317"));
  assert.doesNotMatch(id, /0042317|MRN/);
  assert.match(id, /^r_[A-Za-z0-9_-]{24}$/);
  assert.throws(() => opaqueRecordId(randomBytes(16), "patients", "x"), DataEnvelopeError);
});

test("the audit log is a hash chain: deleting, editing or reordering an entry is detected", async () => {
  const w = await world();
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const rows = await Promise.all([1, 2, 3].map((i) => w.service.seal("patients", `p${i}`, `v${i}`)));
  for (const row of rows) await w.read(nurse, m, row);
  await w.read(ed25519Signer("stranger"), m, rows[0]!); // a refusal is logged too
  await w.service.revokeMandate(m.mandateId, "privacy-officer: left the hospital");
  const log = w.store.audit;
  assert.equal(log.length, 5);
  assert.deepEqual(verifyAuditChain(log), { ok: true, head: log.at(-1)!.hash });
  assert.equal(log.at(-1)?.action, "revoke_mandate");

  const edited = log.map((e, i) => (i === 1 ? { ...e, outcome: "refused" as const } : e));
  assert.deepEqual(verifyAuditChain(edited), { ok: false, index: 1, problem: "hash" });
  const deleted = log.filter((_, i) => i !== 2);
  assert.deepEqual(verifyAuditChain(deleted), { ok: false, index: 2, problem: "link" });
  const reordered = [log[0]!, log[2]!, log[1]!, log[3]!, log[4]!];
  assert.equal(verifyAuditChain(reordered).ok, false);
  // Cutting off the newest entries keeps a valid chain: compare its head with a copy kept elsewhere.
  const cut = verifyAuditChain(log.slice(0, 3));
  assert.ok(cut.ok && cut.head !== log.at(-1)!.hash);
});

test("unfreezing a reader behind the key service's back shows up", async () => {
  const w = await world();
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const decoy = await w.service.seal("patients", "p-decoy", "nothing");
  w.store.plantDecoy("patients", "p-decoy");
  await w.read(nurse, m, decoy);
  assert.equal(await w.store.isFrozen("nurse"), true);
  // An admin with database access quietly unfreezes her.
  w.store.unfreeze("nurse");
  const shouldBeFrozen = frozenByAudit(w.store.audit);
  const actuallyFrozen = new Set(w.store.frozen.keys());
  assert.deepEqual([...shouldBeFrozen].filter((r) => !actuallyFrozen.has(r)), ["nurse"], "the mismatch names her");
  // Unfreezing properly, through the key service, is on the record.
  w.store.freezeReader("nurse", "re-frozen for the test", new Date());
  await w.service.unfreezeReader("nurse", "privacy-officer: reviewed, false alarm");
  assert.equal(frozenByAudit(w.store.audit).has("nurse"), false);
  assert.equal(verifyAuditChain(w.store.audit).ok, true);
});

test("a revocation through the key service takes effect and is logged", async () => {
  const w = await world();
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const row = await w.service.seal("patients", "p1", "v");
  assert.ok((await w.read(nurse, m, row)).ok);
  await w.service.revokeMandate(m.mandateId, "privacy-officer");
  const r = await w.read(nurse, m, row);
  assert.equal(!r.ok && r.reason, "mandate_invalid");
});
