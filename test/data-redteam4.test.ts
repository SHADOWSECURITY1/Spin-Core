/**
 * Red-team pass 4 on SPIN Envelope for Data. Each test is an attack from the
 * pass-4 review and the rule that now stops it:
 *   - synced passkeys: whoever takes over an approver's or a high-limit
 *     reader's cloud account gets their passkey;
 *   - one approver granting a huge limit, or emergency access that never ends;
 *   - a hacked app server quietly collecting what legitimate staff read;
 *   - reads at 3 a.m., and an extraction run hammering the hourly limit.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  DataEnvelopeError,
  DataKeyService,
  MemoryDataAccessStore,
  dataKeyFingerprint,
  isWellFormedReadMandate,
  newBoxKeyPair,
  newId,
  newReadRequest,
  openDeliveredKey,
  openRecordText,
  readMandateChallenge,
  readRequestChallenge,
  softwareDataKeyring,
  type DataAlert,
  type ReadMandate,
  type SealedRecord,
  type SignedReadMandate,
  type SignedReadRequest,
} from "../src/data/index.js";
import { RP, ed25519Signer, openOnDevice, passkeySigner, type SigningDevice } from "./helpers/data-device.js";

const SYNCED = 0x05 | 0x08; // user present + verified + backup eligible (iCloud Keychain, Google Password Manager)

function world(opts: { authorities?: SigningDevice[]; service?: Partial<ConstructorParameters<typeof DataKeyService>[0]>; start?: string } = {}) {
  let now = new Date(opts.start ?? "2026-12-01T15:00:00Z");
  const clock = () => now;
  const store = new MemoryDataAccessStore(clock);
  const alerts: DataAlert[] = [];
  const officer = passkeySigner("privacy-officer");
  const ciso = passkeySigner("ciso");
  const authorities = opts.authorities ?? [officer, ciso];
  const service = new DataKeyService({
    store,
    authorities: authorities.map((a) => a.key),
    keyring: softwareDataKeyring(randomBytes(32)),
    webauthn: RP,
    now: clock,
    onAlert: (a) => void alerts.push(a),
    ...opts.service,
  });
  const grant = (reader: SigningDevice, over: Partial<ReadMandate> = {}, sign: { by?: SigningDevice; cosign?: SigningDevice } = {}) => {
    const mandate: ReadMandate = {
      v: 1,
      mandateId: newId("rm"),
      readerId: reader.key.ownerId,
      readerKeyId: reader.key.keyId,
      readerKeyFingerprint: dataKeyFingerprint(reader.key),
      readerBoxKey: reader.box.publicKey,
      collections: ["patients"],
      purposes: ["treatment"],
      maxPerHour: 10,
      maxPerDay: 50,
      expiresAt: new Date(now.getTime() + 30 * 86_400_000).toISOString(),
      ...over,
    };
    const by = sign.by ?? authorities[0]!;
    const signed: SignedReadMandate = { mandate, keyId: by.key.keyId, ...by.prove(readMandateChallenge(mandate)) };
    if (sign.cosign) signed.cosign = { keyId: sign.cosign.key.keyId, ...sign.cosign.prove(readMandateChallenge(mandate)) };
    store.addReaderKey(reader.key);
    store.addMandate(signed);
    return mandate;
  };
  const ask = (reader: SigningDevice, m: ReadMandate, row: SealedRecord, purpose = "treatment"): SignedReadRequest => {
    const request = newReadRequest({ readerId: reader.key.ownerId, keyId: reader.key.keyId, mandateId: m.mandateId, collection: row.collection, recordId: row.recordId, purpose, now });
    return { request, ...reader.prove(readRequestChallenge(request)) };
  };
  const reason = async (reader: SigningDevice, m: ReadMandate, row: SealedRecord) => {
    const r = await service.release(ask(reader, m, row), row);
    return r.ok ? "ok" : r.reason;
  };
  return { store, service, alerts, officer, ciso, grant, ask, reason, advance: (ms: number) => (now = new Date(now.getTime() + ms)), clock };
}

test("an approver with a synced passkey can't grant access", async () => {
  const synced = passkeySigner("privacy-officer", "officer-icloud", { flags: SYNCED });
  const w = world({ authorities: [synced] });
  const row = await w.service.seal("patients", "p1", "x");
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  assert.equal(await w.reason(nurse, m, row), "mandate_invalid");

  // Only if the organization explicitly accepts the risk.
  const lax = world({ authorities: [synced], service: { allowSyncedAuthorityPasskeys: true } });
  const row2 = await lax.service.seal("patients", "p1", "x");
  const m2 = lax.grant(nurse);
  assert.equal(await lax.reason(nurse, m2, row2), "ok");
});

test("a high-limit reader must use a passkey that can't sync; low limits may", async () => {
  const w = world();
  const row = await w.service.seal("patients", "p1", "x");
  const syncedHigh = passkeySigner("analyst", "analyst-icloud", { flags: SYNCED });
  const mHigh = w.grant(syncedHigh, { maxPerHour: 40, maxPerDay: 200 });
  assert.equal(await w.reason(syncedHigh, mHigh, row), "signature_invalid");

  const boundHigh = passkeySigner("analyst2", "analyst2-yubikey");
  const mBound = w.grant(boundHigh, { maxPerHour: 40, maxPerDay: 200 });
  assert.equal(await w.reason(boundHigh, mBound, row), "ok");

  const syncedLow = passkeySigner("nurse", "nurse-icloud", { flags: SYNCED });
  const mLow = w.grant(syncedLow, { maxPerHour: 10 });
  assert.equal(await w.reason(syncedLow, mLow, row), "ok");
});

test("large limits need two different approvers", async () => {
  const w = world();
  const row = await w.service.seal("patients", "p1", "x");
  const reader = ed25519Signer("billing-svc");
  const big = { maxPerHour: 200, maxPerDay: 2000 };

  assert.equal(await w.reason(reader, w.grant(reader, big), row), "mandate_invalid", "one approver");
  const officer2 = passkeySigner("privacy-officer", "officer-second-key");
  const same = world({ authorities: [w.officer, officer2] });
  const rowS = await same.service.seal("patients", "p1", "x");
  assert.equal(await same.reason(reader, same.grant(reader, big, { cosign: officer2 }), rowS), "mandate_invalid", "same person, second key");
  const outsider = passkeySigner("it-admin");
  assert.equal(await w.reason(reader, w.grant(reader, big, { cosign: outsider }), row), "mandate_invalid", "cosigner isn't an authority");
  assert.equal(await w.reason(reader, w.grant(reader, big, { cosign: w.ciso }), row), "ok", "two authorities");
});

test("emergency access: two approvers, at most 4 hours, every read alerted", async () => {
  const w = world();
  const row = await w.service.seal("patients", "p1", "x");
  const er = ed25519Signer("er-doctor");
  const t = w.clock().getTime();
  const window = { emergency: true as const, validFrom: new Date(t).toISOString(), expiresAt: new Date(t + 4 * 3_600_000).toISOString() };

  assert.equal(isWellFormedReadMandate({ ...w.grant(er, window, { cosign: w.ciso }), expiresAt: new Date(t + 5 * 3_600_000).toISOString() }), false, "more than 4 hours");
  assert.equal(await w.reason(er, w.grant(er, window), row), "mandate_invalid", "one approver");

  const m = w.grant(er, window, { cosign: w.ciso });
  const r = await w.service.release(w.ask(er, m, row), row);
  assert.equal(openOnDevice(er, row, r), "x");
  assert.deepEqual(w.alerts.map((a) => a.type), ["break_glass_read"]);

  w.advance(4 * 3_600_000 + 1);
  assert.equal(await w.reason(er, m, row), "mandate_invalid", "expired");

  const later = world();
  const rowL = await later.service.seal("patients", "p1", "x");
  const tl = later.clock().getTime();
  const future = later.grant(er, { emergency: true, validFrom: new Date(tl + 3_600_000).toISOString(), expiresAt: new Date(tl + 2 * 3_600_000).toISOString() }, { cosign: later.ciso });
  assert.equal(await later.reason(er, future, rowL), "mandate_invalid", "not yet valid");
});

test("record keys go to the reader's device: the relay, another device, or another record can't use them", async () => {
  const w = world();
  const a = await w.service.seal("patients", "pA", "Alice: asthma");
  const b = await w.service.seal("patients", "pB", "Bob: anemia");
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse);
  const r = await w.service.release(w.ask(nurse, m, a), a);
  assert.ok(r.ok && r.sealedKey && !r.recordKey);

  // The app server relaying the answer has only the sealed key: not a record key.
  assert.throws(() => openRecordText(a, r.sealedKey!), DataEnvelopeError);
  // Another device's key can't open it.
  const other = newBoxKeyPair();
  assert.throws(() => openDeliveredKey(r.sealedKey!, other.privateKey, { collection: "patients", recordId: "pA", readerId: "nurse" }), DataEnvelopeError);
  // It's bound to the record and the reader.
  assert.throws(() => openDeliveredKey(r.sealedKey!, nurse.box.privateKey, { collection: "patients", recordId: "pB", readerId: "nurse" }), DataEnvelopeError);
  assert.throws(() => openDeliveredKey(r.sealedKey!, nurse.box.privateKey, { collection: "patients", recordId: "pA", readerId: "attacker" }), DataEnvelopeError);
  assert.equal(openOnDevice(nurse, a, r), "Alice: asthma");
  void b;

  // A mandate without a device key is refused, unless the service is told the reader is a trusted server.
  const noBox = w.grant(nurse, { readerBoxKey: undefined });
  assert.equal(await w.reason(nurse, noBox, a), "mandate_invalid");
  const srv = world({ service: { requireDeviceDelivery: false } });
  const rowS = await srv.service.seal("patients", "p1", "server-side");
  const svc = ed25519Signer("report-job");
  const mS = srv.grant(svc, { readerBoxKey: undefined });
  const rS = await srv.service.release(srv.ask(svc, mS, rowS), rowS);
  assert.ok(rS.ok && rS.recordKey);
  assert.equal(openRecordText(rowS, rS.recordKey!), "server-side");
});

test("reads outside allowed hours are refused and alerted", async () => {
  const w = world({ start: "2026-12-01T03:00:00Z" });
  const row = await w.service.seal("patients", "p1", "x");
  const nurse = ed25519Signer("nurse");
  const day = w.grant(nurse, { activeHours: [13, 23] });
  assert.equal(await w.reason(nurse, day, row), "outside_hours");
  assert.equal(w.alerts.at(-1)?.type, "outside_hours");
  const night = w.grant(nurse, { activeHours: [22, 6] }); // wraps past midnight
  assert.equal(await w.reason(nurse, night, row), "ok");
  w.advance(10 * 3_600_000); // 13:00 UTC
  assert.equal(await w.reason(nurse, day, row), "ok");
});

test("hitting a limit raises one alert per hour, not one per attempt", async () => {
  const w = world();
  const rows = await Promise.all(Array.from({ length: 30 }, (_, i) => w.service.seal("patients", `p${i}`, `v${i}`)));
  const nurse = ed25519Signer("nurse");
  const m = w.grant(nurse, { maxPerHour: 5 });
  for (const row of rows) await w.reason(nurse, m, row);
  assert.deepEqual(w.alerts.map((a) => a.type), ["limit_reached"]);
  w.advance(3_600_000);
  for (const row of rows) await w.reason(nurse, m, row);
  assert.deepEqual(w.alerts.map((a) => a.type), ["limit_reached", "limit_reached"]);
});

test("breach: a hacked app server relaying a day of legitimate reads collects nothing readable", async () => {
  const w = world();
  const secrets = Array.from({ length: 40 }, (_, i) => `patient-${i} | SSN 900-00-${1000 + i}`);
  const rows = await Promise.all(secrets.map((s, i) => w.service.seal("patients", `p${i}`, s)));
  const nurses = [ed25519Signer("nurse-a"), passkeySigner("nurse-b")];
  const mandates = nurses.map((n) => w.grant(n));
  // Everything that passes through the server: requests, sealed rows, answers.
  const seen: unknown[] = [];
  for (let i = 0; i < rows.length; i++) {
    const n = i % 2, row = rows[i]!;
    const req = w.ask(nurses[n]!, mandates[n]!, row);
    const r = await w.service.release(req, row);
    seen.push(req, row, r);
    assert.equal(openOnDevice(nurses[n]!, row, r), secrets[i], "staff still read normally");
    if (i % 10 === 9) w.advance(3_600_000);
  }
  const log = JSON.stringify(seen);
  assert.ok(!/SSN 900-|patient-\d+ \|/.test(log), "no plaintext passed through the server");
  // And nothing it saw works as a record key.
  let opened = 0;
  for (let i = 0; i < rows.length; i++) {
    const r = seen[i * 3 + 2] as { sealedKey?: string };
    try {
      openRecordText(rows[i]!, r.sealedKey!);
      opened++;
    } catch {}
  }
  assert.equal(opened, 0);
});
