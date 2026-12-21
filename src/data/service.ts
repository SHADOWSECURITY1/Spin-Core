/**
 * The key service: the only place a record key is ever unwrapped.
 *
 * It releases one record's key for one signed read request, and only when:
 *   - the reader's own device signed the request (a stolen password, cookie
 *     or API key signs nothing);
 *   - the request is fresh and never seen before (no replays);
 *   - the reader isn't frozen;
 *   - a read mandate, signed by an authority (never the reader), covers the
 *     collection and purpose and hasn't expired or been revoked;
 *   - the record isn't a decoy (touching one freezes the reader and alerts);
 *   - the mandate's hourly and daily read budgets have room.
 *
 * Every decision, yes or no, is written to the audit trail with a trace id.
 *
 * Run it apart from the app server: its own host, its own credentials, the
 * wrapping key in KMS/HSM. Then a hacked app server, like a hacked database,
 * can't read in bulk: it can only ask, and each ask needs a reader's device
 * signature and fits inside that reader's budget.
 *
 * Who can grant access is fixed configuration (`authorities`), and each
 * mandate pins the reader's exact key, so even someone who can write this
 * service's tables can't add a reader or swap a key. What they could do is
 * undo a revocation, a freeze or the read counts. So keep the store on the
 * key service's own database, out of the app server's reach.
 */
import { createHash, randomBytes } from "node:crypto";
import { verifyKeySignature, type IntentScheme, type KeyProof, type PayerKey, type WebAuthnPolicy } from "../pay-envelope/intent.js";
import {
  b64u,
  dataKeyFingerprint,
  encryptRecord,
  sealKeyForReader,
  deliverySuiteOf,
  recordSuiteOf,
  wrapAadOf,
  openRecord,
  isWellFormedReadMandate,
  isWellFormedReadRequest,
  isWellFormedSealedRecord,
  readMandateChallenge,
  readRequestChallenge,
  wrapAad,
  type ReadMandate,
  type ReadRequest,
  type SealedRecord,
} from "./format.js";
import type { DataKeyring } from "./keyring.js";
import { DEFAULT_CRYPTO_POLICY, assertValidPolicy, type CryptoPolicy, type DeliverySuite } from "../policy.js";
import { advanceEpoch, effectiveEpoch, type EpochState, type EpochStore } from "../epoch.js";

export type { IntentScheme, KeyProof, WebAuthnPolicy };

/** A person's or service's enrolled device key. Same schemes as SPIN Pay's payer keys. */
export interface DataKey {
  /** The reader or authority this key belongs to. */
  ownerId: string;
  keyId: string;
  scheme: IntentScheme;
  /** base64url; format per scheme (see SPIN Pay's PayerKey). */
  publicKey: string;
  revokedAt: Date | null;
}

export interface SignedReadMandate extends KeyProof {
  mandate: ReadMandate;
  /** The authority device key that signed it. */
  keyId: string;
  /**
   * A second authority's signature over the same mandate. Required for
   * emergency mandates and for limits above the key service's two-person
   * threshold. Must be a different person from the first signer.
   */
  cosign?: KeyProof & { keyId: string };
}

export interface SignedReadRequest extends KeyProof {
  request: ReadRequest;
}

export type ReadRejection =
  | "request_invalid"
  | "signature_invalid"
  | "request_expired"
  | "request_replayed"
  | "reader_frozen"
  | "mandate_invalid"
  | "mandate_mismatch"
  | "record_mismatch"
  | "limit_hourly"
  | "limit_daily"
  /** Outside the mandate's allowed hours. */
  | "outside_hours"
  /** A decoy was touched. Deliberately vague to the caller; the audit says more. */
  | "denied"
  | "key_unavailable"
  /** The reader's key, the record or the delivery uses an algorithm this key service's policy no longer accepts. */
  | "algorithm_retired"
  /** The mandate was signed for an earlier key epoch: the authority must sign again. */
  | "epoch_revoked";

export type ReleaseResult =
  /**
   * `sealedKey`: the record key encrypted to the reader's device (open it
   * there with openDeliveredKey). `recordKey`: the raw key, only for
   * mandates without a device key when the service allows that.
   */
  | { ok: true; sealedKey?: string; recordKey?: string; traceId: string }
  | { ok: false; reason: ReadRejection; traceId: string };

export interface ReadAuditEvent {
  traceId: string;
  at: Date;
  readerId: string | null;
  keyId: string | null;
  mandateId: string | null;
  collection: string | null;
  recordId: string | null;
  purpose: string | null;
  /** "admin": a revocation or unfreeze, recorded so it can't be done quietly. */
  outcome: "released" | "refused" | "admin";
  reason?: ReadRejection;
  action?: "revoke_mandate" | "unfreeze_reader" | "advance_epoch";
  /** Who did an admin action, and why. */
  note?: string;
  /** The previous event's hash (null for the first event). */
  prevHash: string | null;
  /** SHA-256 over this event and prevHash: editing or deleting any event breaks the chain. */
  hash: string;
}

/** An audit event before the key service chains it. */
export type AuditDraft = Omit<ReadAuditEvent, "prevHash" | "hash">;

/** The hash that chains `e` to the event before it. */
export function auditHash(prevHash: string | null, e: AuditDraft): string {
  const fields = [prevHash, e.traceId, e.at.toISOString(), e.readerId, e.keyId, e.mandateId, e.collection, e.recordId, e.purpose, e.outcome, e.reason ?? null, e.action ?? null, e.note ?? null];
  return createHash("sha256").update(JSON.stringify(["spin/data-audit/v1", ...fields])).digest("hex");
}

/**
 * Check an audit log, oldest first: every event's hash is right and points at
 * the one before. A deleted, edited or reordered event shows up as a break.
 * Keep a copy of the latest hash somewhere the database's admins can't
 * write (a log service, a daily email) to also catch the newest events being cut off.
 */
export function verifyAuditChain(events: ReadonlyArray<ReadAuditEvent>): { ok: true; head: string | null } | { ok: false; index: number; problem: "hash" | "link" } {
  let prev: string | null = null;
  for (let i = 0; i < events.length; i++) {
    const e = events[i]!;
    if (e.prevHash !== prev) return { ok: false, index: i, problem: "link" };
    const { prevHash: _p, hash: _h, ...draft } = e;
    if (auditHash(prev, draft) !== e.hash) return { ok: false, index: i, problem: "hash" };
    prev = e.hash;
  }
  return { ok: true, head: prev };
}

/**
 * Readers the audit log says should be frozen right now: frozen by a decoy
 * and not unfrozen through the key service since. Compare with the store's
 * frozen list: a reader frozen here but not there was unfrozen behind the
 * key service's back.
 */
export function frozenByAudit(events: ReadonlyArray<ReadAuditEvent>): Set<string> {
  const frozen = new Set<string>();
  for (const e of events) {
    if (e.reason === "denied" && e.readerId) frozen.add(e.readerId);
    if (e.action === "unfreeze_reader" && e.readerId) frozen.delete(e.readerId);
  }
  return frozen;
}

export interface DataAlert {
  /**
   * decoy_touched: a decoy was requested; the reader is frozen.
   * limit_reached: a reader hit an hourly or daily limit, often a sign of extraction.
   * outside_hours: a read was attempted outside the mandate's allowed hours.
   * break_glass_read: a record was released under an emergency mandate.
   */
  type: "decoy_touched" | "limit_reached" | "outside_hours" | "break_glass_read";
  at: Date;
  traceId: string;
  readerId: string;
  collection: string;
  recordId: string;
  mandateId?: string;
}

/**
 * The key service's state. Apps implement it over their own tables, kept away
 * from the data they protect. `useNonce` and `reserveRead` MUST be atomic
 * (unique index; a transaction holding the mandate's row lock).
 */
export interface DataAccessStore {
  findReaderKey(readerId: string, keyId: string): Promise<DataKey | null>;
  findMandate(mandateId: string): Promise<{ signed: SignedReadMandate; revokedAt: Date | null } | null>;
  /** Record the nonce as spent. False if it already was. */
  useNonce(readerId: string, nonce: string, expiresAt: Date): Promise<boolean>;
  /** Count this read if both budgets have room. */
  reserveRead(
    mandateId: string,
    limits: { hourSince: Date; perHour: number; daySince: Date; perDay: number },
  ): Promise<"ok" | "hour" | "day">;
  isFrozen(readerId: string): Promise<boolean>;
  freezeReader(readerId: string, reason: string, at: Date): Promise<void>;
  isDecoy(collection: string, recordId: string): Promise<boolean>;
  appendAudit(event: ReadAuditEvent): Promise<void>;
  /** The newest audit event's hash, or null if there are none. */
  lastAuditHash(): Promise<string | null>;
  revokeMandate(mandateId: string, at: Date): Promise<void>;
  unfreezeReader(readerId: string): Promise<void>;
}

export interface DataKeyServiceOptions {
  store: DataAccessStore;
  keyring: DataKeyring;
  /**
   * The device keys allowed to sign read mandates (privacy officer, data
   * owner). Fixed configuration of the key service, deployed with it, never
   * read from a database: whoever can write tables must not be able to make
   * themselves an authority.
   */
  authorities: DataKey[];
  /** Required if any reader or authority key is a passkey. */
  webauthn?: WebAuthnPolicy;
  now?: () => Date;
  /** How old a read request may be. Default 2 minutes. */
  maxRequestAgeMs?: number;
  /** Called on decoys (after the freeze), limits hit, out-of-hours attempts and emergency reads. Don't let it throw. */
  onAlert?: (alert: DataAlert) => void | Promise<void>;
  /**
   * Release record keys only encrypted to the reader's device key named in
   * the mandate (`readerBoxKey`). Default true. Set false only for readers
   * that are themselves servers you trust with plaintext.
   */
  requireDeviceDelivery?: boolean;
  /**
   * Deliver record keys to devices whose box key is X25519 only (enrolled
   * before 0.19). Default false: such a delivery, recorded today, could be
   * opened by a future quantum computer, so those mandates are refused until
   * the device enrolls a hybrid key (`newBoxKeyPair`).
   */
  allowClassicalDelivery?: boolean;
  /**
   * Which algorithms are accepted (see ../policy.ts). Default
   * DEFAULT_CRYPTO_POLICY. To retire one, pass `retire(...)` of it: reader
   * and authority keys, records and deliveries that use it are refused.
   */
  policy?: CryptoPolicy;
  /** Where the key epoch is kept. Without it the epoch is the floor (or 0) and can't be advanced. */
  epochs?: EpochStore;
  /** The lowest epoch to honor, from configuration, so a restored or edited database can't bring voided mandates back. */
  epochFloor?: EpochState;
  /** Readers whose hourly limit is above this must sign with a device-bound key (no synced passkeys). Default 20. */
  deviceBoundAbovePerHour?: number;
  /** Mandates whose hourly limit is above this need a second authority. Default 50. */
  twoPersonAbovePerHour?: number;
  /** Let authorities sign with synced passkeys. Default false: whoever takes over their cloud account would get the power to grant access. */
  allowSyncedAuthorityPasskeys?: boolean;
}

const FUTURE_SKEW_MS = 30_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

function asPayerKey(k: DataKey): PayerKey {
  return { payerId: k.ownerId, keyId: k.keyId, scheme: k.scheme, publicKey: k.publicKey, revokedAt: k.revokedAt };
}

/** True iff `sm` is a well-formed mandate signed by `authority`, which is not the reader. Never throws. Does not check the cosignature. */
export function verifySignedReadMandate(sm: SignedReadMandate, authority: DataKey, webauthn?: WebAuthnPolicy): boolean {
  try {
    if (!isWellFormedReadMandate(sm.mandate)) return false;
    if (sm.keyId !== authority.keyId || authority.revokedAt) return false;
    // An authority can't grant itself read access: the signer must not be the reader.
    if (authority.ownerId === sm.mandate.readerId) return false;
    return verifyKeySignature(asPayerKey(authority), readMandateChallenge(sm.mandate), sm, webauthn);
  } catch {
    return false;
  }
}

export class DataKeyService {
  private readonly store: DataAccessStore;
  private readonly authorities: Map<string, DataKey>;
  private readonly keyring: DataKeyring;
  private readonly webauthn: WebAuthnPolicy | undefined;
  private readonly now: () => Date;
  private readonly maxAge: number;
  private readonly onAlert: DataKeyServiceOptions["onAlert"];
  private readonly requireDelivery: boolean;
  private readonly policy: CryptoPolicy;
  private readonly deliverySuites: readonly DeliverySuite[];
  private readonly epochs: EpochStore | undefined;
  private readonly epochFloor: EpochState | undefined;
  private readonly deviceBoundAbove: number;
  private readonly twoPersonAbove: number;
  private readonly authorityWebauthn: WebAuthnPolicy | undefined;
  private readonly lastLimitAlert = new Map<string, number>();
  private auditHead: string | null | undefined;
  private auditQueue: Promise<unknown> = Promise.resolve();

  constructor(opts: DataKeyServiceOptions) {
    this.store = opts.store;
    this.authorities = new Map((opts.authorities ?? []).map((k) => [k.keyId, k]));
    this.keyring = opts.keyring;
    this.webauthn = opts.webauthn;
    this.now = opts.now ?? (() => new Date());
    this.maxAge = opts.maxRequestAgeMs ?? 120_000;
    this.onAlert = opts.onAlert;
    this.requireDelivery = opts.requireDeviceDelivery ?? true;
    this.policy = assertValidPolicy(opts.policy ?? DEFAULT_CRYPTO_POLICY);
    this.deliverySuites = opts.allowClassicalDelivery ? [...this.policy.deliverySuites, "x25519"] : this.policy.deliverySuites;
    this.epochs = opts.epochs;
    this.epochFloor = opts.epochFloor;
    this.deviceBoundAbove = opts.deviceBoundAbovePerHour ?? 20;
    this.twoPersonAbove = opts.twoPersonAbovePerHour ?? 50;
    this.authorityWebauthn = opts.webauthn && { ...opts.webauthn, deviceBoundOnly: !opts.allowSyncedAuthorityPasskeys };
  }

  /** Seal a value for storage. The app server can seal without being able to read anything back. */
  async seal(collection: string, recordId: string, plaintext: Uint8Array | string): Promise<SealedRecord> {
    const { key, iv, ciphertext, padded, suite } = encryptRecord(collection, recordId, plaintext, this.policy.sealWith);
    try {
      const { kekId, wrapped } = await this.keyring.wrap(key, wrapAad(collection, recordId, suite));
      return { v: 1, collection, recordId, kekId, wrappedKey: b64u.encode(wrapped), iv, ciphertext, padded, suite };
    } finally {
      key.fill(0);
    }
  }

  /** The policy in force, for logs and for clients deciding what to enroll. */
  get cryptoPolicy(): CryptoPolicy {
    return this.policy;
  }

  /** The key epoch in force. Authorities put `epoch` in the mandates they sign. */
  currentEpoch(): Promise<EpochState> {
    return effectiveEpoch(this.epochs, this.epochFloor);
  }

  /**
   * Emergency control: void every read mandate signed for an earlier epoch,
   * at once. Use it when authority or reader devices may be compromised and
   * you can't say which. Authorities then sign mandates again for the new
   * epoch. Logged in the audit chain. Afterwards, set `epochFloor` in
   * configuration to the returned value.
   */
  async advanceEpoch(by: string, reason: string): Promise<EpochState> {
    if (!this.epochs) throw new Error("No epoch store is configured");
    const at = this.now();
    const next = await advanceEpoch(this.epochs, await this.currentEpoch(), by, reason, at);
    if (!next) throw new Error("The epoch was advanced by someone else at the same time; check the current epoch");
    await this.audit({ traceId: `tr_${randomBytes(12).toString("base64url")}`, at, readerId: null, keyId: null, mandateId: null, collection: null, recordId: null, purpose: null, outcome: "admin", action: "advance_epoch", note: `epoch ${next.epoch} by ${by}: ${reason}` });
    return next;
  }

  /**
   * Wrap a record's key again under the keyring's current wrapping key,
   * leaving the record's ciphertext alone. For rotating the wrapping key
   * (see dataKeyringSet). No key or plaintext leaves the key service.
   */
  async rewrap(record: SealedRecord): Promise<SealedRecord> {
    if (!isWellFormedSealedRecord(record)) throw new Error("Not a sealed record");
    const key = await this.keyring.unwrap(record.kekId, b64u.decode(record.wrappedKey), wrapAadOf(record));
    try {
      // Records from before 0.20 gain their suite label here, bound into the new wrapping.
      const suite = recordSuiteOf(record);
      const { kekId, wrapped } = await this.keyring.wrap(key, wrapAad(record.collection, record.recordId, suite));
      return { ...record, kekId, wrappedKey: b64u.encode(wrapped), suite };
    } finally {
      key.fill(0);
    }
  }

  /**
   * Encrypt a record again from scratch: new record key, the policy's
   * current suite. For moving off an algorithm that is being retired. The
   * plaintext exists only inside the key service for the moment it takes;
   * what comes back is sealed.
   */
  async reseal(record: SealedRecord): Promise<SealedRecord> {
    if (!isWellFormedSealedRecord(record)) throw new Error("Not a sealed record");
    const key = await this.keyring.unwrap(record.kekId, b64u.decode(record.wrappedKey), wrapAadOf(record));
    let plain: Uint8Array | undefined;
    try {
      plain = openRecord(record, key);
      return await this.seal(record.collection, record.recordId, plain);
    } finally {
      key.fill(0);
      plain?.fill(0);
    }
  }

  /**
   * Release the record key for one signed read of `record`. Never throws on
   * bad input: every refusal comes back as `{ ok: false, reason }` and is
   * audited.
   */
  async release(signed: SignedReadRequest, record: SealedRecord): Promise<ReleaseResult> {
    const traceId = `tr_${randomBytes(12).toString("base64url")}`;
    const at = this.now();
    const req = signed?.request;
    const wellFormed = isWellFormedReadRequest(req);
    const base: AuditDraft = {
      traceId,
      at,
      readerId: wellFormed ? req.readerId : null,
      keyId: wellFormed ? req.keyId : null,
      mandateId: wellFormed ? req.mandateId : null,
      collection: wellFormed ? req.collection : null,
      recordId: wellFormed ? req.recordId : null,
      purpose: wellFormed ? req.purpose : null,
      outcome: "refused",
    };
    const refuse = async (reason: ReadRejection): Promise<ReleaseResult> => {
      await this.audit({ ...base, reason });
      return { ok: false, reason, traceId };
    };
    const alert = async (type: DataAlert["type"], mandateId?: string) => {
      try {
        await this.onAlert?.({ type, at, traceId, readerId: req.readerId, collection: req.collection, recordId: req.recordId, mandateId });
      } catch {
        // An alerting fault must not change the decision.
      }
    };

    if (!wellFormed || !isWellFormedSealedRecord(record)) return refuse("request_invalid");

    // 1. The reader's own device signed this exact request.
    const readerKey = await this.store.findReaderKey(req.readerId, req.keyId);
    if (!readerKey || readerKey.revokedAt || readerKey.ownerId !== req.readerId) return refuse("signature_invalid");
    // Algorithms first: a retired signature scheme or record suite is refused whatever else is true.
    if (!this.policy.signatures.includes(readerKey.scheme)) return refuse("algorithm_retired");
    if (!this.policy.recordSuites.includes(recordSuiteOf(record))) return refuse("algorithm_retired");
    if (!verifyKeySignature(asPayerKey(readerKey), readRequestChallenge(req), signed, this.webauthn)) {
      return refuse("signature_invalid");
    }

    // 2. Fresh, and never seen before.
    const issued = Date.parse(req.issuedAt);
    if (issued > at.getTime() + FUTURE_SKEW_MS || at.getTime() - issued > this.maxAge) return refuse("request_expired");
    if (!(await this.store.useNonce(req.readerId, req.nonce, new Date(issued + this.maxAge + FUTURE_SKEW_MS)))) {
      return refuse("request_replayed");
    }

    // 3. Not frozen.
    if (await this.store.isFrozen(req.readerId)) return refuse("reader_frozen");

    // 4. A valid mandate, granted by an authority, covering this read.
    const stored = await this.store.findMandate(req.mandateId);
    const m = stored?.signed.mandate;
    if (!stored || !m || stored.revokedAt || m.mandateId !== req.mandateId) return refuse("mandate_invalid");
    if (!this.approvalValid(stored.signed)) return refuse("mandate_invalid");
    if (Date.parse(m.expiresAt) <= at.getTime()) return refuse("mandate_invalid");
    if (m.validFrom !== undefined && Date.parse(m.validFrom) > at.getTime()) return refuse("mandate_invalid");
    // Record keys go to the reader's device, not to whoever relays the request.
    if (this.requireDelivery && !m.readerBoxKey) return refuse("mandate_invalid");
    // No delivery that a recording plus a future quantum computer could open, nor any other retired kind.
    if (m.readerBoxKey && !this.deliverySuites.includes(deliverySuiteOf(m.readerBoxKey))) return refuse("algorithm_retired");
    // Signed for an earlier key epoch: void since the epoch was advanced.
    if ((m.epoch ?? 0) < (await this.currentEpoch()).epoch) return refuse("epoch_revoked");
    if (m.readerId !== req.readerId || m.readerKeyId !== req.keyId) return refuse("mandate_invalid");
    // The key that signed must be the very key the authority approved.
    if (m.readerKeyFingerprint !== dataKeyFingerprint(readerKey)) return refuse("mandate_invalid");
    // High limits and emergency access need a key that can't be synced to another device.
    if ((m.emergency || m.maxPerHour > this.deviceBoundAbove) && readerKey.scheme === "webauthn-es256") {
      const strict = this.webauthn && { ...this.webauthn, deviceBoundOnly: true };
      if (!verifyKeySignature(asPayerKey(readerKey), readRequestChallenge(req), signed, strict)) return refuse("signature_invalid");
    }
    if (!m.collections.includes(req.collection) || !m.purposes.includes(req.purpose)) return refuse("mandate_mismatch");

    if (m.activeHours && !withinHours(at, m.activeHours)) {
      const r = await refuse("outside_hours");
      await alert("outside_hours", m.mandateId);
      return r;
    }

    // 5. The request is for this record.
    if (record.collection !== req.collection || record.recordId !== req.recordId) return refuse("record_mismatch");

    // 6. Decoys: no legitimate reader needs one. Freeze first, then alert.
    if (await this.store.isDecoy(req.collection, req.recordId)) {
      await this.store.freezeReader(req.readerId, `decoy ${req.collection}/${req.recordId} (${traceId})`, at);
      const result = await refuse("denied");
      try {
        await this.onAlert?.({ type: "decoy_touched", at, traceId, readerId: req.readerId, collection: req.collection, recordId: req.recordId });
      } catch {
        // An alerting fault must not undo the freeze or leak the key.
      }
      return result;
    }

    // 7. Budget.
    const budget = await this.store.reserveRead(m.mandateId, {
      hourSince: new Date(at.getTime() - HOUR_MS),
      perHour: m.maxPerHour,
      daySince: new Date(at.getTime() - DAY_MS),
      perDay: m.maxPerDay,
    });
    if (budget === "hour" || budget === "day") {
      const r = await refuse(budget === "hour" ? "limit_hourly" : "limit_daily");
      // One alert per mandate per hour: an extraction run hits the limit over and over.
      const last = this.lastLimitAlert.get(m.mandateId) ?? 0;
      if (at.getTime() - last >= HOUR_MS) {
        this.lastLimitAlert.set(m.mandateId, at.getTime());
        await alert("limit_reached", m.mandateId);
      }
      return r;
    }

    // 8. Unwrap. Fails closed.
    let recordKey: Uint8Array;
    try {
      recordKey = await this.keyring.unwrap(record.kekId, b64u.decode(record.wrappedKey), wrapAadOf(record));
    } catch {
      return refuse("key_unavailable");
    }
    await this.audit({ ...base, outcome: "released" });
    if (m.emergency) await alert("break_glass_read", m.mandateId);
    try {
      if (m.readerBoxKey) {
        return { ok: true, sealedKey: sealKeyForReader(recordKey, m.readerBoxKey, { collection: req.collection, recordId: req.recordId, readerId: req.readerId }), traceId };
      }
      return { ok: true, recordKey: b64u.encode(recordKey), traceId };
    } finally {
      recordKey.fill(0);
    }
  }

  /**
   * Chain and store one audit event. Serialized in this process so events
   * link in order; run one key service instance per store (or give the
   * store an atomic append-if-head-matches).
   */
  private audit(draft: AuditDraft): Promise<void> {
    const run = this.auditQueue.then(async () => {
      if (this.auditHead === undefined) this.auditHead = await this.store.lastAuditHash();
      const event: ReadAuditEvent = { ...draft, prevHash: this.auditHead, hash: auditHash(this.auditHead, draft) };
      await this.store.appendAudit(event);
      this.auditHead = event.hash;
    });
    this.auditQueue = run.catch(() => {
      this.auditHead = undefined; // re-read the head after a failed write
    });
    return run;
  }

  /** Revoke a mandate through the key service, so the revocation is on the audit chain. */
  async revokeMandate(mandateId: string, by: string): Promise<void> {
    const at = this.now();
    await this.store.revokeMandate(mandateId, at);
    await this.audit({ traceId: `tr_${randomBytes(12).toString("base64url")}`, at, readerId: null, keyId: null, mandateId, collection: null, recordId: null, purpose: null, outcome: "admin", action: "revoke_mandate", note: by });
  }

  /** Unfreeze a reader through the key service, so it's on the audit chain. Unfreezing directly in the database shows up in frozenByAudit(). */
  async unfreezeReader(readerId: string, by: string): Promise<void> {
    const at = this.now();
    await this.store.unfreezeReader(readerId);
    await this.audit({ traceId: `tr_${randomBytes(12).toString("base64url")}`, at, readerId, keyId: null, mandateId: null, collection: null, recordId: null, purpose: null, outcome: "admin", action: "unfreeze_reader", note: by });
  }

  /** The mandate's signer is a configured authority; a second, different authority cosigned when the mandate needs it. */
  private approvalValid(sm: SignedReadMandate): boolean {
    const m = sm.mandate;
    const first = this.authorities.get(sm.keyId);
    if (!first || !this.policy.signatures.includes(first.scheme) || !verifySignedReadMandate(sm, first, this.authorityWebauthn)) return false;
    const needsTwo = m.emergency === true || m.maxPerHour > this.twoPersonAbove;
    if (!needsTwo) return true;
    const c = sm.cosign;
    if (!c || c.keyId === sm.keyId) return false;
    const second = this.authorities.get(c.keyId);
    if (!second || second.ownerId === first.ownerId || !this.policy.signatures.includes(second.scheme)) return false;
    return verifySignedReadMandate({ ...c, mandate: m, keyId: c.keyId }, second, this.authorityWebauthn);
  }
}

function withinHours(at: Date, [start, end]: [number, number]): boolean {
  const h = at.getUTCHours();
  return start < end ? h >= start && h < end : h >= start || h < end;
}

/** In-memory DataAccessStore for tests and demos. */
export class MemoryDataAccessStore implements DataAccessStore {
  readonly readerKeys = new Map<string, DataKey>();
  readonly mandates = new Map<string, { signed: SignedReadMandate; revokedAt: Date | null }>();
  readonly nonces = new Set<string>();
  readonly reads: { mandateId: string; at: Date }[] = [];
  readonly frozen = new Map<string, { reason: string; at: Date }>();
  readonly decoys = new Set<string>();
  readonly audit: ReadAuditEvent[] = [];

  constructor(private readonly clock: () => Date = () => new Date()) {}

  addReaderKey(k: DataKey) {
    this.readerKeys.set(`${k.ownerId}\u0000${k.keyId}`, k);
  }
  addMandate(signed: SignedReadMandate) {
    this.mandates.set(signed.mandate.mandateId, { signed, revokedAt: null });
  }
  plantDecoy(collection: string, recordId: string) {
    this.decoys.add(`${collection}\u0000${recordId}`);
  }
  unfreeze(readerId: string) {
    this.frozen.delete(readerId);
  }

  async findReaderKey(readerId: string, keyId: string) {
    return this.readerKeys.get(`${readerId}\u0000${keyId}`) ?? null;
  }
  async findMandate(mandateId: string) {
    const m = this.mandates.get(mandateId);
    return m ? { signed: m.signed, revokedAt: m.revokedAt } : null;
  }
  async useNonce(readerId: string, nonce: string) {
    const k = `${readerId}\u0000${nonce}`;
    if (this.nonces.has(k)) return false;
    this.nonces.add(k);
    return true;
  }
  // Check and record with no await in between: atomic.
  async reserveRead(mandateId: string, l: { hourSince: Date; perHour: number; daySince: Date; perDay: number }) {
    const mine = this.reads.filter((r) => r.mandateId === mandateId);
    if (mine.filter((r) => r.at >= l.daySince).length >= l.perDay) return "day" as const;
    if (mine.filter((r) => r.at >= l.hourSince).length >= l.perHour) return "hour" as const;
    this.reads.push({ mandateId, at: this.clock() });
    return "ok" as const;
  }
  async isFrozen(readerId: string) {
    return this.frozen.has(readerId);
  }
  async freezeReader(readerId: string, reason: string, at: Date) {
    this.frozen.set(readerId, { reason, at });
  }
  async isDecoy(collection: string, recordId: string) {
    return this.decoys.has(`${collection}\u0000${recordId}`);
  }
  async appendAudit(event: ReadAuditEvent) {
    this.audit.push(event);
  }
  async lastAuditHash() {
    return this.audit.at(-1)?.hash ?? null;
  }
  async revokeMandate(mandateId: string, at: Date = new Date()) {
    const m = this.mandates.get(mandateId);
    if (m) m.revokedAt = at;
  }
  async unfreezeReader(readerId: string) {
    this.frozen.delete(readerId);
  }
}
