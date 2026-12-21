/**
 * Wire formats for SPIN Envelope for Data: sealed records, read mandates and
 * read requests, plus the portable crypto a reader needs to open a record.
 *
 * Portable on purpose (no node: imports): a reader's app or browser can seal,
 * build requests and open records with this file alone.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { randomBytes } from "@noble/ciphers/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import type { DeliverySuite, RecordSuite } from "../policy.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

export const b64u = {
  encode: (b: Uint8Array): string => {
    let s = "";
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  decode: (s: string): Uint8Array => {
    if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  },
};

// ── Sealed records ───────────────────────────────────────────────────────────

/**
 * What the database stores in place of a sensitive value. The record key
 * (DEK) is random per record and stored only wrapped by a key the database
 * never holds, so a copy of this row is ciphertext and nothing else.
 */
export interface SealedRecord {
  v: 1;
  /** e.g. "patients". Bound into the ciphertext: a row moved to another collection won't open. */
  collection: string;
  /** The row's id. Bound into the ciphertext: a value swapped between rows won't open. */
  recordId: string;
  /** Which wrapping key wrapped `wrappedKey` (an id, never key material). */
  kekId: string;
  /** base64url: the record key, encrypted by the key service's wrapping key. */
  wrappedKey: string;
  /** base64url: 12-byte AES-GCM nonce for `ciphertext`. */
  iv: string;
  /** base64url: AES-256-GCM(recordKey, plaintext), tag included. */
  ciphertext: string;
  /**
   * The plaintext was padded to a multiple of PAD_BLOCK bytes before
   * encryption, so the ciphertext's length doesn't reveal the record's size.
   * Set on everything sealed since 0.17; absent on older records.
   */
  padded?: true;
  /**
   * How the record is encrypted. Written on everything sealed since 0.20 and
   * bound into the wrapped record key, so relabeling a record makes its key
   * fail to unwrap. Absent on older records: see `recordSuiteOf`.
   */
  suite?: RecordSuite;
}

const SUITES: readonly RecordSuite[] = ["aes256gcm-pad256", "xchacha20poly1305-pad256", "aes256gcm"];

/** The suite a record was sealed with: the one it names, or for records from before 0.20, the one its shape implies. */
export function recordSuiteOf(record: Pick<SealedRecord, "suite" | "padded">): RecordSuite {
  return record.suite ?? (record.padded === true ? "aes256gcm-pad256" : "aes256gcm");
}

/** Records are padded to a multiple of this many bytes. */
export const PAD_BLOCK = 256;

export const MAX_ID_LENGTH = 200;

function isId(x: unknown): x is string {
  return typeof x === "string" && x.length > 0 && x.length <= MAX_ID_LENGTH && !x.includes("\u0000");
}

/** Additional data bound into a record's ciphertext. */
export function recordAad(collection: string, recordId: string, padded = false): Uint8Array {
  // Padded records use their own label, so flipping the flag makes the record fail to open.
  return enc.encode(JSON.stringify([padded ? "spin/data-record/v2-padded" : "spin/data-record/v1", collection, recordId]));
}

function pad(data: Uint8Array): Uint8Array {
  const total = Math.ceil((data.length + 4) / PAD_BLOCK) * PAD_BLOCK;
  const out = new Uint8Array(total);
  new DataView(out.buffer).setUint32(0, data.length);
  out.set(data, 4);
  return out;
}

function unpad(data: Uint8Array): Uint8Array {
  if (data.length < 4) throw new Error("short");
  const n = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0);
  if (n > data.length - 4) throw new Error("bad padding");
  return data.slice(4, 4 + n);
}

/**
 * Additional data bound into a record key's wrapping: the key unwraps only
 * for this record, and (when the record names its suite) only under that
 * suite.
 */
export function wrapAad(collection: string, recordId: string, suite?: RecordSuite): Uint8Array {
  return enc.encode(JSON.stringify(suite === undefined ? ["spin/data-key/v1", collection, recordId] : ["spin/data-key/v2", suite, collection, recordId]));
}

/** wrapAad for a stored record. */
export function wrapAadOf(record: Pick<SealedRecord, "collection" | "recordId" | "suite">): Uint8Array {
  return wrapAad(record.collection, record.recordId, record.suite);
}

function xchachaAad(collection: string, recordId: string): Uint8Array {
  return enc.encode(JSON.stringify(["spin/data-record/v3", "xchacha20poly1305-pad256", collection, recordId]));
}

export function isWellFormedSealedRecord(r: unknown): r is SealedRecord {
  if (!r || typeof r !== "object") return false;
  const x = r as Record<string, unknown>;
  return (
    x.v === 1 &&
    isId(x.collection) &&
    isId(x.recordId) &&
    isId(x.kekId) &&
    typeof x.wrappedKey === "string" &&
    typeof x.iv === "string" &&
    typeof x.ciphertext === "string" &&
    (x.padded === undefined || x.padded === true) &&
    (x.suite === undefined || (SUITES.includes(x.suite as RecordSuite) && (x.suite === "aes256gcm") === (x.padded !== true)))
  );
}

/** Encrypt `plaintext` under a fresh record key. Returns the parts; wrapping the key is the keyring's job. */
export function encryptRecord(collection: string, recordId: string, plaintext: Uint8Array | string, suite: RecordSuite = "aes256gcm-pad256") {
  if (suite === "aes256gcm") throw new DataEnvelopeError("New records are always padded: aes256gcm is for opening old records only");
  const key = randomBytes(32);
  const data = pad(typeof plaintext === "string" ? enc.encode(plaintext) : plaintext);
  if (suite === "xchacha20poly1305-pad256") {
    const iv = randomBytes(24);
    const ciphertext = xchacha20poly1305(key, iv, xchachaAad(collection, recordId)).encrypt(data);
    return { key, iv: b64u.encode(iv), ciphertext: b64u.encode(ciphertext), padded: true as const, suite };
  }
  if (suite !== "aes256gcm-pad256") throw new DataEnvelopeError("Unknown record suite");
  const iv = randomBytes(12);
  const ciphertext = gcm(key, iv, recordAad(collection, recordId, true)).encrypt(data);
  return { key, iv: b64u.encode(iv), ciphertext: b64u.encode(ciphertext), padded: true as const, suite };
}

export class DataEnvelopeError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "DataEnvelopeError";
  }
}

/**
 * Open a sealed record with the record key the key service released.
 * Throws DataEnvelopeError if the key is wrong or the record was altered,
 * moved to another collection or swapped with another row.
 */
export function openRecord(record: SealedRecord, recordKey: Uint8Array | string): Uint8Array {
  if (!isWellFormedSealedRecord(record)) throw new DataEnvelopeError("Not a sealed record");
  try {
    const key = typeof recordKey === "string" ? b64u.decode(recordKey) : recordKey;
    if (recordSuiteOf(record) === "xchacha20poly1305-pad256") {
      return unpad(xchacha20poly1305(key, b64u.decode(record.iv), xchachaAad(record.collection, record.recordId)).decrypt(b64u.decode(record.ciphertext)));
    }
    const padded = record.padded === true;
    const out = gcm(key, b64u.decode(record.iv), recordAad(record.collection, record.recordId, padded)).decrypt(b64u.decode(record.ciphertext));
    return padded ? unpad(out) : out;
  } catch (err) {
    throw new DataEnvelopeError("Record did not open: wrong key, or the record was altered or moved", { cause: err });
  }
}

export function openRecordText(record: SealedRecord, recordKey: Uint8Array | string): string {
  return dec.decode(openRecord(record, recordKey));
}

// ── Read mandates ────────────────────────────────────────────────────────────

/**
 * A reader's signed limits: what they may read, why, and how fast. Signed by
 * an authority (the data owner's or an administrator's device), never by the
 * reader. The key service enforces it on every read, so a stolen login, a
 * hacked app server or a hijacked agent reads at most this much.
 */
export interface ReadMandate {
  v: 1;
  /** Random id, also its nonce. */
  mandateId: string;
  readerId: string;
  /** The reader's device key that must sign each read. */
  readerKeyId: string;
  /**
   * dataKeyFingerprint() of that key. Pins the exact key the authority
   * approved, so whoever can write the key tables can't swap in their own.
   */
  readerKeyFingerprint: string;
  collections: string[];
  /** e.g. ["treatment", "billing"]. Each read names one. */
  purposes: string[];
  maxPerHour: number;
  maxPerDay: number;
  /** ISO 8601. */
  expiresAt: string;
  /**
   * The reader's device encryption key, base64url. Record keys are released
   * only encrypted to it, so they open on the reader's device and nowhere on
   * the way: an app server relaying reads sees ciphertext. Required unless
   * the key service is told otherwise.
   *
   * Since 0.19 this is a hybrid key (X25519 + ML-KEM-768, from
   * `newBoxKeyPair`), so a delivery recorded today can't be opened by a
   * future quantum computer. A bare X25519 key (43 characters) is refused
   * unless the key service sets `allowClassicalDelivery`.
   */
  readerBoxKey?: string;
  /** Hours of the day (UTC, start inclusive, end exclusive) when reads are allowed, e.g. [13, 23]. Wraps past midnight if start > end. */
  activeHours?: [number, number];
  /**
   * Emergency access ("break glass"): needs two authorities, may last at
   * most 4 hours from `validFrom`, and alerts on every read.
   */
  emergency?: boolean;
  /** ISO 8601. Reads before this are refused. Required for emergency mandates. */
  validFrom?: string;
  /**
   * The key epoch this mandate was signed for (see ../epoch.ts). When the
   * key service's epoch is advanced after a suspected breach, mandates for
   * an earlier epoch stop working and the authority signs again. Absent = 0.
   */
  epoch?: number;
}

/** Longest an emergency mandate may last. */
export const EMERGENCY_MAX_MS = 4 * 3_600_000;

export const READ_MANDATE_PREFIX = "spin/read-mandate/v1\n";
export const MAX_MANDATE_ITEMS = 50;

export function canonicalReadMandate(m: ReadMandate): string {
  const base: unknown[] = [m.v, m.mandateId, m.readerId, m.readerKeyId, m.readerKeyFingerprint, m.collections, m.purposes, m.maxPerHour, m.maxPerDay, m.expiresAt];
  // Optional terms, in a fixed order, appended only when present.
  const ext: [string, unknown][] = [];
  if (m.readerBoxKey !== undefined) ext.push(["readerBoxKey", m.readerBoxKey]);
  if (m.activeHours !== undefined) ext.push(["activeHours", m.activeHours]);
  if (m.emergency !== undefined) ext.push(["emergency", m.emergency]);
  if (m.validFrom !== undefined) ext.push(["validFrom", m.validFrom]);
  if (m.epoch !== undefined) ext.push(["epoch", m.epoch]);
  return JSON.stringify(ext.length ? [...base, ext] : base);
}

/** The 32 bytes an authority's device signs to grant a read mandate. */
export function readMandateChallenge(m: ReadMandate): Uint8Array {
  return sha256(enc.encode(READ_MANDATE_PREFIX + canonicalReadMandate(m)));
}

function isIdList(x: unknown): x is string[] {
  return Array.isArray(x) && x.length >= 1 && x.length <= MAX_MANDATE_ITEMS && x.every(isId) && new Set(x).size === x.length;
}

function isLimit(x: unknown): x is number {
  return typeof x === "number" && Number.isInteger(x) && x >= 1 && x <= 1_000_000;
}

function isIsoDate(x: unknown): x is string {
  return typeof x === "string" && x.length <= 40 && !Number.isNaN(Date.parse(x));
}

export function isWellFormedReadMandate(m: unknown): m is ReadMandate {
  if (!m || typeof m !== "object") return false;
  const x = m as Record<string, unknown>;
  return (
    x.v === 1 &&
    isId(x.mandateId) &&
    isId(x.readerId) &&
    isId(x.readerKeyId) &&
    typeof x.readerKeyFingerprint === "string" && /^[A-Za-z0-9_-]{43}$/.test(x.readerKeyFingerprint) &&
    isIdList(x.collections) &&
    isIdList(x.purposes) &&
    isLimit(x.maxPerHour) &&
    isLimit(x.maxPerDay) &&
    (x.maxPerHour as number) <= (x.maxPerDay as number) &&
    isIsoDate(x.expiresAt) &&
    (x.readerBoxKey === undefined || isBoxKey(x.readerBoxKey)) &&
    (x.activeHours === undefined || isHours(x.activeHours)) &&
    (x.emergency === undefined || x.emergency === true) &&
    (x.validFrom === undefined || isIsoDate(x.validFrom)) &&
    (x.epoch === undefined || (Number.isInteger(x.epoch) && (x.epoch as number) >= 0 && (x.epoch as number) <= 999_999_999)) &&
    (x.emergency !== true || (x.validFrom !== undefined && Date.parse(x.expiresAt as string) - Date.parse(x.validFrom as string) <= EMERGENCY_MAX_MS))
  );
}

function isHours(x: unknown): x is [number, number] {
  return Array.isArray(x) && x.length === 2 && x.every((h) => Number.isInteger(h) && h >= 0 && h <= 24) && x[0] !== x[1];
}

// ── Delivering a record key to the reader's device ───────────────────────────

const X_LEN = 32;
const KEM_PUB_LEN = 1184;
const KEM_SEC_LEN = 2400;
const KEM_CT_LEN = 1088;
const HYBRID_PUB_LEN = X_LEN + KEM_PUB_LEN;
const HYBRID_SEC_LEN = X_LEN + KEM_SEC_LEN;
const CLASSICAL_BOX_KEY = /^[A-Za-z0-9_-]{43}$/;
const HYBRID_BOX_KEY = /^[A-Za-z0-9_-]{1622}$/;

function isBoxKey(x: unknown): x is string {
  return typeof x === "string" && (CLASSICAL_BOX_KEY.test(x) || HYBRID_BOX_KEY.test(x));
}

/** Which delivery suite a reader's box key calls for. */
export function deliverySuiteOf(readerBoxKey: string): DeliverySuite {
  return isPostQuantumBoxKey(readerBoxKey) ? "x25519-mlkem768" : "x25519";
}

/** True if a reader's box key is the hybrid kind (X25519 + ML-KEM-768), which holds up against a future quantum computer. */
export function isPostQuantumBoxKey(readerBoxKey: string): boolean {
  return typeof readerBoxKey === "string" && HYBRID_BOX_KEY.test(readerBoxKey);
}

/**
 * A reader device's encryption key pair. The private key never leaves the
 * device. Hybrid: X25519 and ML-KEM-768 (FIPS 203) together, so opening a
 * delivery means breaking both. publicKey is x25519(32) || ml-kem(1184);
 * privateKey is x25519(32) || ml-kem(2400).
 */
export function newBoxKeyPair(): { publicKey: string; privateKey: Uint8Array } {
  const x = x25519.keygen();
  const k = ml_kem768.keygen();
  const pub = new Uint8Array(HYBRID_PUB_LEN);
  pub.set(x.publicKey, 0);
  pub.set(k.publicKey, X_LEN);
  const sec = new Uint8Array(HYBRID_SEC_LEN);
  sec.set(x.secretKey, 0);
  sec.set(k.secretKey, X_LEN);
  return { publicKey: b64u.encode(pub), privateKey: sec };
}

/** The pre-0.19 key pair (X25519 only). Not safe against record-now, decrypt-later; kept for devices enrolled before 0.19. */
export function newClassicalBoxKeyPair(): { publicKey: string; privateKey: Uint8Array } {
  const { secretKey, publicKey } = x25519.keygen();
  return { publicKey: b64u.encode(publicKey), privateKey: secretKey };
}

function deliveryAad(collection: string, recordId: string, readerId: string): Uint8Array {
  return enc.encode(JSON.stringify(["spin/data-delivery/v1", collection, recordId, readerId]));
}

function deliveryKey(shared: Uint8Array, ephPub: Uint8Array, readerPub: Uint8Array): Uint8Array {
  const salt = new Uint8Array(64);
  salt.set(ephPub, 0);
  salt.set(readerPub, 32);
  return hkdf(sha256, shared, salt, enc.encode("spin/data-delivery/v1"), 32);
}

function hybridAad(collection: string, recordId: string, readerId: string): Uint8Array {
  return enc.encode(JSON.stringify(["spin/data-delivery/v2", collection, recordId, readerId]));
}

/** Both shared secrets go in, and everything the sender sent and the reader's whole public key are bound, so neither half can be swapped out. */
function hybridDeliveryKey(xShared: Uint8Array, kemShared: Uint8Array, ephPub: Uint8Array, kemCt: Uint8Array, readerPub: Uint8Array): Uint8Array {
  const ikm = new Uint8Array(xShared.length + kemShared.length);
  ikm.set(xShared, 0);
  ikm.set(kemShared, xShared.length);
  const bound = new Uint8Array(ephPub.length + kemCt.length + readerPub.length);
  bound.set(ephPub, 0);
  bound.set(kemCt, ephPub.length);
  bound.set(readerPub, ephPub.length + kemCt.length);
  const key = hkdf(sha256, ikm, sha256(bound), enc.encode("spin/data-delivery/v2/x25519-mlkem768"), 32);
  ikm.fill(0);
  return key;
}

function xShared(priv: Uint8Array, pub: Uint8Array): Uint8Array {
  const s = x25519.getSharedSecret(priv, pub);
  if (s.every((b) => b === 0)) throw new Error("invalid X25519 public key");
  return s;
}

/**
 * Encrypt a record key to a reader's device key, bound to the record and the
 * reader.
 *
 * Hybrid key (0.19): ephemeral X25519 and ML-KEM-768 encapsulation, both
 * secrets through HKDF-SHA256, then AES-256-GCM. base64url of
 * ephemeralPublic(32) || kemCiphertext(1088) || iv(12) || ciphertext(48).
 *
 * Classical key: ephemeral X25519 only; ephemeralPublic(32) || iv(12) || ciphertext(48).
 */
export function sealKeyForReader(recordKey: Uint8Array, readerBoxKey: string, ctx: { collection: string; recordId: string; readerId: string }): string {
  const readerPub = b64u.decode(readerBoxKey);
  const eph = x25519.keygen();
  const iv = randomBytes(12);
  if (readerPub.length === HYBRID_PUB_LEN) {
    const kem = ml_kem768.encapsulate(readerPub.subarray(X_LEN));
    const key = hybridDeliveryKey(xShared(eph.secretKey, readerPub.subarray(0, X_LEN)), kem.sharedSecret, eph.publicKey, kem.cipherText, readerPub);
    const ct = gcm(key, iv, hybridAad(ctx.collection, ctx.recordId, ctx.readerId)).encrypt(recordKey);
    const out = new Uint8Array(X_LEN + KEM_CT_LEN + 12 + ct.length);
    out.set(eph.publicKey, 0);
    out.set(kem.cipherText, X_LEN);
    out.set(iv, X_LEN + KEM_CT_LEN);
    out.set(ct, X_LEN + KEM_CT_LEN + 12);
    return b64u.encode(out);
  }
  if (readerPub.length !== X_LEN) throw new DataEnvelopeError("Reader box key has the wrong length");
  const key = deliveryKey(xShared(eph.secretKey, readerPub), eph.publicKey, readerPub);
  const ct = gcm(key, iv, deliveryAad(ctx.collection, ctx.recordId, ctx.readerId)).encrypt(recordKey);
  const out = new Uint8Array(32 + 12 + ct.length);
  out.set(eph.publicKey, 0);
  out.set(iv, 32);
  out.set(ct, 44);
  return b64u.encode(out);
}

/**
 * On the reader's device: recover the record key the key service sealed to
 * it. Throws DataEnvelopeError if it wasn't for this device, record or
 * reader. A device with a hybrid key refuses a classical-only delivery: there
 * is no downgrade path.
 */
export function openDeliveredKey(sealedKey: string, boxPrivateKey: Uint8Array, ctx: { collection: string; recordId: string; readerId: string }): Uint8Array {
  try {
    const raw = b64u.decode(sealedKey);
    if (boxPrivateKey.length === HYBRID_SEC_LEN) {
      if (raw.length !== X_LEN + KEM_CT_LEN + 12 + 48) throw new Error("not a hybrid delivery");
      const xPriv = boxPrivateKey.subarray(0, X_LEN);
      const kemSec = boxPrivateKey.subarray(X_LEN);
      const ephPub = raw.subarray(0, X_LEN);
      const kemCt = raw.subarray(X_LEN, X_LEN + KEM_CT_LEN);
      const readerPub = new Uint8Array(HYBRID_PUB_LEN);
      readerPub.set(x25519.getPublicKey(xPriv), 0);
      // An ML-KEM secret key carries its public key: dk = dkPKE(1152) || ek(1184) || H(ek) || z.
      readerPub.set(kemSec.subarray(1152, 1152 + KEM_PUB_LEN), X_LEN);
      const key = hybridDeliveryKey(xShared(xPriv, ephPub), ml_kem768.decapsulate(kemCt, kemSec), ephPub, kemCt, readerPub);
      const at = X_LEN + KEM_CT_LEN;
      return gcm(key, raw.subarray(at, at + 12), hybridAad(ctx.collection, ctx.recordId, ctx.readerId)).decrypt(raw.subarray(at + 12));
    }
    if (boxPrivateKey.length !== X_LEN || raw.length !== 32 + 12 + 48) throw new Error("not a classical delivery");
    const ephPub = raw.subarray(0, 32);
    const readerPub = x25519.getPublicKey(boxPrivateKey);
    const key = deliveryKey(xShared(boxPrivateKey, ephPub), ephPub, readerPub);
    return gcm(key, raw.subarray(32, 44), deliveryAad(ctx.collection, ctx.recordId, ctx.readerId)).decrypt(raw.subarray(44));
  } catch (err) {
    throw new DataEnvelopeError("Delivered key did not open on this device", { cause: err });
  }
}

/** Fingerprint of a device key (scheme + public key), as a read mandate pins it. */
export function dataKeyFingerprint(key: { scheme: string; publicKey: string }): string {
  return b64u.encode(sha256(enc.encode(JSON.stringify(["spin/data-reader-key/v1", key.scheme, key.publicKey]))));
}

// ── Read requests ────────────────────────────────────────────────────────────

/** One read, for one record, for one stated purpose. Signed by the reader's device. */
export interface ReadRequest {
  v: 1;
  readerId: string;
  keyId: string;
  mandateId: string;
  collection: string;
  recordId: string;
  purpose: string;
  /** ISO 8601. The key service refuses stale or future-dated requests. */
  issuedAt: string;
  /** Random, single use. */
  nonce: string;
}

export const READ_REQUEST_PREFIX = "spin/read-request/v1\n";

export function canonicalReadRequest(r: ReadRequest): string {
  return JSON.stringify([r.v, r.readerId, r.keyId, r.mandateId, r.collection, r.recordId, r.purpose, r.issuedAt, r.nonce]);
}

/** The 32 bytes a reader's device signs for one read. */
export function readRequestChallenge(r: ReadRequest): Uint8Array {
  return sha256(enc.encode(READ_REQUEST_PREFIX + canonicalReadRequest(r)));
}

export function isWellFormedReadRequest(r: unknown): r is ReadRequest {
  if (!r || typeof r !== "object") return false;
  const x = r as Record<string, unknown>;
  return (
    x.v === 1 &&
    isId(x.readerId) &&
    isId(x.keyId) &&
    isId(x.mandateId) &&
    isId(x.collection) &&
    isId(x.recordId) &&
    isId(x.purpose) &&
    isIsoDate(x.issuedAt) &&
    typeof x.nonce === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(x.nonce)
  );
}

/** Build a read request for the reader's device to sign. */
export function newReadRequest(p: {
  readerId: string;
  keyId: string;
  mandateId: string;
  collection: string;
  recordId: string;
  purpose: string;
  now?: Date;
}): ReadRequest {
  return {
    v: 1,
    readerId: p.readerId,
    keyId: p.keyId,
    mandateId: p.mandateId,
    collection: p.collection,
    recordId: p.recordId,
    purpose: p.purpose,
    issuedAt: (p.now ?? new Date()).toISOString(),
    nonce: b64u.encode(randomBytes(16)),
  };
}

/**
 * A stable, opaque row id for a natural key such as a medical record number,
 * so the database's ids don't reveal who a row is about. HMAC-SHA256 under a
 * key the database doesn't hold (keep it with the app's other secrets).
 */
export function opaqueRecordId(secret: Uint8Array, collection: string, naturalId: string): string {
  if (secret.length < 32) throw new DataEnvelopeError("opaqueRecordId needs a secret of at least 32 bytes");
  return "r_" + b64u.encode(hmac(sha256, secret, enc.encode(JSON.stringify(["spin/record-id/v1", collection, naturalId]))).subarray(0, 18));
}

/** A fresh random id, e.g. for a mandate. */
export function newId(prefix: string): string {
  return `${prefix}_${b64u.encode(randomBytes(16))}`;
}
