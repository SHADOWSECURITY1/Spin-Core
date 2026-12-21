/**
 * Pay Envelope data model, independent of any database.
 *
 * UserId / KeyId are generic because the apps differ: SPIN-Envelope uses
 * string ids, SPIN-Vault uses integer ids.
 */

export type PayEnvelopeDecision = "APPROVE" | "DECLINE";

export type PayEnvelopeDeclineReason =
  | "EXPIRED"
  | "REPLAY"
  | "CONTEXT_MISMATCH"
  | "AMOUNT_OUT_OF_BOUNDS"
  | "UNKNOWN_PRESENTATION"
  | "INVALID_PRESENTATION"
  | "ALREADY_EXPIRED"
  /** Burned: an earlier attempt at its own merchant had the wrong amount, currency or channel. */
  | "PREVIOUSLY_DECLINED"
  /** Created before the key epoch was advanced (an emergency control): void. */
  | "REVOKED";

export interface PayEnvelopeRecord<UserId = string, KeyId = string> {
  id: string;
  userId: UserId;
  payKeyId: KeyId;
  merchantId: string;
  /** Minor units (cents). */
  amount: number;
  /** ISO 4217. */
  currency: string;
  /** Allowed deviation from `amount`, in parts per million (50_000 = ±5%). Null = exact. */
  amountTolerancePpm: number | null;
  channel: string | null;
  /**
   * Keyed fingerprint of the card number ("d1:" + hex HMAC), for lookups.
   * The card number itself is never stored: it is recomputed from the
   * envelope's details and the HMAC secret when needed, so a copy of the
   * database contains no usable card numbers.
   */
  presentationPanDigest: string;
  createdAt: Date;
  expiresAt: Date;
  usedAt: Date | null;
  expiredAt: Date | null;
  decision: PayEnvelopeDecision | null;
  declineReason: PayEnvelopeDeclineReason | null;
  auditRef: string | null;
  idempotencyKey: string | null;
  receiptJws: string | null;
  metadata: Record<string, unknown> | null;
  /**
   * Whether a test or live API key created it. Only keys of the same
   * environment can authorize it, and test card numbers use a separate
   * prefix. Optional for stores that predate 0.11; null = unknown.
   */
  environment?: PayEnvelopeEnvironment | null;
  /**
   * The merchant's own order reference, when the envelope is bound to one
   * order. The merchant must present the same reference to charge it, so a
   * number skimmed from the checkout page and raced at the same merchant for
   * a different order is declined. Optional for stores that predate 0.17.
   */
  orderRef?: string | null;
}

export type PayEnvelopeEnvironment = "test" | "live";

export type NewPayEnvelope<UserId = string, KeyId = string> = Omit<
  PayEnvelopeRecord<UserId, KeyId>,
  "usedAt" | "expiredAt" | "decision" | "declineReason" | "auditRef"
>;

export interface CreatePayEnvelopeInput {
  merchantId: string;
  amount: number;
  currency: string;
  ttlSeconds?: number;
  /** Fraction, e.g. 0.05 = ±5%. */
  amountTolerance?: number;
  channel?: string;
  idempotencyKey?: string;
  metadata?: Record<string, unknown>;
  /** Bind the card number to this one order (1-128 printable characters). */
  orderRef?: string;
}

export interface CreatePayEnvelopeOutput {
  envelopeId: string;
  expiresAt: string;
  presentation: { pan: string };
  receiptJws: string;
}

export interface TransactionContext {
  merchantId: string;
  amount: number;
  currency: string;
  channel?: string;
  /** The order being charged. Required when the envelope is bound to an order. */
  orderRef?: string;
}

export interface ResolvePayEnvelopeInput {
  presentation: { pan: string };
  txnContext: TransactionContext;
}

export interface ResolvePayEnvelopeOutput {
  decision: PayEnvelopeDecision;
  reasonCode?: PayEnvelopeDeclineReason;
  auditRef: string;
}

export type PayEnvelopeEventType = "created" | "resolved" | "declined" | "expired";

export interface PayEnvelopeEvent<UserId = string, KeyId = string> {
  envelopeId: string;
  userId: UserId;
  payKeyId: KeyId;
  eventType: PayEnvelopeEventType;
  eventData: Record<string, unknown>;
  merchantId: string | null;
  amount: number | null;
  currency: string | null;
}
