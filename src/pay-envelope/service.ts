import { randomBytes } from "node:crypto";
import { isValidLuhn, projectPan } from "./luhn.js";
import { planResolution } from "./evaluate.js";
import { isOrderRef } from "./intent-format.js";
import { signReceipt } from "./receipt.js";
import {
  assertValidSecrets,
  resolvePayEnvelopeSecrets,
  type PayEnvelopeSecrets,
} from "./secrets.js";
import type { PayEnvelopeStore } from "./store.js";
import { softwarePanKeyring, type PanKeyring } from "./keyring.js";
import { DEFAULT_CRYPTO_POLICY, assertValidPolicy, type CryptoPolicy } from "../policy.js";
import { advanceEpoch, effectiveEpoch, type EpochState, type EpochStore } from "../epoch.js";
import {
  PayEnvelopeIntentError,
  isWellFormedIntent,
  verifySignedIntent,
  verifySignedMandate,
  checkPurchaseAgainstMandate,
  type MandateStore,
  type PayerKeyStore,
  type SignedIntent,
  type WebAuthnPolicy,
} from "./intent.js";
import type {
  CreatePayEnvelopeInput,
  CreatePayEnvelopeOutput,
  PayEnvelopeEnvironment,
  PayEnvelopeEventType,
  PayEnvelopeRecord,
  ResolvePayEnvelopeInput,
  ResolvePayEnvelopeOutput,
} from "./types.js";

export const DEFAULT_TTL_SECONDS = 90;
export const MIN_TTL_SECONDS = 10;
export const MAX_TTL_SECONDS = 3600;
/** Visa test BIN. Replace with an issuer-owned range in production. */
export const DEFAULT_BIN = "411111";
/**
 * Card numbers made by test keys start with this instead, so a test number
 * can never be routed as a real card: no card network assigns prefixes
 * starting with 9 to payment cards (ISO/IEC 7812 "national use").
 */
export const DEFAULT_TEST_BIN = "999999";
const MAX_PAN_ATTEMPTS = 5;
/** Prefix of a stored card-number fingerprint (versioned). */
export const PAN_DIGEST_PREFIX = "d1:";

export class PayEnvelopeIdempotencyConflictError extends Error {
  constructor() {
    super("Idempotency key was already used with different envelope parameters");
    this.name = "PayEnvelopeIdempotencyConflictError";
  }
}

export interface PayEnvelopeServiceOptions<UserId, KeyId> {
  store: PayEnvelopeStore<UserId, KeyId>;
  /** Defaults to resolvePayEnvelopeSecrets(process.env), which fails closed. */
  secrets?: PayEnvelopeSecrets;
  /**
   * Where the card-number keys live. Defaults to softwarePanKeyring(secrets.hmac).
   * In production pass a remotePanKeyring (KMS/HSM); the HMAC secret is then
   * not needed. See keyring.ts.
   */
  keyring?: PanKeyring;
  /**
   * Enrolled customer keys and spent approval nonces. Required to accept
   * customer-signed intents (docs/design/customer-signed-intent.md).
   */
  payerKeys?: PayerKeyStore;
  /** Where passkey (webauthn-es256) approvals may come from. */
  webauthn?: WebAuthnPolicy;
  /**
   * Standing rules for AI agents. Required to accept purchases signed by an
   * agent key (docs/design/agent-mandates.md); without it they are refused.
   */
  mandates?: MandateStore;
  /**
   * Most all AI-agent purchases through one integrator (one API key owner)
   * may total over any rolling 24 hours, per currency, in minor units,
   * across every customer's mandate. If the integrator's agent platform is
   * hacked, every mandate can be spent at once; this caps that. Reserved
   * atomically through the mandate store. Unset: no cap.
   */
  agentDailyCapPerIntegrator?: number;
  /**
   * The verified name of a payee merchant, or null if unknown. When it gives a
   * name, a Secure Payment Confirmation approval must have shown exactly that
   * payee (the browser draws it, so a compromised page can't fake it).
   */
  payeeName?: (merchantId: string) => Promise<string | null> | string | null;
  /**
   * Which signature schemes are accepted from customer and agent devices
   * (see ../policy.ts). Default DEFAULT_CRYPTO_POLICY. To retire a scheme,
   * pass `retire(...)` of it: approvals and mandates signed with it are refused.
   */
  policy?: CryptoPolicy;
  /** Where the key epoch is kept (see ../epoch.ts). Without it the epoch is the floor (or 0) and can't be advanced. */
  epochs?: EpochStore;
  /** The lowest epoch to honor, from configuration, so a restored or edited database can't bring voided card numbers and mandates back. */
  epochFloor?: EpochState;
  bin6?: string;
  /** Prefix for card numbers made by test keys (default DEFAULT_TEST_BIN). */
  testBin6?: string;
  defaultTtlSeconds?: number;
  /** Injectable clock for tests. */
  now?: () => Date;
  /** Called when an audit event fails to record. Defaults to console.error. */
  onEventError?: (err: unknown) => void;
}

export interface EnvelopeOwner<UserId, KeyId> {
  userId: UserId;
  payKeyId: KeyId;
  /** The creating key's environment. Test and live envelopes never authorize across environments. */
  environment?: PayEnvelopeEnvironment | null;
}

const newEnvelopeId = () => `env_${randomBytes(12).toString("base64url")}`;
const newAuditRef = () => `aud_${randomBytes(8).toString("base64url")}`;

export class PayEnvelopeService<UserId = string, KeyId = string> {
  private readonly store: PayEnvelopeStore<UserId, KeyId>;
  private readonly secrets: PayEnvelopeSecrets;
  private readonly keyring: PanKeyring;
  private readonly payerKeys: PayerKeyStore | undefined;
  private readonly webauthn: WebAuthnPolicy | undefined;
  private readonly mandates: MandateStore | undefined;
  private readonly agentCap: number | undefined;
  private readonly payeeName: PayEnvelopeServiceOptions<UserId, KeyId>["payeeName"];
  private readonly policy: CryptoPolicy;
  private readonly epochs: EpochStore | undefined;
  private readonly epochFloor: EpochState | undefined;
  private readonly bin6: string;
  private readonly testBin6: string;
  private readonly defaultTtlSeconds: number;
  private readonly now: () => Date;
  private readonly onEventError: (err: unknown) => void;

  constructor(opts: PayEnvelopeServiceOptions<UserId, KeyId>) {
    this.store = opts.store;
    const requireHmac = !opts.keyring;
    this.secrets = opts.secrets
      ? assertValidSecrets(opts.secrets, { requireHmac })
      : resolvePayEnvelopeSecrets(process.env, { requireHmac });
    this.keyring = opts.keyring ?? softwarePanKeyring(this.secrets.hmac);
    this.payerKeys = opts.payerKeys;
    this.webauthn = opts.webauthn;
    this.mandates = opts.mandates;
    this.payeeName = opts.payeeName;
    this.policy = assertValidPolicy(opts.policy ?? DEFAULT_CRYPTO_POLICY);
    this.epochs = opts.epochs;
    this.epochFloor = opts.epochFloor;
    this.bin6 = opts.bin6 ?? DEFAULT_BIN;
    if (!/^\d{6}$/.test(this.bin6)) throw new Error("bin6 must be 6 digits");
    this.testBin6 = opts.testBin6 ?? DEFAULT_TEST_BIN;
    if (!/^\d{6}$/.test(this.testBin6) || this.testBin6 === this.bin6) throw new Error("testBin6 must be 6 digits, different from bin6");
    this.defaultTtlSeconds = opts.defaultTtlSeconds ?? DEFAULT_TTL_SECONDS;
    this.agentCap = opts.agentDailyCapPerIntegrator;
    if (this.agentCap !== undefined && (!Number.isInteger(this.agentCap) || this.agentCap <= 0)) {
      throw new RangeError("agentDailyCapPerIntegrator must be a positive integer (minor units)");
    }
    this.now = opts.now ?? (() => new Date());
    this.onEventError =
      opts.onEventError ?? ((err) => console.error("[pay-envelope] event error:", err));
  }

  /** The policy in force, for logs and for clients deciding what kind of key to enroll. */
  get cryptoPolicy(): CryptoPolicy {
    return this.policy;
  }

  /** The key epoch in force. */
  currentEpoch(): Promise<EpochState> {
    return effectiveEpoch(this.epochs, this.epochFloor);
  }

  /**
   * Emergency control: void, at once, every card number created before now
   * and every agent mandate stored before now. Use it when keys or the
   * server may be compromised and you can't say what was taken. Customers
   * approve again on their devices. Afterwards, set `epochFloor` in
   * configuration to the returned value.
   */
  async advanceEpoch(by: string, reason: string): Promise<EpochState> {
    if (!this.epochs) throw new Error("No epoch store is configured");
    const next = await advanceEpoch(this.epochs, await this.currentEpoch(), by, reason, this.now());
    if (!next) throw new Error("The epoch was advanced by someone else at the same time; check the current epoch");
    return next;
  }

  /**
   * Create a single-use credential.
   *
   * With `signedIntent`, it is created only if the customer signed exactly
   * this payee, amount, currency and channel on an enrolled device, the
   * approval is unexpired and unused, and no amount tolerance is asked for.
   * With `requireCustomerSignature` and no `signedIntent`, nothing is created.
   * Rejections throw PayEnvelopeIntentError with a code.
   */
  async create(
    input: CreatePayEnvelopeInput,
    owner: EnvelopeOwner<UserId, KeyId>,
    opts: { signedIntent?: SignedIntent; requireCustomerSignature?: boolean } = {},
  ): Promise<CreatePayEnvelopeOutput> {
    if (!Number.isInteger(input.amount) || input.amount <= 0) {
      throw new RangeError("amount must be a positive integer (minor units)");
    }
    if (input.orderRef !== undefined && !isOrderRef(input.orderRef)) {
      throw new RangeError("orderRef must be 1-128 printable characters");
    }
    const tolerancePpm =
      input.amountTolerance === undefined || input.amountTolerance === 0
        ? null
        : Math.round(input.amountTolerance * 1_000_000);
    if (tolerancePpm !== null && (tolerancePpm < 0 || tolerancePpm > 1_000_000)) {
      throw new RangeError("amountTolerance must be between 0 and 1");
    }

    if (input.idempotencyKey) {
      const existing = await this.store.findByIdempotencyKey(owner.payKeyId, input.idempotencyKey);
      if (existing) {
        const same =
          existing.merchantId === input.merchantId &&
          existing.amount === input.amount &&
          existing.currency === input.currency &&
          existing.channel === (input.channel ?? null) &&
          existing.amountTolerancePpm === tolerancePpm &&
          (existing.orderRef ?? null) === (input.orderRef ?? null) &&
          (existing.environment ?? null) === (owner.environment ?? null);
        if (!same) throw new PayEnvelopeIdempotencyConflictError();
        return await this.toCreateOutput(existing);
      }
    }

    const createdAt = this.now();
    const ttl = Math.min(
      MAX_TTL_SECONDS,
      Math.max(MIN_TTL_SECONDS, input.ttlSeconds ?? this.defaultTtlSeconds),
    );
    let expiresAt = new Date(createdAt.getTime() + ttl * 1000);

    const si = opts.signedIntent;
    if (!si && opts.requireCustomerSignature) {
      throw new PayEnvelopeIntentError("intent_required", "This API key requires a customer-signed intent.");
    }
    let mandateReservation: string | null = null;
    let integratorReservation: string | null = null;
    if (si) {
      ({ until: expiresAt, mandateReservation } = await this.checkSignedIntent(si, input, tolerancePpm, createdAt, expiresAt));
    }
    try {
      // An agent purchase also counts against the integrator's cap for all its customers' agents.
      if (mandateReservation && this.agentCap !== undefined) {
        integratorReservation = await this.mandates!.reserveMandateSpend(
          `spin-agents:${String(owner.userId)}:${input.currency}`,
          input.amount,
          new Date(createdAt.getTime() - 86_400_000),
          this.agentCap,
        );
        if (!integratorReservation) {
          throw new PayEnvelopeIntentError("integrator_agent_limit", "AI-agent purchases through this account have reached their 24-hour cap.");
        }
      }
      return await this.issue(input, owner, tolerancePpm, createdAt, expiresAt, si);
    } catch (err) {
      // Nothing was issued: give the 24-hour allowances back.
      if (mandateReservation) await this.mandates!.releaseMandateSpend(mandateReservation).catch(() => {});
      if (integratorReservation) await this.mandates!.releaseMandateSpend(integratorReservation).catch(() => {});
      throw err;
    }
  }

  private async issue(
    input: CreatePayEnvelopeInput,
    owner: EnvelopeOwner<UserId, KeyId>,
    tolerancePpm: number | null,
    createdAt: Date,
    expiresAt: Date,
    si: SignedIntent | undefined,
  ): Promise<CreatePayEnvelopeOutput> {

    // The presentation PAN is derived from the envelope's context via HMAC,
    // so it can't be predicted without the secret. 9 digits of body means
    // collisions are possible; resolve looks envelopes up by PAN, so a PAN
    // already in use (even by a spent envelope) is never reissued.
    let envelopeId = "";
    let pan = "";
    let panDigest = "";
    for (let attempt = 0; ; attempt++) {
      if (attempt === MAX_PAN_ATTEMPTS) throw new Error("Could not allocate a unique presentation PAN");
      envelopeId = newEnvelopeId();
      pan = await this.derivePan({
        id: envelopeId,
        createdAt,
        merchantId: input.merchantId,
        currency: input.currency,
        amount: input.amount,
        channel: input.channel ?? null,
        environment: owner.environment ?? null,
      });
      panDigest = await this.panDigest(pan);
      if (!(await this.store.findByPanDigest(panDigest))) break;
    }

    const receiptJws = signReceipt(
      this.secrets.jws,
      {
        envelopeId,
        action: "CREATE",
        merchantId: input.merchantId,
        amount: input.amount,
        currency: input.currency,
        expiresAt: expiresAt.toISOString(),
        ...(input.orderRef !== undefined ? { orderRef: input.orderRef } : {}),
        // The customer's own signed approval: verifiable with their public key,
        // without trusting SPIN. Dispute evidence.
        ...(si ? { customerApproval: si } : {}),
      },
      { now: createdAt },
    );

    await this.store.insert({
      id: envelopeId,
      userId: owner.userId,
      payKeyId: owner.payKeyId,
      merchantId: input.merchantId,
      amount: input.amount,
      currency: input.currency,
      amountTolerancePpm: tolerancePpm,
      channel: input.channel ?? null,
      presentationPanDigest: panDigest, // never the card number itself
      createdAt,
      expiresAt,
      idempotencyKey: input.idempotencyKey ?? null,
      receiptJws,
      metadata: input.metadata ?? null,
      environment: owner.environment ?? null,
      orderRef: input.orderRef ?? null,
    });

    this.emit(envelopeId, owner, "created", {
      merchantId: input.merchantId,
      amount: input.amount,
      currency: input.currency,
    });

    return { envelopeId, expiresAt: expiresAt.toISOString(), presentation: { pan }, receiptJws };
  }

  /**
   * The authorization step: approve this card number for this transaction?
   *
   * `callerMerchantId` is who is actually asking, as established by the app
   * (the merchant that owns the authenticated API key, or later the card
   * network's verified merchant id). When given, it replaces whatever merchant
   * the request claims, so a caller can only ever authorize as itself: a
   * fraudster who knows a stolen number and its merchant can't pose as that
   * merchant. Apps that let callers resolve must pass it; without it the
   * claimed merchant is trusted (only for callers that are the network).
   */
  async resolve(
    input: ResolvePayEnvelopeInput,
    opts: { callerMerchantId?: string; callerEnvironment?: PayEnvelopeEnvironment } = {},
  ): Promise<ResolvePayEnvelopeOutput> {
    const auditRef = newAuditRef();
    const now = this.now();
    const pan = input.presentation.pan;
    const txnContext =
      opts.callerMerchantId === undefined ? input.txnContext : { ...input.txnContext, merchantId: opts.callerMerchantId };

    if (!/^\d{16}$/.test(pan)) return { decision: "DECLINE", reasonCode: "INVALID_PRESENTATION", auditRef };

    const envelope = await this.store.findByPanDigest(await this.panDigest(pan));
    if (!envelope) return { decision: "DECLINE", reasonCode: "UNKNOWN_PRESENTATION", auditRef };
    // A test key never authorizes a live card number, nor a live key a test
    // one (made without a customer approval): to the other environment it
    // doesn't exist.
    if (opts.callerEnvironment && envelope.environment && envelope.environment !== opts.callerEnvironment) {
      return { decision: "DECLINE", reasonCode: "UNKNOWN_PRESENTATION", auditRef };
    }

    // Created before the key epoch was advanced: void, whoever presents it.
    const epoch = await this.currentEpoch();
    if (envelope.createdAt.getTime() < epoch.since.getTime()) {
      if (await this.store.markExpired(envelope.id, now)) {
        this.emit(envelope.id, envelope, "expired", { reason: "EPOCH_ADVANCED", epoch: epoch.epoch });
      }
      return { decision: "DECLINE", reasonCode: "REVOKED", auditRef };
    }

    const plan = planResolution(envelope, txnContext, now);
    if (plan.action === "decline") {
      if (plan.write === "expire") {
        if (await this.store.markExpired(envelope.id, now)) {
          this.emit(envelope.id, envelope, "expired", { reason: "TTL_EXCEEDED" });
        }
      } else if (plan.write === "decline") {
        await this.store.markDeclined(envelope.id, plan.reason, auditRef);
        this.emit(envelope.id, envelope, "declined", { reason: plan.reason, auditRef, burned: true });
      } else if (plan.write === "flag") {
        // Reported to the envelope's owner, who can expire it if they choose.
        this.emit(envelope.id, envelope, "declined", {
          reason: plan.reason,
          auditRef,
          burned: false,
          wrongMerchant: txnContext.merchantId,
        });
      }
      return { decision: "DECLINE", reasonCode: plan.reason, auditRef };
    }

    // The checks above read a snapshot that concurrent requests may share.
    // Only the store's atomic claim decides who wins; everyone else is a replay.
    if (!(await this.store.claim(envelope.id, now, auditRef))) {
      return { decision: "DECLINE", reasonCode: "REPLAY", auditRef };
    }
    this.emit(envelope.id, envelope, "resolved", {
      decision: "APPROVE",
      amount: txnContext.amount,
      auditRef,
    });
    return { decision: "APPROVE", auditRef };
  }

  /**
   * Manually expire an envelope. Pass `owner.payKeyId` to restrict this to the
   * API key that created it; other keys get "Envelope not found".
   */
  async expire(
    envelopeId: string,
    owner?: Pick<EnvelopeOwner<UserId, KeyId>, "payKeyId">,
  ): Promise<{ success: boolean; error?: string }> {
    const envelope = await this.store.findById(envelopeId);
    if (!envelope || (owner && envelope.payKeyId !== owner.payKeyId)) {
      return { success: false, error: "Envelope not found" };
    }
    if (envelope.expiredAt) return { success: false, error: "Already expired" };
    if (envelope.usedAt) return { success: false, error: "Already used" };
    if (!(await this.store.markExpired(envelope.id, this.now()))) {
      // Lost a race with an APPROVE or another expire.
      const latest = await this.store.findById(envelope.id);
      return { success: false, error: latest?.usedAt ? "Already used" : "Already expired" };
    }
    this.emit(envelope.id, envelope, "expired", { reason: "MANUAL" });
    return { success: true };
  }

  /** Pass `owner.payKeyId` to hide other keys' envelopes. */
  async getStatus(
    envelopeId: string,
    owner?: Pick<EnvelopeOwner<UserId, KeyId>, "payKeyId">,
  ): Promise<PayEnvelopeRecord<UserId, KeyId> | null> {
    const envelope = await this.store.findById(envelopeId);
    if (!envelope || (owner && envelope.payKeyId !== owner.payKeyId)) return null;
    return envelope;
  }

  /**
   * Verify a customer-signed intent against this create request. Returns the
   * expiry to use (never later than the approval). The nonce is spent last,
   * so a rejected request doesn't use up the customer's approval.
   */
  private async checkSignedIntent(
    si: SignedIntent,
    input: CreatePayEnvelopeInput,
    tolerancePpm: number | null,
    now: Date,
    expiresAt: Date,
  ): Promise<{ until: Date; mandateReservation: string | null }> {
    if (!this.payerKeys) {
      throw new PayEnvelopeIntentError("intent_invalid", "Customer-signed intents are not enabled on this server.");
    }
    if (!isWellFormedIntent(si.intent) || typeof si.keyId !== "string" || typeof si.signature !== "string") {
      throw new PayEnvelopeIntentError("intent_invalid", "Malformed signed intent.");
    }
    const intent = si.intent;
    const key = await this.payerKeys.findKey(intent.payerId, si.keyId);
    const payeeName = (await this.payeeName?.(intent.merchantId)) ?? undefined;
    if (key && !key.revokedAt && !this.policy.signatures.includes(key.scheme)) {
      throw new PayEnvelopeIntentError("algorithm_retired", "This device's kind of key is no longer accepted. Enroll the device again.");
    }
    if (!key || key.revokedAt || !verifySignedIntent(si, key, this.webauthn, { payeeName })) {
      throw new PayEnvelopeIntentError("intent_invalid", "The customer's signature is not valid for an enrolled device.");
    }
    if (
      intent.merchantId !== input.merchantId ||
      intent.amount !== input.amount ||
      intent.currency !== input.currency ||
      intent.channel !== (input.channel ?? null) ||
      (intent.orderRef ?? null) !== (input.orderRef ?? null) ||
      tolerancePpm !== null
    ) {
      throw new PayEnvelopeIntentError(
        "intent_mismatch",
        "The request doesn't match what the customer approved (payee, exact amount, currency, channel; no tolerance).",
      );
    }
    const approvedUntil = Date.parse(intent.expiresAt);
    if (approvedUntil - now.getTime() < MIN_TTL_SECONDS * 1000) {
      throw new PayEnvelopeIntentError("intent_expired", "The customer's approval has expired.");
    }
    if (approvedUntil - now.getTime() > MAX_TTL_SECONDS * 1000) {
      throw new PayEnvelopeIntentError("intent_invalid", "A customer approval may last at most an hour.");
    }
    const until = new Date(Math.min(expiresAt.getTime(), approvedUntil));
    // An AI agent's key signs only under a person's mandate, and the mandate's
    // 24-hour allowance is reserved before the approval is spent.
    const mandateReservation = await this.checkMandate(si, key.role === "agent", now);
    if (!(await this.payerKeys.useNonce(intent.payerId, intent.nonce, new Date(approvedUntil)))) {
      if (mandateReservation) await this.mandates!.releaseMandateSpend(mandateReservation).catch(() => {});
      throw new PayEnvelopeIntentError("intent_replayed", "This approval was already used.");
    }
    return { until, mandateReservation };
  }

  /**
   * For a purchase signed by an agent key: the mandate it names must exist,
   * be unrevoked and unexpired, name this agent, still be signed by an active
   * device of the same person, and allow this merchant, amount, currency and
   * channel; then the amount is reserved against its 24-hour cap. A person's
   * own device signs without a mandate, and may not name one.
   */
  private async checkMandate(si: SignedIntent, isAgent: boolean, now: Date): Promise<string | null> {
    const intent = si.intent;
    if (!isAgent) {
      if (intent.mandateId !== undefined) {
        throw new PayEnvelopeIntentError("intent_invalid", "Only an agent key signs under a mandate.");
      }
      return null;
    }
    if (intent.mandateId === undefined) {
      throw new PayEnvelopeIntentError("mandate_required", "An agent's purchase must name the mandate it is made under.");
    }
    const invalid = new PayEnvelopeIntentError("mandate_invalid", "The mandate is unknown, revoked, expired or not for this agent.");
    if (!this.mandates) throw invalid;
    const stored = await this.mandates.findMandate(intent.payerId, intent.mandateId);
    if (!stored || stored.revokedAt || stored.signed.mandate.agentKeyId !== si.keyId) throw invalid;
    // The person who signed it must still have that device: revoking the
    // device revokes what it granted.
    const signer = await this.payerKeys!.findKey(intent.payerId, stored.signed.keyId);
    if (!signer || signer.revokedAt || !verifySignedMandate(stored.signed, signer, this.webauthn)) throw invalid;
    if (!this.policy.signatures.includes(signer.scheme)) {
      throw new PayEnvelopeIntentError("algorithm_retired", "The mandate was signed with a kind of key that is no longer accepted. Approve it again.");
    }
    // Stored before the key epoch was advanced: void until the customer approves again.
    const epoch = await this.currentEpoch();
    if (epoch.epoch > 0 && (!stored.storedAt || stored.storedAt.getTime() < epoch.since.getTime())) throw invalid;
    const violation = checkPurchaseAgainstMandate(intent, stored.signed.mandate, now);
    if (violation === "mandate_expired") throw invalid;
    if (violation) {
      throw new PayEnvelopeIntentError("mandate_mismatch", "The purchase is outside the mandate (merchant, amount, currency or channel).");
    }
    const m = stored.signed.mandate;
    const reservation = await this.mandates.reserveMandateSpend(m.nonce, intent.amount, new Date(now.getTime() - 86_400_000), m.maxPerDay);
    if (!reservation) {
      throw new PayEnvelopeIntentError("mandate_limit", "The purchase would exceed the mandate's 24-hour cap.");
    }
    return reservation;
  }

  /**
   * The card number for an envelope: an HMAC of its id, creation time and
   * context, projected into a Luhn-valid PAN under this service's BIN.
   * Deterministic, so it is recomputed when needed instead of stored.
   */
  private async derivePan(
    e: Pick<PayEnvelopeRecord<unknown, unknown>, "id" | "createdAt" | "merchantId" | "currency" | "amount" | "channel" | "environment">,
  ): Promise<string> {
    const message = [e.id, e.createdAt.getTime(), e.merchantId, e.currency, e.amount, e.channel ?? ""].join("|");
    const digest = Buffer.from(await this.keyring.mac("pan-derive", Buffer.from(message, "utf8"))).toString("hex");
    const body9 = digest.replace(/[a-f]/g, (c) => String(parseInt(c, 16) % 10)).slice(0, 9);
    const pan = projectPan(e.environment === "test" ? this.testBin6 : this.bin6, body9);
    if (!isValidLuhn(pan)) throw new Error("PAN projection failed Luhn validation");
    return pan;
  }

  /** What the store keeps instead of the card number. Useless without the keyring. */
  private async panDigest(pan: string): Promise<string> {
    const mac = await this.keyring.mac("pan-fingerprint", Buffer.from(pan, "utf8"));
    return PAN_DIGEST_PREFIX + Buffer.from(mac).toString("hex");
  }

  /** For health checks and startup logs: where the card-number keys live. */
  get keyringDescription(): string {
    return this.keyring.description;
  }

  private async toCreateOutput(e: PayEnvelopeRecord<UserId, KeyId>): Promise<CreatePayEnvelopeOutput> {
    return {
      envelopeId: e.id,
      expiresAt: e.expiresAt.toISOString(),
      presentation: { pan: await this.derivePan(e) },
      receiptJws: e.receiptJws ?? "",
    };
  }

  private emit(
    envelopeId: string,
    owner: EnvelopeOwner<UserId, KeyId>,
    eventType: PayEnvelopeEventType,
    eventData: Record<string, unknown>,
  ): void {
    if (!this.store.recordEvent) return;
    this.store
      .recordEvent({
        envelopeId,
        userId: owner.userId,
        payKeyId: owner.payKeyId,
        eventType,
        eventData,
        merchantId: typeof eventData.merchantId === "string" ? eventData.merchantId : null,
        amount: typeof eventData.amount === "number" ? eventData.amount : null,
        currency: typeof eventData.currency === "string" ? eventData.currency : null,
      })
      .catch(this.onEventError);
  }
}
