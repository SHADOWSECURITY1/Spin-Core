/**
 * Key epochs: the emergency control for "assume something was stolen".
 *
 * An epoch is a counter that only goes up, with the moment it last went up.
 * Advancing it voids, at once, everything issued before:
 *   - SPIN Pay: card numbers created before that moment, and agent mandates
 *     stored before it;
 *   - Envelope for Data: read mandates signed for an earlier epoch.
 * People then approve again on their devices. Nothing has to be found and
 * revoked one by one, and nothing depends on knowing what the thief took.
 *
 * Portable (no node: imports).
 */
export interface EpochState {
  /** 0 until the first advance. */
  epoch: number;
  /** When this epoch began. Things issued before it are void. */
  since: Date;
}

export interface EpochAdvance extends EpochState {
  /** Who advanced it, and why. Kept as the record of the incident. */
  by: string;
  reason: string;
}

export const EPOCH_ZERO: EpochState = Object.freeze({ epoch: 0, since: new Date(0) });

/**
 * Where the epoch is kept. `advance` MUST be atomic and append-only: it
 * succeeds only if `next.epoch` is exactly one more than the current epoch
 * (a unique index on the epoch number does it), and rows are never updated
 * or deleted.
 */
export interface EpochStore {
  current(): Promise<EpochState | null>;
  advance(next: EpochAdvance): Promise<boolean>;
}

export function isEpochState(x: unknown): x is EpochState {
  if (!x || typeof x !== "object") return false;
  const e = x as Record<string, unknown>;
  return Number.isInteger(e.epoch) && (e.epoch as number) >= 0 && e.since instanceof Date && !Number.isNaN(e.since.getTime());
}

/**
 * The epoch in force: the higher of the store's and a floor from
 * configuration. Set the floor (for example from an environment variable)
 * after every advance, so restoring an old copy of the database, or editing
 * the epoch table, can't bring voided approvals back.
 */
export async function effectiveEpoch(store?: EpochStore, floor?: EpochState): Promise<EpochState> {
  let best = floor && isEpochState(floor) ? floor : EPOCH_ZERO;
  const stored = store ? await store.current() : null;
  if (stored && isEpochState(stored) && stored.epoch > best.epoch) best = stored;
  return best;
}

/** Advance by one. Returns the new epoch, or null if someone else advanced first. */
export async function advanceEpoch(store: EpochStore, current: EpochState, by: string, reason: string, at: Date): Promise<EpochState | null> {
  if (!by || !reason) throw new RangeError("advancing the epoch needs who and why");
  const next = { epoch: current.epoch + 1, since: at, by, reason };
  return (await store.advance(next)) ? { epoch: next.epoch, since: next.since } : null;
}

/** Read a floor from configuration: "3@2026-12-21T10:00:00Z". Null if unset; throws if malformed, so a typo can't silently lower it. */
export function parseEpochFloor(value: string | undefined | null): EpochState | null {
  if (!value) return null;
  const m = /^(\d{1,9})@(.+)$/.exec(value.trim());
  const since = m ? new Date(m[2]!) : null;
  if (!m || !since || Number.isNaN(since.getTime())) throw new RangeError('epoch floor must look like "3@2026-12-21T10:00:00Z"');
  return { epoch: Number(m[1]), since };
}

export function formatEpochFloor(e: EpochState): string {
  return `${e.epoch}@${e.since.toISOString()}`;
}

/** In-memory EpochStore for tests and demos. */
export class MemoryEpochStore implements EpochStore {
  readonly history: EpochAdvance[] = [];
  async current() {
    const last = this.history[this.history.length - 1];
    return last ? { epoch: last.epoch, since: last.since } : null;
  }
  async advance(next: EpochAdvance) {
    const now = this.history[this.history.length - 1]?.epoch ?? 0;
    if (next.epoch !== now + 1) return false;
    this.history.push(next);
    return true;
  }
}
