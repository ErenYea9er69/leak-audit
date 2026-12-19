import { closeSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { BudgetExceededError } from "./errors.js";

/**
 * The request budget and the rate cap live here, not in the guard instance, so that a second guard,
 * a second process or a restart cannot start a fresh allowance.
 * reserve() is synchronous and atomic: it consumes one request and hands back the earliest time it may be sent.
 */
export interface Reservation {
  requestId: number;
  slotAt: number;
}

export interface BudgetStore {
  reserve(nowMs: number): Reservation;
  used(): number;
}

interface Limits {
  max: number;
  intervalMs: number;
}

function exceeded(max: number): BudgetExceededError {
  return new BudgetExceededError(`request budget of ${max} is used up`, { max_requests: max });
}

export function memoryBudget({ max, intervalMs }: Limits): BudgetStore {
  let sent = 0;
  let nextSlotAt = 0;
  return {
    reserve(nowMs) {
      if (sent >= max) throw exceeded(max);
      const slotAt = Math.max(nowMs, nextSlotAt);
      nextSlotAt = slotAt + intervalMs;
      sent += 1;
      return { requestId: sent, slotAt };
    },
    used: () => sent,
  };
}

interface UsageState {
  v: 1;
  engagement: string;
  sent: number;
  next_slot_at: number;
}

const LOCK_WAIT_MS = 5_000;
const LOCK_STALE_MS = 10_000;

function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function withLock<T>(lockPath: string, fn: () => T): T {
  const giveUp = Date.now() + LOCK_WAIT_MS;
  let fd: number;
  for (;;) {
    try {
      fd = openSync(lockPath, "wx");
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") {
        throw new BudgetExceededError(`cannot lock the usage file: ${(e as Error).message}`);
      }
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) unlinkSync(lockPath); // owner crashed
      } catch {
        /* the lock vanished between the two calls; just retry */
      }
      if (Date.now() > giveUp) throw new BudgetExceededError(`usage file is locked: ${lockPath}`);
      pause(10);
    }
  }
  try {
    return fn();
  } finally {
    closeSync(fd);
    try {
      unlinkSync(lockPath);
    } catch {
      /* already gone */
    }
  }
}

function readState(path: string): UsageState | null {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new BudgetExceededError(`cannot read the usage file ${path}: ${(e as Error).message}`);
  }
  try {
    const s = JSON.parse(raw) as Partial<UsageState>;
    if (s.v === 1 && typeof s.engagement === "string" && Number.isInteger(s.sent) && (s.sent as number) >= 0 && typeof s.next_slot_at === "number") {
      return s as UsageState;
    }
  } catch {
    /* falls through */
  }
  // Fail closed. Silently starting from zero would hand out a second budget.
  throw new BudgetExceededError(`usage file ${path} is corrupt; refusing to send. Delete it only if no run is active and you accept a fresh budget.`);
}

/**
 * Cumulative per engagement (authorization + window), shared by every guard and process that uses this file.
 * Editing hosts or limits in the scope keeps the count; a new authorization or window is a new engagement.
 */
export function fileBudget(opts: Limits & { path: string; engagement: string }): BudgetStore {
  const { path, engagement, max, intervalMs } = opts;
  return {
    reserve(nowMs) {
      return withLock(`${path}.lock`, () => {
        const prev = readState(path);
        const state: UsageState =
          prev !== null && prev.engagement === engagement ? prev : { v: 1, engagement, sent: 0, next_slot_at: 0 };
        if (state.sent >= max) throw exceeded(max);
        const slotAt = Math.max(nowMs, state.next_slot_at);
        const next: UsageState = { v: 1, engagement, sent: state.sent + 1, next_slot_at: slotAt + intervalMs };
        const tmp = `${path}.${process.pid}.tmp`;
        try {
          writeFileSync(tmp, JSON.stringify(next));
          renameSync(tmp, path);
        } catch (e) {
          throw new BudgetExceededError(`cannot record usage in ${path}; refusing to send: ${(e as Error).message}`);
        }
        return { requestId: next.sent, slotAt };
      });
    },
    used() {
      const s = readState(path);
      return s !== null && s.engagement === engagement ? s.sent : 0;
    },
  };
}
