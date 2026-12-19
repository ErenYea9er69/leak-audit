import { closeSync, openSync, readFileSync, statSync, unlinkSync, writeSync } from "node:fs";

// One writer at a time for the evidence ledger, across processes. Same idea as the budget lock in budget.ts, with one
// difference: the holder writes its process id, so a lock left behind by a killed process is cleared at once instead of
// after a timeout. Assumes a local disk, like the budget lock.

const LOCK_WAIT_MS = 5_000;
// A lock whose owner is known is broken only if that process is gone, or after 10 minutes (a recording takes
// milliseconds; the age is for a reused pid). A lock with no readable owner is broken after 60 seconds.
const LOCK_STALE_UNKNOWN_MS = 60_000;
const LOCK_STALE_ALIVE_MS = 10 * 60_000;

function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function holderPid(lockPath: string): number | null {
  try {
    const n = Number.parseInt(readFileSync(lockPath, "utf8").trim(), 10);
    return Number.isInteger(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code !== "ESRCH"; // EPERM means it exists and belongs to someone else
  }
}

export function withFileLock<T>(lockPath: string, fail: (message: string) => Error, fn: () => T): T {
  const mine = String(process.pid);
  const giveUp = Date.now() + LOCK_WAIT_MS;
  let fd: number;
  for (;;) {
    try {
      fd = openSync(lockPath, "wx", 0o600);
      try {
        writeSync(fd, mine);
      } catch (e) {
        closeSync(fd);
        unlinkSync(lockPath); // never leave a lock with no owner written into it
        throw e;
      }
      break;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code !== "EEXIST") throw fail(`cannot take the ledger lock: ${code ?? (e as Error).name}`);
      try {
        const pid = holderPid(lockPath);
        const age = Date.now() - statSync(lockPath).mtimeMs;
        // An empty lock file is an owner that has not written its pid yet; only age can make that stale.
        const dead = pid === null ? age > LOCK_STALE_UNKNOWN_MS : (pid !== process.pid && !alive(pid)) || age > LOCK_STALE_ALIVE_MS;
        if (dead && holderPid(lockPath) === pid) unlinkSync(lockPath);
      } catch {
        /* the lock vanished between the calls; retry */
      }
      if (Date.now() > giveUp) throw fail(`ledger is locked: ${lockPath}`);
      pause(10);
    }
  }
  try {
    return fn();
  } finally {
    closeSync(fd);
    try {
      // Only remove it if it is still ours. If it was broken as stale and retaken, it belongs to someone else now.
      if (holderPid(lockPath) === process.pid) unlinkSync(lockPath);
    } catch {
      /* already gone */
    }
  }
}
