import { closeSync, openSync, readFileSync, statSync, unlinkSync, writeSync } from "node:fs";

// One writer at a time, across processes, for the evidence ledger and for the request budget. The holder writes its
// process id, so a lock left behind by a killed process is cleared at once instead of after a timeout. Assumes a local disk.
//
// Breaking a stale lock is the dangerous step: two waiters can both decide it is stale, and the slower one can then
// unlink a lock that a third process has just taken. Breaking therefore goes through a second lock, `<lock>.break`,
// taken with the same exclusive-create. Only the holder of that one may remove a stale lock, and it re-reads the lock
// after taking it, so a waiter that arrives late sees the fresh lock and leaves it alone. What is left is a breaker that
// itself died and whose own marker is being cleared at the very same moment by two more waiters. No file-based lock on a
// local disk can remove that last case (it needs OS-level locking, which Node does not expose), and its effect here is a
// request count one too low or a ledger write that waits and fails, never a corrupted chain: the ledger re-verifies on every write.

const LOCK_WAIT_MS = 5_000;
// A lock whose owner is known is broken only if that process is gone, or after 10 minutes (a critical section takes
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

/** True if the lock file at this path has an owner that is gone, or has sat for longer than a critical section could take. */
function isStale(path: string): boolean {
  const pid = holderPid(path);
  const age = Date.now() - statSync(path).mtimeMs; // throws ENOENT if the lock just vanished
  // An empty lock file is an owner that has not written its pid yet; only age can make that stale.
  return pid === null ? age > LOCK_STALE_UNKNOWN_MS : (pid !== process.pid && !alive(pid)) || age > LOCK_STALE_ALIVE_MS;
}

function ownMarker(path: string): number | null {
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch {
    return null;
  }
  try {
    writeSync(fd, String(process.pid));
  } catch {
    /* an empty marker only ages out; it still excludes other breakers */
  }
  return fd;
}

function breakIfStale(lockPath: string): void {
  const breaker = `${lockPath}.break`;
  const fd = ownMarker(breaker);
  if (fd === null) {
    // Someone else is breaking, or died while breaking. Clear a dead breaker's marker; the next round retries.
    try {
      if (isStale(breaker)) unlinkSync(breaker);
    } catch {
      /* gone already */
    }
    return;
  }
  try {
    if (isStale(lockPath)) unlinkSync(lockPath); // judged again under the breaker lock, not on the earlier look
  } catch {
    /* the lock vanished or was released normally */
  } finally {
    closeSync(fd);
    try {
      if (holderPid(breaker) === process.pid) unlinkSync(breaker);
    } catch {
      /* already gone */
    }
  }
}

/** `what` names the thing being locked in error messages ("ledger", "usage file"). */
export function withFileLock<T>(lockPath: string, fail: (message: string) => Error, fn: () => T, what = "lock"): T {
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
      if (code !== "EEXIST") throw fail(`cannot take the ${what} lock: ${code ?? (e as Error).name}`);
      breakIfStale(lockPath);
      if (Date.now() > giveUp) throw fail(`${what} is locked: ${lockPath}`);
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
