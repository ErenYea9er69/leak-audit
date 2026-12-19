import { createHash, randomBytes } from "node:crypto";
import { closeSync, lstatSync, openSync, readdirSync, readFileSync, readSync, statSync, unlinkSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { PurgeError, UsageError } from "./errors.js";
import { CAPTURE_NAME, sha256, type Tx } from "./ledger-format.js";

// Deletes the capture files once the report has been delivered, and says so in the ledger.
//
// What this deletes: files in captures/ that match the capture name pattern. Nothing unredacted was ever written, so
// these hold masked headers and one masked sample row per response, not raw responses. What it keeps: ledger.jsonl,
// whole. The ledger gets two new lines: purge_begin before the first delete and purge_end after the last, so a crash
// in between shows up as a begin with no end instead of as a silent deletion.
//
// Only plain files whose names match CAPTURE_NAME are touched. Symlinks, directories and anything else in captures/ are
// counted as skipped and left alone. Delete is a plain unlink: there is nothing sensitive to overwrite first.

const MAX_PURGE_FILES = 5000;
const MAX_HASHED_CAPTURE_BYTES = 1024 * 1024;

export interface PurgeOptions {
  /** The delivered report. Must exist and be a non-empty file outside captures/. Its sha256 is written to the ledger. */
  reportPath: string;
}

export interface PurgeResult {
  purgeId: string;
  deleted: string[];
  failed: { file: string; code: string }[];
  orphans: string[];
  modified: string[];
  skipped: number;
  remaining: number;
  bytes: number;
  reportSha256: string;
}

export interface PurgeContext {
  capturesDir: string;
  /** Paths that can never be the delivered report: the ledger and its lock. */
  reserved: string[];
  transact<T>(fn: (tx: Tx) => T): T;
  now: () => number;
  /** Deletes one file. Defaults to unlinkSync; a test replaces it to make a delete fail. */
  remove?: (path: string) => void;
}

function hashFile(path: string): { sha256: string; bytes: number } {
  const h = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(1024 * 1024);
    let bytes = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      h.update(buf.subarray(0, n));
      bytes += n;
    }
    return { sha256: h.digest("hex"), bytes };
  } finally {
    closeSync(fd);
  }
}

export function runPurge(ctx: PurgeContext, opts: PurgeOptions): PurgeResult {
  if (typeof opts?.reportPath !== "string" || opts.reportPath === "") throw new UsageError("purge needs the path of the delivered report");
  const report = resolve(opts.reportPath);
  if (report === ctx.capturesDir || report.startsWith(ctx.capturesDir + sep)) {
    throw new PurgeError("the report cannot be a file inside captures/");
  }
  if (ctx.reserved.includes(report)) throw new PurgeError("the ledger itself cannot be the delivered report");
  let reportHash: { sha256: string; bytes: number };
  try {
    if (!statSync(report).isFile()) throw new Error("not a file");
    reportHash = hashFile(report);
  } catch {
    throw new PurgeError("the delivered report was not found; purge runs only after delivery");
  }
  if (reportHash.bytes === 0) throw new PurgeError("the delivered report is empty");

  return ctx.transact((tx) => {
    tx.recover();
    const known = new Map<string, string>();
    for (const { line } of tx.state.entries) if (line.type === "request") known.set(line.capture.file, line.capture.sha256);

    let skipped = 0;
    const found: string[] = [];
    for (const d of readdirSync(ctx.capturesDir, { withFileTypes: true })) {
      if (d.isFile() && CAPTURE_NAME.test(d.name)) found.push(d.name);
      else skipped++;
    }
    found.sort();
    const plan = found.slice(0, MAX_PURGE_FILES);
    const remaining = found.length - plan.length;

    const orphans: string[] = [];
    const modified: string[] = [];
    for (const name of plan) {
      const p = join(ctx.capturesDir, name);
      const expected = known.get(name);
      if (expected === undefined) orphans.push(name);
      else if (lstatSync(p).size > MAX_HASHED_CAPTURE_BYTES || sha256(readFileSync(p)) !== expected) modified.push(name);
    }

    const purgeId = randomBytes(16).toString("hex");
    tx.append({ type: "purge_begin", purgeId, reportSha256: reportHash.sha256, reportBytes: reportHash.bytes, files: plan });

    const deleted: string[] = [];
    const failed: { file: string; code: string }[] = [];
    let bytes = 0;
    for (const name of plan) {
      const p = join(ctx.capturesDir, name);
      try {
        const size = lstatSync(p).size;
        (ctx.remove ?? unlinkSync)(p);
        deleted.push(name);
        bytes += size;
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code ?? "";
        failed.push({ file: name, code: /^[A-Z0-9_]{1,24}$/.test(code) ? code : "UNKNOWN" });
      }
    }
    tx.append({ type: "purge_end", purgeId, deleted, failed, bytes, orphans, modified, skipped, remaining });

    const result: PurgeResult = { purgeId, deleted, failed, orphans, modified, skipped, remaining, bytes, reportSha256: reportHash.sha256 };
    if (failed.length > 0) throw new PurgeError(`${failed.length} capture file(s) could not be deleted; the ledger records which`, { ...result });
    return result;
  });
}
