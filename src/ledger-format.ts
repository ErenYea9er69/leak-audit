import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { LedgerCorruptError } from "./errors.js";
import { KINDS } from "./redact.js";

// Read-only. Nothing in this file can change a byte on disk; a test enforces that. Writing lives in ledger.ts.
//
// File layout, one directory per engagement:
//   ledger.jsonl   append-only, one JSON object per line, each line carries the sha256 of the previous line's bytes
//   captures/      one JSON file per response: masked headers and the minimized body. These are what purge deletes.

export const LEDGER_FILE = "ledger.jsonl";
export const CAPTURES_DIR = "captures";
export const LOCK_FILE = "ledger.lock";
export const ZERO_HASH = "0".repeat(64);
export const CAPTURE_NAME = /^\d{6,}-[0-9a-f]{8}\.json$/;
export const MAX_LINE_BYTES = 256 * 1024;
export const CORRELATION_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

export function sha256(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

const sha = z.string().regex(/^[0-9a-f]{64}$/);
const count = z.number().int().min(0);
const captureName = z.string().regex(CAPTURE_NAME);
const base = { v: z.literal(1), seq: count, ts: z.iso.datetime(), prev: sha };

const InitLine = z.strictObject({ ...base, type: z.literal("init"), engagement: z.string().min(1).max(64) });

const RequestLine = z.strictObject({
  ...base,
  type: z.literal("request"),
  correlationId: z.string().regex(CORRELATION_ID),
  requestId: count,
  sentAt: z.iso.datetime(),
  method: z.string().regex(/^[A-Z]{3,10}$/),
  url: z.string().max(8192),
  status: z.number().int().min(100).max(599),
  bodySha256: sha,
  bodyBytes: count,
  truncated: z.boolean(),
  rows: count.nullable(),
  capture: z.strictObject({ file: captureName, sha256: sha, bytes: count }),
  redactions: z.partialRecord(z.enum(KINDS), z.number().int().min(1)),
});

// A request that went out or was refused but produced no response: a timeout, a guard denial, a budget stop. The
// budget counted it, so the ledger has to show it, or "every request" would not be true.
const FailureLine = z.strictObject({
  ...base,
  type: z.literal("failure"),
  correlationId: z.string().regex(CORRELATION_ID),
  method: z.string().regex(/^(?:[A-Z]{3,10}|\?)$/),
  url: z.string().max(8192),
  code: z.string().regex(/^[A-Z_]{1,24}$/),
});

// Written when a crash left half a line behind. It records what the fragment was, so nothing is deleted or rewritten
// and a reader can tell a crash from tampering.
const RecoveredLine = z.strictObject({ ...base, type: z.literal("recovered"), tornBytes: count, tornSha256: sha });

const PurgeBeginLine = z.strictObject({
  ...base,
  type: z.literal("purge_begin"),
  purgeId: z.string().regex(/^[0-9a-f]{32}$/),
  reportSha256: sha,
  reportBytes: count,
  /** Written before the first delete, so a purge that dies halfway still says what it was about to remove. */
  files: z.array(captureName).max(5000),
});

const PurgeEndLine = z.strictObject({
  ...base,
  type: z.literal("purge_end"),
  purgeId: z.string().regex(/^[0-9a-f]{32}$/),
  deleted: z.array(captureName).max(5000),
  failed: z.array(z.strictObject({ file: captureName, code: z.string().regex(/^[A-Z0-9_]{1,24}$/) })).max(5000),
  bytes: count,
  orphans: z.array(captureName).max(5000),
  modified: z.array(captureName).max(5000),
  skipped: count,
  remaining: count,
});

export const LineSchema = z.discriminatedUnion("type", [InitLine, RequestLine, FailureLine, RecoveredLine, PurgeBeginLine, PurgeEndLine]);
export type Line = z.infer<typeof LineSchema>;
export type RequestLine = z.infer<typeof RequestLine>;
export type FailureLine = z.infer<typeof FailureLine>;
export type PurgeEndLine = z.infer<typeof PurgeEndLine>;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
export type LineBody = DistributiveOmit<Line, "v" | "seq" | "ts" | "prev">;

export interface Entry {
  line: Line;
  /** sha256 of this line's exact bytes, without the newline. The next line's `prev`. */
  hash: string;
}

export interface Torn {
  bytes: number;
  sha256: string;
  /** true when the fragment has no newline after it yet */
  needsNewline: boolean;
}

export interface LedgerState {
  entries: Entry[];
  headHash: string;
  nextSeq: number;
  torn: Torn | null;
}

/** What a writer holds while it owns the lock. Only ledger.ts creates one. */
export interface Tx {
  readonly state: LedgerState;
  /** If a crash left a fragment, writes the recovery marker. Idempotent. */
  recover(): void;
  append(body: LineBody): Line;
}

function tryParse(bytes: Uint8Array): Line | null {
  try {
    const r = LineSchema.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

function corrupt(message: string): LedgerCorruptError {
  return new LedgerCorruptError(`ledger is not valid: ${message}`);
}

/** Parses and checks the whole chain. Throws LedgerCorruptError on the first thing that does not hold. */
export function parseLedger(buf: Buffer): LedgerState {
  const entries: Entry[] = [];
  let prev = ZERO_HASH;
  let seq = -1;
  let sawInit = false;
  let pending: { bytes: number; sha256: string } | null = null;

  let start = 0;
  const lines: Buffer[] = [];
  for (;;) {
    const nl = buf.indexOf(0x0a, start);
    if (nl === -1) break;
    lines.push(buf.subarray(start, nl));
    start = nl + 1;
  }
  const tail = buf.subarray(start);

  for (const raw of lines) {
    const line = tryParse(raw);
    if (line === null) {
      if (pending !== null) throw corrupt(`two unreadable lines in a row before seq ${seq + 1}`);
      pending = { bytes: raw.length, sha256: sha256(raw) };
      continue;
    }
    if (line.type === "recovered") {
      if (pending === null || line.tornBytes !== pending.bytes || line.tornSha256 !== pending.sha256) {
        throw corrupt(`recovery marker at seq ${line.seq} does not match an unreadable line before it`);
      }
      pending = null;
    } else if (pending !== null) {
      throw corrupt(`unreadable line before seq ${line.seq} with no recovery marker`);
    }
    if (line.seq !== seq + 1) throw corrupt(`expected seq ${seq + 1}, found ${line.seq}`);
    if (line.prev !== prev) throw corrupt(`chain broken at seq ${line.seq}`);
    // `init` appears exactly once and before any evidence. A recovery marker may precede it: the first write can be torn too.
    if (line.type === "init") {
      if (sawInit) throw corrupt(`second init line at seq ${line.seq}`);
      sawInit = true;
    } else if (line.type !== "recovered" && !sawInit) {
      throw corrupt(`seq ${line.seq}: a ${line.type} line comes before init`);
    }
    prev = sha256(raw);
    seq = line.seq;
    entries.push({ line, hash: prev });
  }

  let torn: Torn | null = null;
  if (tail.length > 0) {
    if (pending !== null) throw corrupt("a fragment follows an unreadable line");
    torn = { bytes: tail.length, sha256: sha256(tail), needsNewline: true };
  } else if (pending !== null) {
    torn = { ...pending, needsNewline: false };
  }
  return { entries, headHash: prev, nextSeq: seq + 1, torn };
}

export function readLedgerState(path: string): LedgerState {
  let buf: Buffer;
  try {
    buf = readFileSync(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { entries: [], headHash: ZERO_HASH, nextSeq: 0, torn: null };
    throw new LedgerCorruptError(`cannot read the ledger: ${(e as NodeJS.ErrnoException).code ?? "error"}`);
  }
  return parseLedger(buf);
}

export interface VerifyReport {
  ok: boolean;
  entries: number;
  /** The last line's seq and hash. Put it in the report: a ledger cut short later no longer ends here. */
  head: { seq: number; sha256: string };
  tornTail: boolean;
  problems: string[];
  warnings: string[];
}

export function verifyLedger(dir: string): VerifyReport {
  const report: VerifyReport = { ok: false, entries: 0, head: { seq: -1, sha256: ZERO_HASH }, tornTail: false, problems: [], warnings: [] };
  let state: LedgerState;
  try {
    state = readLedgerState(join(dir, LEDGER_FILE));
  } catch (e) {
    report.problems.push((e as Error).message);
    return report;
  }
  if (state.entries.length === 0) {
    report.problems.push("ledger is empty or missing");
    return report;
  }
  report.entries = state.entries.length;
  report.head = { seq: state.nextSeq - 1, sha256: state.headHash };
  report.tornTail = state.torn !== null;

  const purged = new Set<string>(); // deleted by a purge that finished
  const planned = new Map<string, Set<string>>(); // named by a begin line, by purge id
  const ended = new Set<string>();
  for (const { line } of state.entries) {
    if (line.type === "purge_end") {
      ended.add(line.purgeId);
      line.deleted.forEach((f) => purged.add(f));
    } else if (line.type === "purge_begin") planned.set(line.purgeId, new Set(line.files));
  }
  const unfinished = new Set<string>();
  for (const [id, files] of planned) {
    if (ended.has(id)) continue;
    report.warnings.push(`purge ${id} started and has no end line; files may be half deleted`);
    files.forEach((f) => unfinished.add(f));
  }

  for (const { line } of state.entries) {
    if (line.type !== "request") continue;
    const file = line.capture.file;
    const p = join(dir, CAPTURES_DIR, file);
    let isFile: boolean;
    try {
      isFile = lstatSync(p).isFile();
    } catch {
      if (!purged.has(file) && !unfinished.has(file)) report.problems.push(`capture ${file} (seq ${line.seq}) is missing and no purge line accounts for it`);
      continue;
    }
    if (purged.has(file)) report.warnings.push(`capture ${file} is listed as purged but still exists`);
    if (!isFile || sha256(readFileSync(p)) !== line.capture.sha256) {
      report.problems.push(`capture ${file} (seq ${line.seq}) does not match the hash in the ledger`);
    }
  }
  report.ok = report.problems.length === 0;
  return report;
}
