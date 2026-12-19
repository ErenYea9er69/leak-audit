import { randomBytes, randomUUID } from "node:crypto";
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, writeSync } from "node:fs";
import { join, resolve } from "node:path";
import { z } from "zod";
import { LedgerCorruptError, LedgerWriteError, RedactionError, StrangerTestError, UsageError } from "./errors.js";
import type { GuardResponse } from "./guard.js";
import {
  CAPTURES_DIR,
  CORRELATION_ID,
  LEDGER_FILE,
  LOCK_FILE,
  LineSchema,
  MAX_LINE_BYTES,
  readLedgerState,
  sha256,
  verifyLedger,
  type Line,
  type LineBody,
  type FailureLine,
  type RequestLine,
  type Tx,
  type VerifyReport,
} from "./ledger-format.js";
import { withFileLock } from "./lock.js";
import { minimizeBody } from "./minimize.js";
import { runPurge, type PurgeOptions, type PurgeResult } from "./purge.js";
import { createRedactor, type Redactor, type Tally } from "./redact.js";
import { assertValidated, engagementId, scopeSource, type Scope } from "./scope.js";

// The evidence ledger. It takes a GuardResponse that guard.request() already returned. It never sends anything and
// never imports a network module; a test checks the imports.
//
// Append-only in code, not by convention: this file opens the ledger with flag "a" (the OS appends, whatever position
// is asked for) and with no other flag. There is no function here that updates, truncates, renames or deletes a ledger
// line, and no such function is exported. Capture files are created with "wx" (never overwritten).
// Order of one record(): redact and minimize in memory, then take the lock, re-read and re-verify the whole ledger,
// write the capture file, then append the ledger line. A failure before the last step leaves the ledger untouched.

const MAX_BODY_BYTES = 5 * 1024 * 1024; // the guard's own response cap
const MAX_HEADERS = 500;
// What a failure line holds when the refused request's URL cannot be stored (not https, not parseable, too long). The
// guard refuses exactly those, so the ledger has to be able to say "a request like that was refused" without the text.
const UNSTORED_URL = "[unparseable url]";

// The built-in redactor is also the floor. A redactor passed in can add masking (extra terms) but cannot let through
// anything this one would have masked: every string headed for disk is checked against it.
const BASELINE = createRedactor();

const ResponseSchema = z.object({
  requestId: z.number().int().min(0),
  sentAt: z.number().int().min(0).max(4_102_444_800_000), // year 2100
  method: z.string().regex(/^[A-Z]{3,10}$/),
  url: z.string().min(1).max(8192),
  status: z.number().int().min(100).max(599),
  headers: z.record(z.string(), z.string()),
  body: z.string(),
  truncated: z.boolean(),
});

export interface LedgerOptions {
  /** Evidence directory. Default for a scope from loadScope: `<scope file>.evidence`. Required otherwise. */
  dir?: string;
  /** Adds masking (for example extra names). Cannot weaken the built-in redactor. */
  redactor?: Redactor;
  /**
   * "mask" (default): free-text strings in the stored sample become `[text:N]`; only mask tags, dates and the error
   * fields of an error body stay readable. "keep": strings are stored after the redactor has masked what it recognises.
   */
  freeText?: "mask" | "keep";
  now?: () => number;
  /** Test seam: the one function that puts bytes on disk. Lets a test die halfway through a write. */
  write?: (fd: number, data: Uint8Array) => number;
  /** Test seam: how purge deletes one capture file. */
  remove?: (path: string) => void;
}

export interface RecordOptions {
  /** Ties this response to a check or finding. 1-64 characters: letters, digits, . _ : -. Generated if omitted. */
  correlationId?: string;
}

export interface Ledger {
  readonly dir: string;
  readonly path: string;
  record(res: GuardResponse, opts?: RecordOptions): RequestLine;
  /** For a request that produced no response (timeout, denial, budget stop). Keeps the ledger in step with the guard's request count. */
  recordFailure(req: { method?: string; url: string }, error: unknown, opts?: RecordOptions): FailureLine;
  verify(): VerifyReport;
  /** The last line's seq and hash, re-read and re-verified from disk. */
  head(): { seq: number; sha256: string };
  /** Deletes the capture files after a report was delivered and logs it. The ledger lines stay. */
  purge(opts: PurgeOptions): PurgeResult;
}

interface Built {
  correlationId: string;
  fields: Omit<Extract<LineBody, { type: "request" }>, "type" | "capture">;
  captureText(seq: number): string;
}

function collectStrings(v: unknown, out: string[], depth = 0): void {
  if (depth > 60) throw new RedactionError("evidence nests too deeply");
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => collectStrings(x, out, depth + 1));
  else if (typeof v === "object" && v !== null) {
    for (const [k, x] of Object.entries(v)) {
      out.push(k);
      collectStrings(x, out, depth + 1);
    }
  }
}

/** Fixed-point check: masking the output again must change nothing, under both redactors. */
function assertClean(parts: Record<string, unknown>, redactor: Redactor): void {
  for (const [field, value] of Object.entries(parts)) {
    const strings: string[] = [];
    collectStrings(value, strings);
    for (const s of strings) {
      if (BASELINE.text(s) !== s || redactor.text(s) !== s) {
        throw new RedactionError(`${field} still holds something the redactor masks; nothing was written`);
      }
    }
  }
}

function correlation(id: string | undefined): string {
  const corr = id ?? randomUUID();
  if (!CORRELATION_ID.test(corr)) {
    throw new UsageError("correlationId must be 1-64 characters: letters, digits, . _ : - (no personal data)");
  }
  return corr;
}

function build(res: unknown, correlationId: string | undefined, redactor: Redactor, freeText: "mask" | "keep"): Built {
  const corr = correlation(correlationId);
  try {
    const parsed = ResponseSchema.safeParse(res);
    if (!parsed.success) {
      throw new RedactionError(`not a GuardResponse: ${parsed.error.issues.map((i) => i.path.join(".") || "(root)").join(", ")}`);
    }
    const r = parsed.data;
    const bodyBytes = Buffer.byteLength(r.body, "utf8");
    if (bodyBytes > MAX_BODY_BYTES) throw new RedactionError(`body is larger than ${MAX_BODY_BYTES} bytes`);
    if (Object.keys(r.headers).length > MAX_HEADERS) throw new RedactionError(`more than ${MAX_HEADERS} headers`);

    const tally: Tally = {};
    const url = redactor.url(r.url, tally);
    const h = redactor.headers(r.headers, tally);
    const contentType = Object.entries(r.headers).find(([k]) => k.toLowerCase() === "content-type")?.[1];
    // Error and redirect bodies keep a text excerpt (a server message); a 200 body is data, so it keeps only its length.
    const body = minimizeBody(r.body, contentType, redactor, tally, { freeText, keepExcerpt: r.status >= 300 });
    assertClean({ url, headers: h.headers, droppedHeaders: h.dropped, body }, redactor);

    const bodySha256 = sha256(r.body);
    const redactions = Object.fromEntries(Object.entries(tally).filter(([, n]) => (n ?? 0) > 0)) as Tally;
    return {
      correlationId: corr,
      fields: {
        correlationId: corr,
        requestId: r.requestId,
        sentAt: new Date(r.sentAt).toISOString(),
        method: r.method,
        url,
        status: r.status,
        bodySha256,
        bodyBytes,
        truncated: r.truncated,
        rows: body.kind === "json" ? body.rows : null,
        redactions,
      },
      captureText: (seq) =>
        `${JSON.stringify(
          {
            v: 1,
            seq,
            correlationId: corr,
            requestId: r.requestId,
            request: { method: r.method, url },
            response: { status: r.status, headers: h.headers, droppedHeaders: h.dropped, bodyBytes, bodySha256, truncated: r.truncated, body },
            redactions,
          },
          null,
          2,
        )}\n`,
    };
  } catch (e) {
    if (e instanceof StrangerTestError) throw e;
    // Only the error's class name goes into the message. JSON.parse and friends quote the text they choked on.
    throw new RedactionError(`redaction failed (${e instanceof Error ? e.name : "unknown error"}); nothing was written`);
  }
}

export function createLedger(scope: Scope, opts: LedgerOptions = {}): Ledger {
  assertValidated(scope);
  const source = scopeSource(scope);
  const rawDir = opts.dir ?? (source !== undefined ? `${source}.evidence` : undefined);
  if (rawDir === undefined) throw new UsageError("createLedger needs { dir } for a scope that was not loaded from a file");
  const dir = resolve(rawDir);
  const ledgerPath = join(dir, LEDGER_FILE);
  const capturesDir = join(dir, CAPTURES_DIR);
  const lockPath = join(dir, LOCK_FILE);
  // The people named in the scope file are known, so they are masked wherever they appear in free text.
  const redactor = opts.redactor ?? createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
  const now = opts.now ?? Date.now;
  const put = opts.write ?? ((fd: number, data: Uint8Array) => writeSync(fd, data));
  const engagement = engagementId(scope);

  try {
    mkdirSync(capturesDir, { recursive: true, mode: 0o700 });
  } catch (e) {
    throw new LedgerWriteError(`cannot create ${capturesDir}: ${(e as NodeJS.ErrnoException).code ?? "error"}`);
  }

  const failure = (what: string, e: unknown): LedgerWriteError =>
    new LedgerWriteError(`${what}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).name}`);

  function writeAll(fd: number, bytes: Uint8Array): void {
    let off = 0;
    while (off < bytes.length) {
      const n = put(fd, bytes.subarray(off));
      if (n <= 0) throw new Error("short write");
      off += n;
    }
  }

  function appendBytes(bytes: Uint8Array): void {
    let fd: number;
    try {
      fd = openSync(ledgerPath, "a", 0o600);
    } catch (e) {
      throw failure("cannot open the ledger for appending", e);
    }
    try {
      writeAll(fd, bytes);
      fsyncSync(fd);
    } catch (e) {
      throw failure("cannot append to the ledger", e);
    } finally {
      closeSync(fd);
    }
  }

  function writeCapture(name: string, bytes: Uint8Array): void {
    let fd: number;
    try {
      fd = openSync(join(capturesDir, name), "wx", 0o600);
    } catch (e) {
      throw failure("cannot create the capture file", e);
    }
    try {
      writeAll(fd, bytes);
      fsyncSync(fd);
    } catch (e) {
      throw failure("cannot write the capture file", e);
    } finally {
      closeSync(fd);
    }
  }

  function seal(candidate: Record<string, unknown>): { text: string; line: Line } {
    const parsed = LineSchema.safeParse(candidate);
    // Never write a line our own reader would reject: that would turn one bad record into a corrupt ledger.
    if (!parsed.success) {
      throw new LedgerWriteError(`refusing to write an invalid ${String(candidate["type"])} line: ${parsed.error.issues.map((i) => i.path.join(".")).join(", ")}`);
    }
    const text = JSON.stringify(candidate);
    if (Buffer.byteLength(text, "utf8") > MAX_LINE_BYTES) throw new LedgerWriteError(`ledger line is larger than ${MAX_LINE_BYTES} bytes`);
    return { text, line: parsed.data };
  }

  // A symlink planted at ledger.jsonl would send appends to another file; one at captures/ would send purge's deletes there.
  function assertPlain(path: string, want: "file" | "directory"): void {
    let st;
    try {
      st = lstatSync(path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
      throw failure(`cannot inspect ${path}`, e);
    }
    if (st.isSymbolicLink() || (want === "file" ? !st.isFile() : !st.isDirectory())) throw new LedgerWriteError(`${path} is not a plain ${want}`);
  }

  function transact<T>(fn: (tx: Tx) => T): T {
    return withFileLock(lockPath, (m) => new LedgerWriteError(m), () => {
      assertPlain(ledgerPath, "file");
      assertPlain(capturesDir, "directory");
      // Re-read and re-verify the whole chain on every transaction. A ledger edited since the last write is refused here.
      const state = readLedgerState(ledgerPath);
      const iso = (): string => new Date(now()).toISOString();
      const push = (text: string, line: Line, prefix = ""): void => {
        appendBytes(Buffer.from(`${prefix}${text}\n`, "utf8"));
        state.entries.push({ line, hash: sha256(text) });
        state.headHash = sha256(text);
        state.nextSeq = line.seq + 1;
      };
      const tx: Tx = {
        state,
        recover() {
          const torn = state.torn;
          if (torn === null) return;
          const { text, line } = seal({
            v: 1, type: "recovered", seq: state.nextSeq, ts: iso(), prev: state.headHash, tornBytes: torn.bytes, tornSha256: torn.sha256,
          });
          push(text, line, torn.needsNewline ? "\n" : "");
          state.torn = null;
        },
        append(body) {
          if (state.torn !== null) throw new LedgerWriteError("call recover() before appending to a ledger with a torn tail");
          const { text, line } = seal({ v: 1, seq: state.nextSeq, ts: iso(), prev: state.headHash, ...body });
          push(text, line);
          return line;
        },
      };
      return fn(tx);
    }, "ledger");
  }

  transact((tx) => {
    const init = tx.state.entries.find((e) => e.line.type === "init")?.line;
    if (init === undefined) {
      tx.recover();
      tx.append({ type: "init", engagement });
    } else if (init.type === "init" && init.engagement !== engagement) {
      throw new LedgerCorruptError(`${dir} holds evidence for a different engagement; use another directory`);
    }
  });

  return Object.freeze({
    dir,
    path: ledgerPath,
    record(res: GuardResponse, o: RecordOptions = {}): RequestLine {
      const built = build(res, o.correlationId, redactor, opts.freeText ?? "mask"); // all redaction happens here, in memory, before any disk access
      return transact((tx) => {
        tx.recover();
        const seq = tx.state.nextSeq;
        const bytes = Buffer.from(built.captureText(seq), "utf8");
        const name = `${String(seq).padStart(6, "0")}-${randomBytes(4).toString("hex")}.json`;
        writeCapture(name, bytes);
        const line = tx.append({ type: "request", ...built.fields, capture: { file: name, sha256: sha256(bytes), bytes: bytes.length } });
        if (line.type !== "request") throw new LedgerWriteError("internal: appended line has the wrong type");
        return line;
      });
    },
    recordFailure(req: { method?: string; url: string }, error: unknown, o: RecordOptions = {}): FailureLine {
      const corr = correlation(o.correlationId);
      let url: string;
      try {
        try {
          url = redactor.url(String(req?.url ?? ""));
        } catch (e) {
          if (!(e instanceof RedactionError)) throw e;
          url = UNSTORED_URL;
        }
        assertClean({ url }, redactor);
      } catch (e) {
        if (e instanceof StrangerTestError) throw e;
        throw new RedactionError(`redaction failed (${e instanceof Error ? e.name : "unknown error"}); nothing was written`);
      }
      const method = typeof req.method === "string" && /^[A-Za-z]{3,10}$/.test(req.method) ? req.method.toUpperCase() : "?";
      const code = error instanceof StrangerTestError ? error.code : "UNKNOWN";
      return transact((tx) => {
        tx.recover();
        const line = tx.append({ type: "failure", correlationId: corr, method, url, code });
        if (line.type !== "failure") throw new LedgerWriteError("internal: appended line has the wrong type");
        return line;
      });
    },
    verify: () => verifyLedger(dir),
    head: () => {
      const s = readLedgerState(ledgerPath);
      return { seq: s.nextSeq - 1, sha256: s.headHash };
    },
    purge: (o: PurgeOptions) => runPurge({ capturesDir, reserved: [ledgerPath, lockPath], transact, now, ...(opts.remove !== undefined ? { remove: opts.remove } : {}) }, o),
  });
}
