import { renameSync, writeFileSync } from "node:fs";
import { RedactionError } from "../errors.js";
import type { Redactor } from "../redact.js";
import type { AnonReport, ResourceResult } from "./types.js";

// The report is the one place where Phase 4 output becomes something that may be written to disk. It holds verdicts,
// counts, column names and categories. The values of the rows a stranger was handed never reach it, and this file makes
// sure: every string is masked by the evidence redactor, then the text is searched for the raw key values and for the
// values the run itself read, and nothing is written if one is found.

const MIN_LEAK_LENGTH = 6;
const MAX_FORBIDDEN = 20_000;

/** A value that could be a person's data: long enough to be distinctive and not a plain lowercase word. */
function distinctive(s: string): boolean {
  return s.length >= MIN_LEAK_LENGTH && /[\d@\sA-Z]|[^\x00-\x7f]/.test(s);
}

/** Collects the string leaves of parsed rows, for the leak check. Held in memory for the length of the run only. */
export function collectValues(data: unknown, into: Set<string>, depth = 0): void {
  if (into.size >= MAX_FORBIDDEN || depth > 6) return;
  if (typeof data === "string") {
    if (distinctive(data)) into.add(data.slice(0, 500));
  } else if (Array.isArray(data)) {
    for (const x of data.slice(0, 5)) collectValues(x, into, depth + 1);
  } else if (typeof data === "object" && data !== null) {
    for (const x of Object.values(data as Record<string, unknown>)) collectValues(x, into, depth + 1);
  }
}

const WORD_CHAR = /[A-Za-z0-9_-]/;
const LONG_VALUE = 12;

/**
 * Whether `needle` shows up in `text` as a value of its own. A short value (a first name, a city) that is merely part of a
 * longer word or header name ("Accept" inside "Accept-Profile") is not a leak; a long value is a leak wherever it sits.
 */
function appears(text: string, needle: string): boolean {
  if (needle.length >= LONG_VALUE) return text.includes(needle);
  for (let i = text.indexOf(needle); i !== -1; i = text.indexOf(needle, i + 1)) {
    const before = i === 0 ? "" : text[i - 1]!;
    const after = text[i + needle.length] ?? "";
    if (!WORD_CHAR.test(before) && !WORD_CHAR.test(after)) return true;
  }
  return false;
}

// The two header lines of a reproduction that name the key variable. The redactor reads "apikey: <something>" as a secret and
// would turn them into "[secret]", which makes the curl line useless. They are exempt, and only in exactly this form.
const KEY_HEADER_LINE = /^\s*-H "(?:apikey: |Authorization: Bearer )\$ANON_KEY"(?: \\)?$/;

function curlText(curl: string, redactor: Redactor): string {
  return curl
    .split("\n")
    .map((line) => (KEY_HEADER_LINE.test(line) ? line : redactor.text(line)))
    .join("\n");
}

function identifiers(r: AnonReport): Set<string> {
  const ids = new Set<string>();
  for (const p of r.projects) {
    ids.add(p.ref);
    ids.add(p.host);
    for (const x of p.results) {
      ids.add(x.name);
      if (x.schema !== undefined) ids.add(x.schema);
      for (const c of x.columns ?? []) ids.add(c);
    }
  }
  return ids;
}

/**
 * Masks every string, then checks that masking is stable (a second pass changes nothing) and that none of `rawKeys` or
 * `rowValues` survives anywhere in the output.
 */
export function sanitizeReport(report: AnonReport, redactor: Redactor, rawKeys: readonly string[], rowValues: ReadonlySet<string>): AnonReport {
  const walk = (v: unknown, depth: number, key?: string): unknown => {
    if (depth > 20) throw new RedactionError("the anonymous-access report nests too deeply");
    // The ledger head is a public checksum, not a secret; the redactor would read 64 hex characters as a token.
    if (typeof v === "string" && key === "sha256" && /^[0-9a-f]{64}$/.test(v)) return v;
    if (typeof v === "string") return key === "curl" ? curlText(v, redactor) : redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1, k)]));
    return v;
  };
  const clean = walk(report, 0) as AnonReport;
  const text = JSON.stringify(clean);
  for (const k of rawKeys) {
    if (k.length >= 8 && text.includes(k)) throw new RedactionError("a key value reached the anonymous-access report; nothing was written");
  }
  const own = identifiers(clean);
  for (const v of rowValues) {
    if (own.has(v)) continue;
    const escaped = JSON.stringify(v).slice(1, -1);
    if (appears(text, v) || appears(text, escaped)) throw new RedactionError("a value from a row reached the anonymous-access report; nothing was written");
  }
  if (JSON.stringify(walk(clean, 0)) !== text) throw new RedactionError("the anonymous-access report is not stable under redaction; nothing was written");
  return clean;
}

/** Writes the report through a temporary file, owner-only. */
export function writeAnonReportFile(path: string, report: AnonReport): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  renameSync(tmp, path);
}

const flag = (r: ResourceResult): string => (r.verdict === "READABLE" ? "READABLE    " : r.verdict === "NOT_READABLE" ? "not readable" : "inconclusive");

/** What the command prints. Readable resources first, with their sensitivity and count. */
export function summarizeAnon(r: AnonReport): string {
  const lines: string[] = [];
  lines.push(`anonymous access  ${r.summary.tested} tested: ${r.summary.readable} readable, ${r.summary.notReadable} not readable, ${r.summary.inconclusive} inconclusive`);
  for (const p of r.projects) {
    lines.push(`project ${p.ref}${p.keyControl !== null ? `  key ${p.keyControl.status} (${p.keyControl.fingerprint})` : ""}${p.stopped !== undefined ? `  STOPPED: ${p.stopped}` : ""}`);
    const order = (x: ResourceResult): number => (x.verdict === "READABLE" ? 0 : x.verdict === "INCONCLUSIVE" ? 1 : 2);
    if (p.guessed !== undefined) lines.push(`  guessed names: ${p.guessed.tried} tried, ${p.guessed.notFound} do not exist${p.guessed.stoppedEarly !== undefined ? ` (stopped: ${p.guessed.stoppedEarly})` : ""}`);
    for (const x of [...p.results].sort((a, b) => order(a) - order(b))) {
      const extra: string[] = [];
      if (x.returned !== null && x.verdict === "READABLE") extra.push(`${x.returned} returned`);
      if (x.count !== undefined) extra.push(`${x.count.lowerBound ? ">=" : "~"}${x.count.value} total`);
      if (x.sensitivity !== undefined && x.sensitivity.level !== "none") extra.push(`${x.sensitivity.level}: ${x.sensitivity.categories.join(", ")}`);
      lines.push(`  ${flag(x)} ${x.kind} ${x.name}  ${x.outcome}${extra.length > 0 ? `  (${extra.join("; ")})` : ""}${x.source === "guess" ? "  [guessed name]" : x.source === "server_hint" ? "  [named by the server]" : ""}`);
    }
  }
  if (r.summary.readableSensitive > 0) lines.push(`SENSITIVE DATA READABLE WITHOUT A LOGIN: ${r.summary.readableSensitive} resource(s), highest level ${r.summary.highestLevel}`);
  if (r.discoveryCoverage !== undefined) {
    const c = r.discoveryCoverage;
    lines.push(`known table coverage  ${c.testedDiscoveredTables}/${c.discoveredTables}${c.discoveredCoveragePercent === null ? "" : ` (${c.discoveredCoveragePercent}%)`} reached; ${c.unreachedDiscoveredTables} not reached`);
  }
  lines.push(`requests   ${r.requests.attempted} of ${r.requests.cap}${r.complete ? "" : `  STOPPED EARLY${r.aborted !== undefined ? `: ${r.aborted.code}` : ""}`}`);
  if (r.notTested.length > 0) lines.push(`not tested ${r.notTested.length} item(s); see the report`);
  return lines.join("\n");
}
