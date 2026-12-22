import { renameSync, writeFileSync } from "node:fs";
import { RedactionError } from "../errors.js";
import type { Redactor } from "../redact.js";
import type { IsolationReport, ProbeKind, ProbeResult } from "./types.js";

// Redacts and leak-checks the Phase 5 isolation report before writing it to disk.
// Raw tokens, publishable keys, and distinctive values from returned rows never survive in the report.

const KEY_HEADER_LINE = /^\s*-H "(?:apikey: |Authorization: Bearer )\$[A-Z_][A-Z0-9_]{0,63}"(?: \\)?$/;
const WORD_CHAR = /[A-Za-z0-9_-]/;
const LONG_VALUE = 12;

function curlText(curl: string, redactor: Redactor): string {
  return curl
    .split("\n")
    .map((line) => (KEY_HEADER_LINE.test(line) ? line : redactor.text(line)))
    .join("\n");
}

function appears(text: string, needle: string): boolean {
  if (needle.length >= LONG_VALUE) return text.includes(needle);
  for (let i = text.indexOf(needle); i !== -1; i = text.indexOf(needle, i + 1)) {
    const before = i === 0 ? "" : text[i - 1]!;
    const after = text[i + needle.length] ?? "";
    if (!WORD_CHAR.test(before) && !WORD_CHAR.test(after)) return true;
  }
  return false;
}

function ownIdentifiers(r: IsolationReport): Set<string> {
  const ids = new Set<string>();
  for (const x of r.results) {
    ids.add(x.name);
    ids.add(x.target);
    for (const c of x.columns ?? []) ids.add(c);
  }
  for (const role of r.roles) ids.add(role.envVar);
  return ids;
}

export function sanitizeIsolationReport(
  report: IsolationReport,
  redactor: Redactor,
  rawSecrets: readonly string[],
  rowValues: ReadonlySet<string>,
  declaredIds: ReadonlySet<string> = new Set(),
): IsolationReport {
  const walk = (v: unknown, depth: number, key?: string): unknown => {
    if (depth > 20) throw new RedactionError("the isolation report nests too deeply");
    if (typeof v === "string" && key === "sha256" && /^[0-9a-f]{64}$/.test(v)) return v;
    if (typeof v === "string") return key === "curl" ? curlText(v, redactor) : redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1, k)]));
    }
    return v;
  };
  const clean = walk(report, 0) as IsolationReport;
  const text = JSON.stringify(clean);
  for (const s of rawSecrets) {
    if (s.length >= 8 && text.includes(s)) throw new RedactionError("a credential value reached the isolation report; nothing was written");
  }
  const own = ownIdentifiers(clean);
  for (const id of declaredIds) own.add(id);
  for (const v of rowValues) {
    if (own.has(v)) continue;
    const escaped = JSON.stringify(v).slice(1, -1);
    if (appears(text, v) || appears(text, escaped)) throw new RedactionError("a value from a row reached the isolation report; nothing was written");
  }
  if (JSON.stringify(walk(clean, 0)) !== text) throw new RedactionError("the isolation report is not stable under redaction; nothing was written");
  return clean;
}

export function writeIsolationReportFile(path: string, report: IsolationReport): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  renameSync(tmp, path);
}

const badge = (v: ProbeResult["verdict"]): string => (v === "LEAKED" ? "LEAKED      " : v === "BLOCKED" ? "blocked     " : "inconclusive");

export function summarizeIsolation(r: IsolationReport): string {
  const lines: string[] = [];
  lines.push(`isolation         ${r.summary.tested} tested: ${r.summary.leaked} leaked, ${r.summary.blocked} blocked, ${r.summary.inconclusive} inconclusive`);
  lines.push(`roles             ${r.roles.map((x) => `${x.role}:${x.status}`).join(", ") || "none"}`);
  const kinds: ProbeKind[] = ["horizontal_idor", "vertical_privilege", "tenant_boundary", "direct_api_bypass"];
  for (const k of kinds) {
    const s = r.summary.byKind[k];
    if (s.tested > 0) lines.push(`  ${k.padEnd(18)} ${s.tested} tested (${s.leaked} leaked, ${s.blocked} blocked, ${s.inconclusive} inconclusive)`);
  }
  const order = (x: ProbeResult): number => (x.verdict === "LEAKED" ? 0 : x.verdict === "INCONCLUSIVE" ? 1 : 2);
  for (const x of [...r.results].sort((a, b) => order(a) - order(b))) {
    const extra: string[] = [];
    if (x.returned !== null && x.verdict === "LEAKED") extra.push(`${x.returned} returned`);
    if (x.matchedOwnerRecord === true) extra.push("matched owner canary ID");
    lines.push(`  ${badge(x.verdict)} ${x.kind} ${x.name}  ${x.attackerRole}  ${x.outcome}${extra.length > 0 ? `  (${extra.join("; ")})` : ""}`);
  }
  if (r.summary.leaked > 0) lines.push(`ISOLATION BROKEN: ${r.summary.leaked} probe(s) leaked cross-account, tenant, or admin data`);
  lines.push(`requests          ${r.requests.attempted} of ${r.requests.cap}${r.complete ? "" : `  STOPPED EARLY${r.aborted !== undefined ? `: ${r.aborted.code}` : ""}`}`);
  if (r.notTested.length > 0) lines.push(`not tested        ${r.notTested.length} item(s); see the report`);
  return lines.join("\n");
}
