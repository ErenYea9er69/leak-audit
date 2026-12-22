import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import type { AuditReport } from "../report/types.js";
import { buildFixPlan } from "./fixer.js";
import { diffReports, summarizeRetest } from "./retest.js";
import { toSarif } from "./sarif.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);

export const FIX_USAGE = `  stranger-test fix <scope.json> --report <audit.json> [--sql-out <file>] [--out <pr.md>]
  stranger-test retest <before.json> <after.json> [--out <diff.json>]
  stranger-test sarif <audit.json> [--out <results.sarif>]`;

export const FIX_DESCRIPTION = `fix       Phase 12 remediation patch & PR builder: generates SQL fixes and regression tests from an AuditReport.
retest    Phase 12 before/after differ: reports FIXED/STILL_OPEN/NEW/INCONCLUSIVE; exits 1 on critical/high regressions.
sarif     Phase 12 CI gate exporter: converts an AuditReport to SARIF 2.1.0 for GitHub Code Scanning.`;

function readJson<T>(path: string, label: string): T {
  try {
    return JSON.parse(readFileSync(resolve(path), "utf8")) as T;
  } catch (e) {
    throw new UsageError(`cannot read ${label} ${path}: ${(e as Error).message}`);
  }
}

function writeAtomic(path: string, content: string): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, content, { mode: 0o600 });
  renameSync(tmp, target);
}

export function fixCommand(scopePath: string, args: string[], say: (line: string) => void = out): number {
  let reportPath: string | undefined;
  let sqlOut = `${resolve(scopePath)}.fix.sql`;
  let prOut = `${resolve(scopePath)}.fix-pr.md`;
  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--report") reportPath = args[++i];
    else if (f === "--sql-out") sqlOut = args[++i] ?? sqlOut;
    else if (f === "--out") prOut = args[++i] ?? prOut;
    else throw new UsageError(`unknown option for fix: ${f}`);
  }
  if (!reportPath) throw new UsageError("fix needs --report <audit.json>");
  const plan = buildFixPlan(readJson<AuditReport>(reportPath, "audit report"));
  writeAtomic(sqlOut, plan.combinedMigrationSql);
  writeAtomic(prOut, plan.prMarkdown);
  say(`fix               ${plan.patches.length} patch(es) generated`);
  say(`sql               ${resolve(sqlOut)}`);
  say(`pr                ${resolve(prOut)}`);
  return ExitCode.OK;
}

export function retestCommand(args: string[], say: (line: string) => void = out): number {
  const [beforePath, afterPath, ...flags] = args;
  if (!beforePath || !afterPath) throw new UsageError("retest needs <before.json> <after.json>");
  let outPath: string | undefined;
  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === "--out") outPath = flags[++i];
    else throw new UsageError(`unknown option for retest: ${flags[i]}`);
  }
  const diff = diffReports(readJson<AuditReport>(beforePath, "before report"), readJson<AuditReport>(afterPath, "after report"));
  if (outPath) writeAtomic(outPath, `${JSON.stringify(diff, null, 2)}\n`);
  say(summarizeRetest(diff));
  return diff.summary.regressed ? ExitCode.REGRESSION : ExitCode.OK;
}

export function sarifCommand(args: string[], say: (line: string) => void = out): number {
  const [reportPath, ...flags] = args;
  if (!reportPath) throw new UsageError("sarif needs <audit.json>");
  let outPath = `${resolve(reportPath)}.sarif`;
  let failOn: "critical" | "high" | undefined;
  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === "--out") outPath = flags[++i] ?? outPath;
    else if (flags[i] === "--fail-on") {
      const v = flags[++i];
      if (v !== "critical" && v !== "high") throw new UsageError("--fail-on must be critical or high");
      failOn = v;
    } else throw new UsageError(`unknown option for sarif: ${flags[i]}`);
  }
  const report = readJson<AuditReport>(reportPath, "audit report");
  const sarif = toSarif(report);
  writeAtomic(outPath, `${JSON.stringify(sarif, null, 2)}\n`);
  say(`sarif             ${sarif.runs[0]!.results.length} result(s) written to ${resolve(outPath)}`);
  if (failOn === "critical" && report.counts.bySeverity.critical > 0) return ExitCode.REGRESSION;
  if (failOn === "high" && (report.counts.bySeverity.critical > 0 || report.counts.bySeverity.high > 0)) return ExitCode.REGRESSION;
  return ExitCode.OK;
}
