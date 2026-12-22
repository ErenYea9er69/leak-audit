import type { AuditReport, ReportFinding } from "../report/types.js";
import type { RetestDiff, RetestDiffEntry } from "./types.js";

// Deterministic before/after retest differ across AuditReports.

const findingKey = (f: ReportFinding): string => `${f.phase}\u0000${f.object}\u0000${f.cwe}\u0000${f.title}`;

export function diffReports(before: AuditReport, after: AuditReport): RetestDiff {
  const beforeMap = new Map<string, ReportFinding>();
  const afterMap = new Map<string, ReportFinding>();
  for (const f of before.findings) beforeMap.set(findingKey(f), f);
  for (const f of after.findings) afterMap.set(findingKey(f), f);

  const afterPhases = after.phasesRun !== undefined ? new Set(after.phasesRun) : null;
  const entries: RetestDiffEntry[] = [];

  for (const [key, f] of beforeMap) {
    const next = afterMap.get(key);
    if (next === undefined) {
      const phaseSkipped = afterPhases !== null && afterPhases.size > 0 && !afterPhases.has(f.phase);
      entries.push({
        key: key.replace(/\u0000/g, ":"),
        status: f.grade === "UNVERIFIED" || phaseSkipped ? "INCONCLUSIVE" : "FIXED",
        phase: f.phase,
        object: f.object,
        cwe: f.cwe,
        severity: f.severity,
        title: f.title,
      });
    } else {
      entries.push({ key: key.replace(/\u0000/g, ":"), status: "STILL_OPEN", phase: next.phase, object: next.object, cwe: next.cwe, severity: next.severity, title: next.title });
    }
  }
  for (const [key, f] of afterMap) {
    if (!beforeMap.has(key)) {
      entries.push({ key: key.replace(/\u0000/g, ":"), status: "NEW", phase: f.phase, object: f.object, cwe: f.cwe, severity: f.severity, title: f.title });
    }
  }

  const fixed = entries.filter((e) => e.status === "FIXED").length;
  const stillOpen = entries.filter((e) => e.status === "STILL_OPEN").length;
  const newFindings = entries.filter((e) => e.status === "NEW").length;
  const inconclusive = entries.filter((e) => e.status === "INCONCLUSIVE").length;
  const regressed = entries.some((e) => (e.status === "NEW" || e.status === "STILL_OPEN") && (e.severity === "critical" || e.severity === "high"));

  return {
    schema: 1,
    beforeGeneratedAt: before.generatedAt,
    afterGeneratedAt: after.generatedAt,
    summary: { fixed, stillOpen, newFindings, inconclusive, regressed },
    entries,
  };
}

export function summarizeRetest(diff: RetestDiff): string {
  const lines = [
    `retest            fixed:${diff.summary.fixed} still_open:${diff.summary.stillOpen} new:${diff.summary.newFindings} inconclusive:${diff.summary.inconclusive} regressed:${diff.summary.regressed}`,
  ];
  for (const e of diff.entries) {
    lines.push(`  ${e.status.padEnd(12)} [${e.severity.toUpperCase()}] ${e.phase} ${e.object}: ${e.title}`);
  }
  return lines.join("\n");
}
