import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import type { AiReport } from "../ai/types.js";
import type { AnonReport } from "../anon/types.js";
import type { AuthReport } from "../auth/types.js";
import type { DepsReport } from "../deps/types.js";
import type { DnsReport } from "../dns/types.js";
import type { EgressReport } from "../egress/types.js";
import { ExitCode, UsageError } from "../errors.js";
import type { FirebaseAuditReport } from "../firebase/audit.js";
import type { WebFinding } from "../web/checks.js";
import type { InternalsReport } from "../internals/types.js";
import type { IsolationReport } from "../isolation/types.js";
import type { MassAssignmentReport } from "../mass-assignment/types.js";
import type { Inventory } from "../recon/inventory.js";
import { createRedactor } from "../redact.js";
import type { Scope } from "../scope.js";
import type { SecretsReport } from "../secrets/types.js";
import type { StorageReport } from "../storage/types.js";
import { buildAuditReport } from "./build.js";
import { renderHtml, renderMarkdown } from "./render.js";

import type { AuditStatus } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);

export const REPORT_USAGE = `  stranger-test report <scope.json> [--inventory <f>] [--anon <f>] [--isolation <f>] [--mass-assignment <f>]
                                    [--internals <f>] [--storage <f>] [--secrets <f>] [--auth <f>]
                                    [--web <f>] [--deps <f>] [--dns <f>] [--ai <f>] [--egress <f>] [--firebase <f>]
                                    [--format json|md|html] [--out <file>]`;

export const REPORT_DESCRIPTION = `report    Phase 11 unified audit report: grades evidence (PROVEN/TRACED/LEAD/UNVERIFIED), scores severity
          with hard caps and CWE mapping, aggregates Not Tested items, attaches scope + ledger head appendix,
          and exports redacted JSON, Markdown, or self-contained HTML.`;

function readJson<T>(path: string, label: string): T {
  try {
    return JSON.parse(readFileSync(resolve(path), "utf8")) as T;
  } catch (e) {
    throw new UsageError(`cannot read ${label} ${path}: ${(e as Error).message}`);
  }
}

export async function reportCommand(
  scope: Scope,
  scopePath: string,
  args: string[],
  say: (line: string) => void = out,
  meta?: {
    auditStatus?: AuditStatus;
    authRequirement?: "required" | "not_required" | "unknown";
    completedChecks?: string[];
    failedChecks?: string[];
    blockedChecks?: string[];
    notPerformedChecks?: string[];
    nextSteps?: string[];
  },
): Promise<number> {
  const paths: Record<string, string> = {};
  let format: "json" | "md" | "html" = "md";
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (["--inventory", "--anon", "--isolation", "--mass-assignment", "--internals", "--storage", "--secrets", "--auth", "--web", "--deps", "--dns", "--ai", "--egress", "--firebase"].includes(f)) {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError(`${f} needs a file name`);
      paths[f.slice(2)] = v;
    } else if (f === "--format") {
      const v = args[++i];
      if (v !== "json" && v !== "md" && v !== "html") throw new UsageError("--format must be json, md, or html");
      format = v;
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for report: ${f}`);
  }

  const redactor = createRedactor();
  const report = buildAuditReport({
    scope,
    redactor,
    ...(paths["inventory"] ? { inventory: readJson<Inventory>(paths["inventory"], "inventory") } : {}),
    ...(paths["anon"] ? { anon: readJson<AnonReport>(paths["anon"], "anon report") } : {}),
    ...(paths["isolation"] ? { isolation: readJson<IsolationReport>(paths["isolation"], "isolation report") } : {}),
    ...(paths["mass-assignment"] ? { massAssignment: readJson<MassAssignmentReport>(paths["mass-assignment"], "mass-assignment report") } : {}),
    ...(paths["internals"] ? { internals: readJson<InternalsReport>(paths["internals"], "internals report") } : {}),
    ...(paths["storage"] ? { storage: readJson<StorageReport>(paths["storage"], "storage report") } : {}),
    ...(paths["secrets"] ? { secrets: readJson<SecretsReport>(paths["secrets"], "secrets report") } : {}),
    ...(paths["auth"] ? { auth: readJson<AuthReport>(paths["auth"], "auth report") } : {}),
    ...(paths["web"] ? { web: readJson<{ findings: WebFinding[]; notTested?: string[]; status?: "completed" | "blocked"; blockedReason?: string }>(paths["web"], "web report") } : {}),
    ...(paths["deps"] ? { deps: readJson<DepsReport>(paths["deps"], "deps report") } : {}),
    ...(paths["dns"] ? { dns: readJson<DnsReport>(paths["dns"], "dns report") } : {}),
    ...(paths["ai"] ? { ai: readJson<AiReport>(paths["ai"], "ai report") } : {}),
    ...(paths["egress"] ? { egress: readJson<EgressReport>(paths["egress"], "egress report") } : {}),
    ...(paths["firebase"] ? { firebase: readJson<FirebaseAuditReport>(paths["firebase"], "firebase report") } : {}),
    ...(meta?.auditStatus !== undefined ? { auditStatus: meta.auditStatus } : {}),
    ...(meta?.authRequirement !== undefined ? { authRequirement: meta.authRequirement } : {}),
    ...(meta?.completedChecks !== undefined ? { completedChecks: meta.completedChecks } : {}),
    ...(meta?.failedChecks !== undefined ? { failedChecks: meta.failedChecks } : {}),
    ...(meta?.blockedChecks !== undefined ? { blockedChecks: meta.blockedChecks } : {}),
    ...(meta?.notPerformedChecks !== undefined ? { notPerformedChecks: meta.notPerformedChecks } : {}),
    ...(meta?.nextSteps !== undefined ? { nextSteps: meta.nextSteps } : {}),
  });

  const target = outPath ?? `${resolve(scopePath)}.report.${format}`;
  const content = format === "json" ? `${JSON.stringify(report, null, 2)}\n` : format === "html" ? renderHtml(report) : renderMarkdown(report);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, content, { mode: 0o600 });
  renameSync(tmp, target);

  say(`report            ${report.executiveSummary.headline}`);
  say(`findings          ${report.counts.total} (critical:${report.counts.bySeverity.critical} high:${report.counts.bySeverity.high} medium:${report.counts.bySeverity.medium} low:${report.counts.bySeverity.low})`);
  say(`written           ${target}`);
  return ExitCode.OK;
}
