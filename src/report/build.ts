import type { AiReport } from "../ai/types.js";
import type { AnonReport } from "../anon/types.js";
import type { AuthReport } from "../auth/types.js";
import type { DepsReport } from "../deps/types.js";
import type { DnsReport } from "../dns/types.js";
import type { EgressReport } from "../egress/types.js";
import { RedactionError } from "../errors.js";
import type { FirebaseAuditReport } from "../firebase/audit.js";
import type { WebFinding } from "../web/checks.js";
import type { InternalsReport } from "../internals/types.js";
import type { IsolationReport } from "../isolation/types.js";
import type { MassAssignmentReport } from "../mass-assignment/types.js";
import type { Inventory } from "../recon/inventory.js";
import type { Redactor } from "../redact.js";
import type { Scope } from "../scope.js";
import type { SecretsReport } from "../secrets/types.js";
import type { StorageReport } from "../storage/types.js";
import { VERSION } from "../version.js";
import { cweForPhaseCode, scoreSeverity, severityRank } from "./scoring.js";
import type { AuditReport, AuditStatus, EvidenceGrade, ReportFinding, ReportSeverity, ScopeAppendix } from "./types.js";

export interface ReportOptions {
  scope: Scope;
  redactor: Redactor;
  ledgerHead?: { seq: number; sha256: string };
  inventory?: Inventory;
  anon?: AnonReport;
  isolation?: IsolationReport;
  massAssignment?: MassAssignmentReport;
  internals?: InternalsReport;
  storage?: StorageReport;
  secrets?: SecretsReport;
  auth?: AuthReport;
  web?: { findings: WebFinding[]; notTested?: string[]; status?: "completed" | "blocked"; blockedReason?: string };
  deps?: DepsReport;
  dns?: DnsReport;
  ai?: AiReport;
  egress?: EgressReport;
  firebase?: FirebaseAuditReport;
  auditStatus?: AuditStatus;
  authRequirement?: "required" | "not_required" | "unknown";
  completedChecks?: string[];
  failedChecks?: string[];
  blockedChecks?: string[];
  notPerformedChecks?: string[];
  nextSteps?: string[];
  now?: () => number;
}

function sanitizeAuditReport(report: AuditReport, redactor: Redactor): AuditReport {
  const KEY_HEADER_LINE = /^\s*-H "(?:apikey: |Authorization: Bearer )\$[A-Z_][A-Z0-9_]{0,63}"(?: \\)?$/;
  const walk = (v: unknown, depth: number, key?: string): unknown => {
    if (depth > 20) throw new RedactionError("audit report nests too deeply");
    if (typeof v === "string" && key === "sha256" && /^[0-9a-f]{64}$/.test(v)) return v;
    if (typeof v === "string" && key === "reproductionCurl") {
      return v.split("\n").map((line) => (KEY_HEADER_LINE.test(line) ? line : redactor.text(line))).join("\n");
    }
    if (typeof v === "string") return redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1, k)]));
    }
    return v;
  };
  const clean = walk(report, 0) as AuditReport;
  const text = JSON.stringify(clean);
  if (JSON.stringify(walk(clean, 0)) !== text) throw new RedactionError("audit report is not stable under redaction; nothing was written");
  return clean;
}

export function buildAuditReport(opts: ReportOptions): AuditReport {
  const now = opts.now ?? Date.now;
  const findings: ReportFinding[] = [];
  const notTested: string[] = [];
  let seq = 0;

  const push = (f: Omit<ReportFinding, "id">): void => {
    findings.push({ id: `F-${String(++seq).padStart(3, "0")}`, ...f });
  };

  // Phase 3: recon exposures & secret-class keys
  if (opts.inventory !== undefined) {
    for (const k of opts.inventory.secretClassKeys) {
      const scored = scoreSeverity({ dataSensitivity: "high", exposure: "public", authRequired: "none", grade: "PROVEN", isLiveSecret: true });
      push({
        phase: "recon",
        title: `Secret-class key exposed in public client code (${k.kind})`,
        object: k.where,
        grade: "PROVEN",
        severity: scored.severity,
        ...(scored.hardCapApplied !== undefined ? { hardCapApplied: scored.hardCapApplied } : {}),
        cwe: "CWE-798",
        authRequired: "none",
        exposure: "public",
        dataSensitivity: "high",
        impact: "Anyone loading the public app receives a privileged credential that bypasses access controls.",
        correlationIds: [],
        remediation: "Rotate the key immediately and remove it from frontend bundles.",
      });
    }
    for (const e of opts.inventory.exposure) {
      if (e.status !== "exposed" && e.status !== "likely") continue;
      const grade: EvidenceGrade = e.verified === "content" ? "PROVEN" : "LEAD";
      const scored = scoreSeverity({ dataSensitivity: e.kind === "env_file" || e.kind === "git_repo" ? "high" : "medium", exposure: "public", authRequired: "none", grade });
      push({
        phase: "recon",
        title: `Exposed file: ${e.path} (${e.kind})`,
        object: `${opts.inventory.target.host}${e.path}`,
        grade,
        severity: scored.severity,
        cwe: "CWE-538",
        authRequired: "none",
        exposure: "public",
        dataSensitivity: e.kind === "env_file" || e.kind === "git_repo" ? "high" : "medium",
        impact: e.detail ?? e.reason,
        correlationIds: [],
        remediation: "Block public access to this path and rotate any credentials it may contain.",
      });
    }
    notTested.push(...opts.inventory.notTested);
  }

  // Phase 4: anonymous access
  if (opts.anon !== undefined) {
    for (const p of opts.anon.projects) {
      for (const r of p.results) {
        if (r.verdict !== "READABLE") continue;
        const sens = r.sensitivity?.level ?? "none";
        const mappedSens: ReportFinding["dataSensitivity"] = sens;
        const scored = scoreSeverity({ dataSensitivity: mappedSens, exposure: "public", authRequired: "none", grade: "PROVEN" });
        push({
          phase: "anon",
          title: `Unauthenticated stranger can read ${r.kind} "${r.name}"`,
          object: `${p.ref}.${r.schema ?? "public"}.${r.name}`,
          grade: "PROVEN",
          severity: scored.severity,
          cwe: cweForPhaseCode("anon", r.outcome),
          authRequired: "none",
          exposure: "public",
          dataSensitivity: mappedSens,
          impact: r.sensitivity && r.sensitivity.categories.length > 0
            ? `Exposed categories: ${r.sensitivity.categories.join(", ")}.`
            : "Data returned with no login session.",
          ...(r.count !== undefined ? { rowCountEstimate: r.count.value } : {}),
          ...(r.reproduction?.curl !== undefined ? { reproductionCurl: r.reproduction.curl } : {}),
          correlationIds: r.correlationIds,
          remediation: "Enable Row Level Security and restrict SELECT policies to authorized roles.",
        });
      }
    }
    if (opts.anon.discoveryCoverage !== undefined) {
      notTested.push(opts.anon.discoveryCoverage.note);
    }
    notTested.push(...opts.anon.notTested);
  }

  // Phase 5: two-account isolation
  if (opts.isolation !== undefined) {
    for (const r of opts.isolation.results) {
      if (r.verdict !== "LEAKED") continue;
      const isCross = r.kind === "horizontal_idor" || r.kind === "tenant_boundary";
      const scored = scoreSeverity({
        dataSensitivity: "high",
        exposure: r.kind === "tenant_boundary" ? "cross_tenant" : "cross_account",
        authRequired: r.attackerRole === "anon" ? "none" : "user",
        grade: "PROVEN",
        isProvenCrossTenant: isCross,
      });
      push({
        phase: "isolation",
        title: `${r.kind.replace(/_/g, " ")}: ${r.attackerRole} accessed ${r.name}`,
        object: r.target,
        grade: "PROVEN",
        severity: scored.severity,
        ...(scored.hardCapApplied !== undefined ? { hardCapApplied: scored.hardCapApplied } : {}),
        cwe: cweForPhaseCode("isolation", r.kind),
        authRequired: r.attackerRole === "anon" ? "none" : "user",
        exposure: r.kind === "tenant_boundary" ? "cross_tenant" : "cross_account",
        dataSensitivity: "high",
        impact: r.matchedOwnerRecord ? "Confirmed return of another user's/tenant's canary record." : "Unauthorized role received data.",
        ...(r.reproduction?.curl !== undefined ? { reproductionCurl: r.reproduction.curl } : {}),
        correlationIds: r.correlationIds,
        remediation: "Enforce strict ownership/tenant checks in RLS policies and server handlers.",
      });
    }
    notTested.push(...opts.isolation.notTested);
  }

  // Phase 6: mass assignment
  if (opts.massAssignment !== undefined) {
    for (const r of opts.massAssignment.results) {
      if (r.verdict !== "VULNERABLE") continue;
      const persisted = r.fields.filter((f) => f.verdict === "PERSISTED").map((f) => f.field);
      const scored = scoreSeverity({ dataSensitivity: "high", exposure: "cross_account", authRequired: "user", grade: "PROVEN", floor: "high" });
      push({
        phase: "mass_assignment",
        title: `Canary mass-assignment mechanism confirmed on ${r.name}: ${persisted.join(", ")} persisted`,
        object: r.target,
        grade: "PROVEN",
        severity: scored.severity,
        cwe: cweForPhaseCode("mass_assignment", "mass_assignment"),
        authRequired: r.actorRole === "anon" ? "none" : "user",
        exposure: "cross_account",
        dataSensitivity: "high",
        impact: `Verified on declared canary table only: client payload modified restricted fields (${persisted.join(", ")}). Real-table write exposure is TRACED via policy/grant analysis (not actively mutated).`,
        correlationIds: r.correlationIds,
        remediation: "Restrict writable columns via allowlisted DTOs, column-level GRANTs, or DB triggers.",
      });
    }
    notTested.push(...opts.massAssignment.notTested);
  }

  // Phase 7: Supabase internals
  if (opts.internals !== undefined) {
    for (const f of opts.internals.findings) {
      push({
        phase: "internals",
        title: f.title,
        object: f.object,
        grade: "TRACED",
        severity: f.severity,
        cwe: cweForPhaseCode("internals", f.code),
        authRequired: "unknown",
        exposure: "internal",
        dataSensitivity: f.severity === "critical" || f.severity === "high" ? "high" : "medium",
        impact: f.detail,
        correlationIds: [],
        ...(f.remediation !== undefined ? { remediation: f.remediation } : {}),
      });
    }
    notTested.push(...opts.internals.notTested);
  }

  // Phase 8: storage & realtime
  if (opts.storage !== undefined) {
    for (const p of opts.storage.objectProbes) {
      if (p.verdict !== "EXPOSED") continue;
      const scored = scoreSeverity({ dataSensitivity: "medium", exposure: "public", authRequired: "none", grade: "PROVEN" });
      push({
        phase: "storage",
        title: `Unauthenticated fetch succeeded for ${p.bucket}/${p.path}`,
        object: `${p.bucket}/${p.path}`,
        grade: "PROVEN",
        severity: scored.severity,
        cwe: cweForPhaseCode("storage", p.mode),
        authRequired: "none",
        exposure: "public",
        dataSensitivity: "medium",
        impact: `Object served without a session (HTTP ${p.httpStatus ?? "?"}).`,
        correlationIds: p.correlationId !== undefined ? [p.correlationId] : [],
        remediation: "Make the bucket private and enforce folder-ownership RLS on storage.objects.",
      });
    }
    for (const f of opts.storage.policyFindings) {
      push({
        phase: "storage",
        title: f.title,
        object: f.bucket,
        grade: "TRACED",
        severity: f.severity,
        cwe: cweForPhaseCode("storage", f.code),
        authRequired: "unknown",
        exposure: "internal",
        dataSensitivity: "medium",
        impact: f.detail,
        correlationIds: [],
        ...(f.remediation !== undefined ? { remediation: f.remediation } : {}),
      });
    }
    notTested.push(...opts.storage.notTested);
  }

  // Phase 9: secret exposure
  if (opts.secrets !== undefined) {
    for (const e of opts.secrets.exposures) {
      const scored = scoreSeverity({
        dataSensitivity: "high",
        exposure: "repo",
        authRequired: "none",
        grade: "TRACED",
        isLiveSecret: e.stillPresent && e.severity === "critical",
      });
      push({
        phase: "secrets",
        title: `Exposed ${e.provider} secret (${e.kind}, fp:${e.fingerprint})`,
        object: e.locations[0] ?? e.provider,
        grade: "TRACED",
        severity: scored.severity,
        ...(scored.hardCapApplied !== undefined ? { hardCapApplied: scored.hardCapApplied } : {}),
        cwe: cweForPhaseCode("secrets", e.kind),
        authRequired: "none",
        exposure: "repo",
        dataSensitivity: "high",
        impact: `Rotation urgency: ${e.rotationUrgency}. Still present: ${e.stillPresent}.`,
        correlationIds: [],
        remediation: "Rotate the credential immediately and purge it from active configs and history.",
      });
    }
    notTested.push(...opts.secrets.notTested);
  }

  // Phase 10: auth & session
  if (opts.auth !== undefined) {
    for (const f of opts.auth.findings) {
      const isLive = f.category === "cookie_flags" || f.category === "cache_headers" || f.category === "rate_limit";
      push({
        phase: "auth",
        title: f.title,
        object: f.object,
        grade: isLive ? "PROVEN" : "TRACED",
        severity: f.severity,
        cwe: cweForPhaseCode("auth", f.code),
        authRequired: "none",
        exposure: "public",
        dataSensitivity: f.severity === "critical" || f.severity === "high" ? "high" : "medium",
        impact: f.detail,
        correlationIds: [],
        ...(f.remediation !== undefined ? { remediation: f.remediation } : {}),
      });
    }
    notTested.push(...opts.auth.notTested);
  }

  // Web posture findings (merged into unified report)
  if (opts.web !== undefined) {
    for (const f of opts.web.findings) {
      push({
        phase: "web",
        title: f.title,
        object: f.object,
        grade: f.grade,
        severity: f.severity,
        cwe: cweForPhaseCode("web", f.code),
        authRequired: "none",
        exposure: "public",
        dataSensitivity: f.severity === "high" ? "high" : f.severity === "medium" ? "medium" : "low",
        impact: f.evidence,
        correlationIds: [],
        remediation: f.remediation,
      });
    }
    if (opts.web.notTested) notTested.push(...opts.web.notTested);
  }

  // Dependencies / supply chain
  if (opts.deps !== undefined) {
    for (const f of opts.deps.findings) {
      push({
        phase: "deps",
        title: f.title,
        object: f.object,
        grade: f.grade,
        severity: f.severity,
        cwe: f.cwe,
        authRequired: "unknown",
        exposure: "repo",
        dataSensitivity: f.severity === "critical" || f.severity === "high" ? "high" : "medium",
        impact: f.detail,
        correlationIds: [],
        remediation: f.remediation,
      });
    }
    notTested.push(...opts.deps.notTested);
  }

  // DNS / TLS / mail auth
  if (opts.dns !== undefined) {
    for (const f of opts.dns.findings) {
      push({
        phase: "dns",
        title: f.title,
        object: f.object,
        grade: f.grade,
        severity: f.severity,
        cwe: f.cwe,
        authRequired: "none",
        exposure: "public",
        dataSensitivity: f.severity === "high" ? "medium" : "low",
        impact: f.detail,
        correlationIds: [],
        remediation: f.remediation,
      });
    }
    notTested.push(...opts.dns.notTested);
  }

  // AI & MCP
  if (opts.ai !== undefined) {
    for (const f of opts.ai.findings) {
      push({
        phase: "ai",
        title: `[${f.owasp}] ${f.title}`,
        object: f.object,
        grade: f.grade,
        severity: f.severity,
        cwe: f.cwe,
        authRequired: "none",
        exposure: "public",
        dataSensitivity: f.severity === "critical" || f.severity === "high" ? "high" : "medium",
        impact: f.detail,
        correlationIds: [],
        remediation: f.remediation,
      });
    }
    notTested.push(...opts.ai.notTested);
  }

  // Third-party data egress & OAuth scopes
  if (opts.egress !== undefined) {
    for (const f of opts.egress.findings) {
      push({
        phase: "egress",
        title: f.title,
        object: f.object,
        grade: f.grade,
        severity: f.severity,
        cwe: f.cwe,
        authRequired: "unknown",
        exposure: "public",
        dataSensitivity: f.severity === "critical" || f.severity === "high" ? "high" : "medium",
        impact: f.detail,
        correlationIds: [],
        remediation: f.remediation,
      });
    }
    notTested.push(...opts.egress.notTested);
  }

  // Firebase Firestore & Storage (authorized scope only)
  if (opts.firebase !== undefined) {
    for (const f of opts.firebase.findings) {
      push({
        phase: "firebase",
        title: f.title,
        object: f.object,
        grade: f.grade,
        severity: f.severity === "info" ? "info" : f.severity,
        cwe: f.cwe,
        authRequired: "none",
        exposure: "public",
        dataSensitivity: f.severity === "critical" ? "high" : f.severity === "high" ? "medium" : "low",
        impact: f.detail,
        correlationIds: [],
        remediation: f.remediation,
      });
    }
    notTested.push(...opts.firebase.notTested);
  }

  // Chained finding correlation: client-exposed key/backend + proven unauthenticated DB read
  if (opts.inventory !== undefined && opts.anon !== undefined) {
    const readableTables = opts.anon.projects.flatMap((p) =>
      p.results.filter((r) => r.verdict === "READABLE").map((r) => `${p.ref}.${r.name}`),
    );
    const hasPublicKey =
      opts.inventory.backends.supabase.some((p) => p.publishableKeys.length > 0) ||
      opts.inventory.secretClassKeys.length > 0;
    if (hasPublicKey && readableTables.length > 0) {
      push({
        phase: "anon",
        title: `Chained exposure: public client key enables unauthenticated read of ${readableTables.length} table(s)`,
        object: readableTables.slice(0, 5).join(", "),
        grade: "PROVEN",
        severity: "critical",
        hardCapApplied: "chained secret/key + confirmed DB read",
        cwe: "CWE-862",
        authRequired: "none",
        exposure: "public",
        dataSensitivity: "high",
        impact: `Any visitor loading the frontend obtains the key needed to read database resources directly (${readableTables.slice(0, 8).join(", ")}).`,
        correlationIds: [],
        remediation: "Enable Row Level Security with strict per-user policies on every exposed table, and rotate any secret-class keys found in client bundles.",
      });
    }
  }

  // Sort by severity desc, then grade
  const gradeRank: Record<EvidenceGrade, number> = { PROVEN: 0, TRACED: 1, LEAD: 2, UNVERIFIED: 3 };
  findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || gradeRank[a.grade] - gradeRank[b.grade]);

  const bySeverity: Record<ReportSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byGrade: Record<EvidenceGrade, number> = { PROVEN: 0, TRACED: 0, LEAD: 0, UNVERIFIED: 0 };
  for (const f of findings) {
    bySeverity[f.severity]++;
    byGrade[f.grade]++;
  }

  const strangerCanRead = findings.filter((f) => f.phase === "anon").length;
  const crossAccountLeaks = findings.filter((f) => f.phase === "isolation").length;
  const massAssignmentVulns = findings.filter((f) => f.phase === "mass_assignment").length;
  const exposedSecrets = findings.filter((f) => f.phase === "secrets" || (f.phase === "recon" && f.cwe === "CWE-798")).length;

  const ledgerHead =
    opts.ledgerHead ??
    opts.anon?.ledgerHead ??
    opts.isolation?.ledgerHead ??
    opts.massAssignment?.ledgerHead ??
    opts.storage?.ledgerHead ??
    opts.auth?.ledgerHead;

  const appendix: ScopeAppendix = {
    authorized: opts.scope.authorization.authorized,
    authorizedAt: opts.scope.authorization.authorized_at,
    windowStart: opts.scope.window.start,
    windowEnd: opts.scope.window.end,
    environment: opts.scope.environment,
    allowedActions: [...opts.scope.allowed_actions],
    maxRequests: opts.scope.limits.max_requests,
    maxRps: opts.scope.limits.max_requests_per_second,
    ...(ledgerHead !== undefined ? { ledgerHead } : {}),
  };

  const phasesRun: ReportFinding["phase"][] = [];
  if (opts.inventory !== undefined) phasesRun.push("recon");
  if (opts.anon !== undefined) phasesRun.push("anon");
  if (opts.isolation !== undefined) phasesRun.push("isolation");
  if (opts.massAssignment !== undefined) phasesRun.push("mass_assignment");
  if (opts.internals !== undefined) phasesRun.push("internals");
  if (opts.storage !== undefined) phasesRun.push("storage");
  if (opts.secrets !== undefined) phasesRun.push("secrets");
  if (opts.auth !== undefined) phasesRun.push("auth");
  if (opts.web !== undefined) phasesRun.push("web");
  if (opts.deps !== undefined) phasesRun.push("deps");
  if (opts.dns !== undefined) phasesRun.push("dns");
  if (opts.ai !== undefined) phasesRun.push("ai");
  if (opts.egress !== undefined) phasesRun.push("egress");
  if (opts.firebase !== undefined) phasesRun.push("firebase");

  const blockedChecks = [...(opts.blockedChecks ?? [])];
  if (opts.web?.status === "blocked" && !blockedChecks.some((b) => b.startsWith("web"))) {
    blockedChecks.push(`web (${opts.web.blockedReason ?? "WAF/anti-bot challenge"})`);
  }
  const failedChecks = [...(opts.failedChecks ?? [])];
  const notPerformedChecks = [...(opts.notPerformedChecks ?? [])];
  const completedChecks = opts.completedChecks !== undefined
    ? [...opts.completedChecks]
    : [...phasesRun];

  const auditStatus: AuditStatus = opts.auditStatus
    ?? (blockedChecks.length > 0
      ? "blocked"
      : failedChecks.length > 0
        ? "failed"
        : notPerformedChecks.length > 0
          ? "partial"
          : "completed");

  const authRequirement: AuditReport["authRequirement"] = opts.authRequirement
    ?? (auditStatus === "blocked" ? "unknown" : "not_required");

  const confirmedVulnerabilities = byGrade.PROVEN;
  const unverifiedPotentialFindings = byGrade.TRACED + byGrade.LEAD + byGrade.UNVERIFIED;

  const headline = auditStatus === "blocked"
    ? `BLOCKED — audit could not reach target application (${blockedChecks.length} blocked check(s); incomplete assessment, do NOT treat as a pass).`
    : auditStatus === "failed"
      ? `FAILED — ${failedChecks.length} check(s) failed; review completed findings and errors before drawing conclusions.`
      : bySeverity.critical > 0
        ? `CRITICAL exposure confirmed: ${bySeverity.critical} critical and ${bySeverity.high} high finding(s).`
        : bySeverity.high > 0
          ? `HIGH exposure found: ${bySeverity.high} high finding(s) require remediation.`
          : findings.length > 0
            ? `${findings.length} finding(s) identified (${confirmedVulnerabilities} confirmed, ${unverifiedPotentialFindings} unverified); no critical/high exposure confirmed in tested scope.`
            : auditStatus === "partial"
              ? "PARTIAL audit — no exposures confirmed in completed checks, but some checks were not performed."
              : "No exposures confirmed in the tested scope (review Not Tested section).";

  const nextSteps = [...(opts.nextSteps ?? [])];
  if (auditStatus === "blocked" && nextSteps.length === 0) {
    nextSteps.push("Request an authorized audit allowlist or bypass rule from the target owner (do not bypass WAF/anti-bot protections).");
    nextSteps.push("Request a staging URL without anti-bot restrictions and resume the audit using preserved evidence.");
  }

  const report: AuditReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(now()).toISOString(),
    auditStatus,
    authRequirement,
    phasesRun,
    executiveSummary: {
      headline,
      strangerCanRead,
      crossAccountLeaks,
      massAssignmentVulns,
      exposedSecrets,
      businessImpact:
        auditStatus === "blocked"
          ? "Application checks were blocked by a WAF or anti-bot challenge. Previously collected DNS/header evidence is preserved, but application-level security and authentication requirements remain UNKNOWN until access is provided."
          : strangerCanRead + crossAccountLeaks + exposedSecrets > 0
            ? "Unauthorized users or anonymous visitors can read sensitive data or obtain privileged credentials, creating breach, privacy, and compliance risk. Note: write exposure is proven on declared canary_* tables only; real-table write risk is TRACED via SQL/policy review."
            : massAssignmentVulns > 0
              ? "The mass-assignment write mechanism was proven on a declared canary_* table. Review real-table write policies/grants (TRACED) and out-of-scope items."
              : "Limited exposure observed within the tested scope; address remaining configuration gaps and review out-of-scope items.",
      topFindings: findings.slice(0, 5).map((f) => ({ id: f.id, severity: f.severity, grade: f.grade, title: f.title, object: f.object })),
    },
    checkBreakdown: {
      completedChecks,
      failedChecks,
      blockedChecks,
      notPerformedChecks,
      confirmedVulnerabilities,
      unverifiedPotentialFindings,
    },
    counts: {
      total: findings.length,
      bySeverity,
      byGrade,
    },
    findings,
    notTested: [...new Set(notTested)],
    nextSteps,
    appendix,
  };

  return sanitizeAuditReport(report, opts.redactor);
}
