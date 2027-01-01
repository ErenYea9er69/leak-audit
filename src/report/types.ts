// Phase 11: Unified audit report types.
// Aggregates Phases 3–10 into evidence-graded, severity-scored, CWE-mapped findings with
// an executive one-pager, aggregated not-tested section, and redacted scope + ledger appendix.

export type EvidenceGrade = "PROVEN" | "TRACED" | "LEAD" | "UNVERIFIED";
export type ReportSeverity = "critical" | "high" | "medium" | "low" | "info";
export type AuditStatus = "completed" | "partial" | "blocked" | "failed";

export interface ReportFinding {
  id: string;
  phase: "recon" | "anon" | "isolation" | "mass_assignment" | "internals" | "storage" | "secrets" | "auth" | "web" | "deps" | "dns" | "ai" | "egress" | "firebase";
  title: string;
  object: string;
  grade: EvidenceGrade;
  severity: ReportSeverity;
  hardCapApplied?: string;
  cwe: string;
  authRequired: "none" | "user" | "tenant_member" | "admin" | "unknown";
  exposure: "public" | "cross_account" | "cross_tenant" | "internal" | "repo";
  dataSensitivity: "high" | "medium" | "low" | "none";
  impact: string;
  rowCountEstimate?: number;
  reproductionCurl?: string;
  correlationIds: string[];
  remediation?: string;
}

export interface ScopeAppendix {
  authorized: boolean;
  authorizedAt: string;
  windowStart: string;
  windowEnd: string;
  environment: string;
  allowedActions: string[];
  maxRequests: number;
  maxRps: number;
  ledgerHead?: { seq: number; sha256: string };
}

export interface CheckBreakdown {
  completedChecks: string[];
  failedChecks: string[];
  blockedChecks: string[];
  notPerformedChecks: string[];
  confirmedVulnerabilities: number;
  unverifiedPotentialFindings: number;
}

export interface AuditReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  auditStatus: AuditStatus;
  authRequirement: "required" | "not_required" | "unknown";
  phasesRun?: ReportFinding["phase"][];
  executiveSummary: {
    headline: string;
    strangerCanRead: number;
    crossAccountLeaks: number;
    massAssignmentVulns: number;
    exposedSecrets: number;
    businessImpact: string;
    topFindings: { id: string; severity: ReportSeverity; grade: EvidenceGrade; title: string; object: string }[];
  };
  checkBreakdown: CheckBreakdown;
  counts: {
    total: number;
    bySeverity: Record<ReportSeverity, number>;
    byGrade: Record<EvidenceGrade, number>;
  };
  findings: ReportFinding[];
  notTested: string[];
  nextSteps: string[];
  appendix: ScopeAppendix;
}
