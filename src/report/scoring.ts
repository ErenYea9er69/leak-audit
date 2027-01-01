import type { EvidenceGrade, ReportFinding, ReportSeverity } from "./types.js";

// Severity engine: data sensitivity × exposure × auth required, with hard caps:
//   - live/still-present secret OR proven cross-tenant/cross-account read => critical
// Maps each finding category/code to its canonical CWE.

const SEVERITY_RANK: Readonly<Record<ReportSeverity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function scoreSeverity(input: {
  dataSensitivity: ReportFinding["dataSensitivity"];
  exposure: ReportFinding["exposure"];
  authRequired: ReportFinding["authRequired"];
  grade: EvidenceGrade;
  isLiveSecret?: boolean;
  isProvenCrossTenant?: boolean;
  floor?: ReportSeverity;
}): { severity: ReportSeverity; hardCapApplied?: string } {
  let score = 0;
  if (input.dataSensitivity === "high") score += 3;
  else if (input.dataSensitivity === "medium") score += 2;
  else if (input.dataSensitivity === "low") score += 1;

  if (input.exposure === "public" || input.exposure === "cross_tenant") score += 2;
  else if (input.exposure === "cross_account" || input.exposure === "repo") score += 1;

  if (input.authRequired === "none") score += 1;

  let severity: ReportSeverity =
    score >= 5 ? "critical" : score >= 4 ? "high" : score >= 2 ? "medium" : score >= 1 ? "low" : "info";

  if (input.floor !== undefined && SEVERITY_RANK[input.floor] > SEVERITY_RANK[severity]) {
    severity = input.floor;
  }

  if (input.isLiveSecret === true) {
    return { severity: "critical", hardCapApplied: "still-present/exposed secret credential" };
  }
  if (input.isProvenCrossTenant === true && input.grade === "PROVEN") {
    return { severity: "critical", hardCapApplied: "proven cross-tenant/cross-account read" };
  }

  return { severity };
}

export function cweForPhaseCode(phase: ReportFinding["phase"], code: string): string {
  if (phase === "firebase") {
    if (code.includes("bucket")) return "CWE-538";
    return "CWE-862";
  }
  if (phase === "anon") return "CWE-862"; // Missing Authorization
  if (phase === "isolation") {
    if (code === "vertical_privilege") return "CWE-269"; // Improper Privilege Management
    return "CWE-639"; // Authorization Bypass Through User-Controlled Key
  }
  if (phase === "mass_assignment") return "CWE-915"; // Improperly Controlled Modification of Dynamically-Determined Object Attributes
  if (phase === "secrets") return "CWE-798"; // Use of Hard-coded Credentials
  if (phase === "storage") {
    if (code.includes("public") || code.includes("select")) return "CWE-200"; // Exposure of Sensitive Information
    return "CWE-732"; // Incorrect Permission Assignment for Critical Resource
  }
  if (phase === "internals") {
    if (code === "0013" || code === "0007") return "CWE-862";
    if (code === "0010" || code === "0016") return "CWE-862";
    if (code === "0011") return "CWE-426";
    if (code.includes("secret")) return "CWE-798";
    return "CWE-284";
  }
  if (phase === "auth") {
    if (code.includes("httponly")) return "CWE-1004";
    if (code.includes("secure")) return "CWE-614";
    if (code.includes("samesite")) return "CWE-352";
    if (code.includes("cache")) return "CWE-524";
    if (code.includes("jwt")) return "CWE-347";
    if (code.includes("rate_limit")) return "CWE-307";
    return "CWE-862";
  }
  if (phase === "web") {
    if (code.includes("cors")) return "CWE-942";
    if (code.includes("hsts")) return "CWE-319";
    if (code.includes("frame")) return "CWE-1021";
    if (code.includes("csp")) return "CWE-693";
    return "CWE-16";
  }
  if (phase === "deps") {
    if (code.includes("script")) return "CWE-506";
    if (code.includes("action")) return "CWE-829";
    if (code.includes("permission")) return "CWE-250";
    if (code.includes("middleware")) return "CWE-862";
    return "CWE-1395";
  }
  if (phase === "dns") {
    if (code.includes("spf") || code.includes("dmarc")) return "CWE-290";
    if (code.includes("cname")) return "CWE-350";
    if (code.includes("tls_expired") || code.includes("tls_expiring")) return "CWE-298";
    if (code.includes("tls_weak")) return "CWE-327";
    return "CWE-295";
  }
  if (phase === "ai") {
    if (code.includes("html")) return "CWE-79";
    if (code.includes("poison")) return "CWE-74";
    if (code.includes("dcr")) return "CWE-287";
    if (code.includes("quota")) return "CWE-770";
    return "CWE-306";
  }
  if (phase === "egress") {
    if (code.includes("pii")) return "CWE-359";
    if (code.includes("scope")) return "CWE-250";
    if (code.includes("stale")) return "CWE-269";
    return "CWE-200";
  }
  return "CWE-200";
}

export const severityRank = (s: ReportSeverity): number => SEVERITY_RANK[s];
