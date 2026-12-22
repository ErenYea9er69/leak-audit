// Phase 12: Fix, retest, and CI types.

import type { ReportFinding, ReportSeverity } from "../report/types.js";

export interface FixPatch {
  findingId: string;
  phase: ReportFinding["phase"];
  severity: ReportSeverity;
  cwe: string;
  object: string;
  title: string;
  kind: "sql" | "rotation_checklist" | "config_guidance";
  patch: string;
  regressionTest: string;
}

export interface FixPlan {
  schema: 1;
  tool: string;
  generatedAt: string;
  patches: FixPatch[];
  combinedMigrationSql: string;
  prMarkdown: string;
}

export type RetestStatus = "FIXED" | "STILL_OPEN" | "NEW" | "INCONCLUSIVE";

export interface RetestDiffEntry {
  key: string;
  status: RetestStatus;
  phase: ReportFinding["phase"];
  object: string;
  cwe: string;
  severity: ReportSeverity;
  title: string;
}

export interface RetestDiff {
  schema: 1;
  beforeGeneratedAt: string;
  afterGeneratedAt: string;
  summary: {
    fixed: number;
    stillOpen: number;
    newFindings: number;
    inconclusive: number;
    regressed: boolean;
  };
  entries: RetestDiffEntry[];
}
