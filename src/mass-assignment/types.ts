import type { RoleName } from "../isolation/types.js";

export type FieldInjectionVerdict = "PERSISTED" | "NOT_PERSISTED" | "INCONCLUSIVE";
export type MassAssignmentVerdict = "VULNERABLE" | "PROTECTED" | "INCONCLUSIVE";

export interface FieldInjectionResult {
  field: string;
  verdict: FieldInjectionVerdict;
}

export interface MassAssignmentResult {
  name: string;
  target: string;
  actorRole: RoleName;
  verdict: MassAssignmentVerdict;
  writeStatus: number | null;
  verifyStatus: number | null;
  fields: FieldInjectionResult[];
  cleanup: "restored" | "unchanged" | "failed" | "unknown";
  correlationIds: string[];
  caveat?: string;
}

export interface ExposureFieldResult {
  schema: string;
  table: string;
  field: string;
  sensitive: boolean;
  categories: string[];
  bundleReference: "found" | "not_found" | "not_checked";
}

export interface MassAssignmentReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  complete: boolean;
  requests: { attempted: number; cap: number };
  ledgerHead?: { seq: number; sha256: string };
  summary: { tested: number; vulnerable: number; protected: number; inconclusive: number };
  results: MassAssignmentResult[];
  exposure: ExposureFieldResult[];
  notTested: string[];
}
