// Phase 7: Supabase internals (R) types.
// Covers advisor ingest, RLS coverage, policy logic, view bypass, SECURITY DEFINER functions,
// grant hygiene, secret-key server path audit, and Phase 4 empty-table cross-referencing.

export type InternalsSeverity = "critical" | "high" | "medium" | "low" | "info";

export type InternalsCategory =
  | "advisor"
  | "rls_coverage"
  | "policy_logic"
  | "view_bypass"
  | "definer_function"
  | "grant_hygiene"
  | "secret_key_path";

export interface InternalsFinding {
  id: string;
  category: InternalsCategory;
  severity: InternalsSeverity;
  code: string;
  title: string;
  object: string;
  detail: string;
  file?: string;
  line?: number;
  remediation?: string;
}

export interface AdvisorLintInput {
  name?: string;
  title?: string;
  level?: string;
  facing?: string;
  categories?: string[];
  description?: string;
  detail?: string;
  remediation?: string;
  metadata?: Record<string, unknown>;
  cache_key?: string;
  code?: string;
}

export interface RlsCoverageEntry {
  schema: string;
  table: string;
  rlsEnabled: boolean;
  rlsForced: boolean;
  operations: {
    select: boolean;
    insert: boolean;
    update: boolean;
    delete: boolean;
  };
  missingOperations: ("SELECT" | "INSERT" | "UPDATE" | "DELETE")[];
  policyCount: number;
  /** Defined only when live ACL evidence was included in the catalog snapshot. */
  anonSelectable?: boolean;
  authenticatedSelectable?: boolean;
  grantsKnown?: boolean;
  file?: string;
}

export interface ViewEntry {
  schema: string;
  name: string;
  materialized: boolean;
  securityInvoker: boolean;
  revokedFromPublicApi: boolean;
  /** Live catalog flag. False means no anon/authenticated SELECT grant plus schema USAGE was found. */
  dataApiSelectable?: boolean;
  file?: string;
  line?: number;
}

export interface FunctionEntry {
  schema: string;
  name: string;
  identityArguments?: string;
  /** PostgreSQL volatility contract. Unknown is never eligible for a read-only POST probe. */
  volatility?: "IMMUTABLE" | "STABLE" | "VOLATILE" | "UNKNOWN";
  /** True only for SETOF/TABLE-returning functions, which can be capped with PostgREST limit. */
  returnsRows?: boolean;
  securityDefiner: boolean;
  searchPathPinned: boolean;
  searchPath?: string;
  grantedTo: string[];
  revokedFrom: string[];
  file?: string;
  line?: number;
}

export interface GrantEntry {
  objectKind: "table" | "view" | "sequence" | "function" | "schema" | "default";
  object: string;
  privileges: string[];
  grantee: string;
  /** true when PostgreSQL has_*_privilege() confirms effective access, including inherited roles and PUBLIC. */
  effective?: boolean;
  file?: string;
  line?: number;
}

export interface SecretKeyPathEntry {
  file: string;
  line: number;
  kind: "service_role_env" | "supabase_secret_env" | "sb_secret_literal" | "admin_client";
  hasAuthzCheck: boolean;
  authzSignals: string[];
}

export interface AnonCrossRef {
  schema: string;
  table: string;
  anonVerdict: string;
  anonOutcome: string;
  rlsEnabled: boolean | "unknown";
  hasSelectPolicy: boolean | "unknown";
  explanation: string;
}

export interface SqlFileInput {
  name: string;
  content: string;
}

export interface SourceFileInput {
  name: string;
  content: string;
}

export interface InternalsReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  inputs: {
    advisorLints: number;
    sqlFiles: number;
    serverFiles: number;
    anonReportProvided: boolean;
    liveCatalogProvided?: boolean;
  };
  catalogSnapshot?: {
    capturedAt?: string;
    database?: string;
    serverVersion?: string;
    transactionReadOnly?: boolean;
    targetIndependentlyVerified: false;
  };
  summary: {
    totalFindings: number;
    bySeverity: Record<InternalsSeverity, number>;
    byCategory: Record<InternalsCategory, number>;
    tablesScanned: number;
    tablesWithoutRls: number;
    tablesMissingPolicies: number;
    viewsMissingSecurityInvoker: number;
    exposedMaterializedViews: number;
    definerFunctionsUnpinned: number;
    uncheckedSecretKeyPaths: number;
  };
  rlsCoverage: RlsCoverageEntry[];
  views: ViewEntry[];
  functions: FunctionEntry[];
  grants: GrantEntry[];
  secretKeyPaths: SecretKeyPathEntry[];
  anonCrossRef: AnonCrossRef[];
  findings: InternalsFinding[];
  notTested: string[];
}
