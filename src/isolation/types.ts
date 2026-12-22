// Phase 5 result and configuration types. Like Phase 4, the report holds verdicts, counts, column names,
// fingerprints, and env-var curl lines — never raw tokens, keys, or row values from any account.

export const ROLE_NAMES = ["anon", "user_a", "user_b", "admin_test_org", "tenant_2"] as const;
export type RoleName = (typeof ROLE_NAMES)[number];

export const DEFAULT_ROLE_ENV: Readonly<Record<RoleName, string>> = {
  anon: "ANON_KEY",
  user_a: "USER_A_TOKEN",
  user_b: "USER_B_TOKEN",
  admin_test_org: "ADMIN_TOKEN",
  tenant_2: "TENANT_2_TOKEN",
};

export type ProbeKind = "horizontal_idor" | "vertical_privilege" | "tenant_boundary" | "direct_api_bypass";

/**
 * LEAKED        the attacking role accessed data or an admin route it must not reach.
 * BLOCKED       the server accepted the attacking role's credential and denied access (or returned no matching canary record).
 * INCONCLUSIVE  credential rejected, owner baseline failed/empty, rate limit, server error, HTML fallback, or transport failure.
 */
export type ProbeVerdict = "LEAKED" | "BLOCKED" | "INCONCLUSIVE";

export type ProbeOutcome =
  | "cross_account_rows"
  | "admin_data_returned"
  | "bypass_rows"
  | "empty"
  | "permission_denied"
  | "unauthorized"
  | "not_found"
  | "method_not_allowed"
  | "needs_arguments"
  | "read_only_refused"
  | "key_rejected"
  | "baseline_failed"
  | "baseline_empty"
  | "bad_request"
  | "rate_limited"
  | "server_error"
  | "not_json"
  | "html_fallback"
  | "redirect"
  | "unexpected_shape"
  | "unexpected_status"
  | "failed"
  | "not_reached";

export interface ResolvedRole {
  role: RoleName;
  /** Env var name used in curl reproductions (e.g. USER_A_TOKEN). */
  envVar: string;
  /** User JWT or session bearer token (memory only; never written to disk). Absent for anon using apikey only. */
  token?: string;
  /** Publishable Supabase apikey sent alongside the bearer token (memory only). */
  apiKey?: string;
  /** 12-char SHA-256 fingerprint of the active credential for this role. */
  fingerprint: string;
  format: "jwt" | "sb_publishable" | "bearer";
  /** Optional URL that returns 2xx for this role when valid (for custom non-PostgREST APIs). */
  controlUrl?: string;
}

export interface HorizontalTarget {
  name: string;
  /** Full HTTPS URL or table config. Provide `url` for custom APIs, or `table` + `idColumn` + `ownerId` for PostgREST. */
  url?: string;
  table?: string;
  schema?: string;
  idColumn?: string;
  ownerId?: string;
  /** Owner role whose canary record is requested. Defaults to user_b. */
  ownerRole?: RoleName;
  /** Intruder role attempting the read. Defaults to user_a. */
  attackerRole?: RoleName;
  /** Optional embedded relation select (e.g. "*,items(*)"), each embed limited automatically. */
  select?: string;
}

export interface VerticalTarget {
  name: string;
  /** Full HTTPS URL to probe. For PostgREST tables/RPCs, supply url or table/rpc. */
  url?: string;
  table?: string;
  rpc?: string;
  schema?: string;
  /** Role expected to have access (for baseline verification). Defaults to admin_test_org if configured. */
  adminRole?: RoleName;
  /** Roles that must NOT access this target. Defaults to ["user_a"]. */
  attackerRoles?: RoleName[];
}

export interface TenantTarget {
  name: string;
  url?: string;
  table?: string;
  schema?: string;
  idColumn?: string;
  tenantColumn?: string;
  tenantId?: string;
  ownerId?: string;
  /** Member role of org 2 (baseline). Defaults to tenant_2. */
  ownerRole?: RoleName;
  /** Member role of org 1 (attacker). Defaults to user_a. */
  attackerRole?: RoleName;
}

export interface BypassTarget {
  name: string;
  /** Full HTTPS URL of a UI-hidden backend endpoint or PostgREST path. */
  url: string;
  schema?: string;
  /** Roles to replay the direct backend call with. Defaults to ["user_a"]. */
  attackerRoles?: RoleName[];
  /** Optional expected privileged role for baseline comparison. */
  baselineRole?: RoleName;
  note?: string;
}

export interface IsolationConfig {
  /** Base URL of the Supabase project (https://<ref>.supabase.co) when probing PostgREST tables/RPCs. */
  supabaseUrl?: string;
  /** Publishable Supabase key (memory only). Resolved from `anonKeyEnv` when loaded from JSON. */
  anonKey?: string;
  anonKeyEnv?: string;
  roles: Partial<Record<RoleName, ResolvedRole>>;
  horizontal: HorizontalTarget[];
  vertical: VerticalTarget[];
  tenant: TenantTarget[];
  bypass: BypassTarget[];
  /** Phase 6 update-only field injection probes. Every target must be a declared canary row. */
  massAssignment: MassAssignmentTarget[];
  /** Whether to also run reverse horizontal/tenant probes (user_b -> user_a / tenant_2 -> user_a) when IDs are provided. */
  checkPostureNotes?: string;
}

export interface MassAssignmentTarget {
  name: string;
  projectRef: string;
  table: string;
  idColumn: string;
  recordId: string;
  ownerColumn: string;
  ownerId: string;
  actorRole: RoleName;
  restoreRole: RoleName;
  /** Explicit operator-supplied values. Values are sent only to this declared canary row and never written to reports. */
  injected: Record<string, unknown>;
}

export interface RoleControl {
  role: RoleName;
  status: "accepted" | "rejected" | "unknown" | "missing";
  httpStatus: number | null;
  fingerprint?: string;
  format?: ResolvedRole["format"];
  envVar: string;
  correlationId?: string;
  note?: string;
}

export interface BaselineResult {
  role: RoleName;
  ok: boolean;
  httpStatus: number | null;
  returned: number | null;
  correlationId: string;
  note?: string;
}

export interface ProbeReproduction {
  curl: string;
  verdict: string;
  expect: string;
}

export interface ProbeResult {
  kind: ProbeKind;
  name: string;
  target: string;
  attackerRole: RoleName;
  ownerRole?: RoleName;
  verdict: ProbeVerdict;
  outcome: ProbeOutcome;
  code?: string;
  httpStatus: number | null;
  returned: number | null;
  /** true when attacker returned the exact same canary record ID(s) seen in the owner baseline. */
  matchedOwnerRecord?: boolean;
  baseline?: BaselineResult;
  columns?: string[];
  caveat?: string;
  correlationIds: string[];
  reproduction?: ProbeReproduction;
  source?: "config" | "inventory";
}

export interface IsolationReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  complete: boolean;
  aborted?: { code: string; message: string };
  requests: { attempted: number; cap: number };
  ledgerHead?: { seq: number; sha256: string };
  roles: RoleControl[];
  summary: {
    tested: number;
    leaked: number;
    blocked: number;
    inconclusive: number;
    byKind: Record<ProbeKind, { tested: number; leaked: number; blocked: number; inconclusive: number }>;
  };
  results: ProbeResult[];
  notTested: string[];
}
