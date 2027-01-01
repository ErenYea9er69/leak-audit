import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { z } from "zod";
import type { AnonReport } from "../anon/types.js";
import { ActionNotAllowedError, InvalidRequestError, OutOfScopeError, ScopeInvalidError, StrangerTestError, TransportError, UsageError } from "../errors.js";
import { DEFAULT_ROLE_ENV, type IsolationConfig, type ResolvedRole, type RoleName } from "../isolation/types.js";
import { createPinnedTransport } from "../pinned.js";
import { HOSTNAME_RE } from "../platform.js";
import { classifyKey, fingerprint12 } from "../recon/keys.js";
import type { Inventory } from "../recon/inventory.js";
import { isPublicAddress, resolveAll } from "../resolve.js";
import { assertWindowOpen, engagementId, type Scope, type TempAccountsPolicy } from "../scope.js";
import { isUrlInScope } from "../security/auth-context.js";
import { detectWafChallenge, hasWafChallengeHeaders } from "../security/waf.js";
export { detectWafChallenge, hasWafChallengeHeaders };

const PROTECTED_ROUTE_RE = /\/(?:admin|internal|staff|dashboard|account|settings|profile|billing|orders|invoices|messages|projects|teams|api\/me|api\/private)\b/i;
const AUTH_ENDPOINT_RE = /\/(?:login|signin|sign-in|signup|sign-up|register|auth\/(?:login|signup|token|session))\b/i;
// Defensive guard: cleanup requests must never target client audit logs, security events, or ledger records.
const FORBIDDEN_DELETE_PATH_RE = /\/(?:logs?|audit[_-]?logs?|security[_-]?(?:logs?|events?|records?)|event[_-]?logs?|ledger|activity[_-]?logs?|history)\b/i;

export const TempAuthConfigFileSchema = z.strictObject({
  max_accounts: z.number().int().min(1).max(2).default(2),
  email_domain: z.string().max(253).regex(HOSTNAME_RE, "lowercase DNS domain name"),
  signup_url: z.string().url().max(500),
  login_url: z.string().url().max(500).optional(),
  logout_url: z.string().url().max(500).optional(),
  delete_url: z.string().url().max(500).optional(),
  delete_method: z.enum(["DELETE", "POST"]).default("DELETE"),
  profile_url: z.string().url().max(500).optional(),
  test_data_create_url: z.string().url().max(500).optional(),
  test_data_delete_url: z.string().url().max(500).optional(),
  cleanup_token_env: z.string().regex(/^[A-Z_][A-Z0-9_]{0,63}$/).optional(),
  token_json_path: z.string().regex(/^[a-zA-Z0-9_.-]{1,80}$/).optional(),
  account_id_json_path: z.string().regex(/^[a-zA-Z0-9_.-]{1,80}$/).optional(),
});

export function loadTempAuthConfig(path: string): TempAccountsPolicy {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(resolve(path), "utf8"));
  } catch (e) {
    throw new ScopeInvalidError(`cannot load temp auth config ${path}: ${(e as Error).message}`);
  }
  const parsed = TempAuthConfigFileSchema.safeParse(raw);
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
    throw new ScopeInvalidError(`invalid temp auth config: ${details}`);
  }
  return parsed.data;
}

export type AccessClassification =
  | "application_auth_wall"
  | "waf_challenge"
  | "authorization_failure"
  | "application_access_denial"
  | "network_or_server_failure";

export interface AccessClassificationEntry {
  path: string;
  source: "backend" | "web" | "inventory";
  status: number | null;
  classification: AccessClassification;
  detail: string;
}

export interface AuthRequirementAssessment {
  auditStatus: "clear" | "auth_required" | "blocked" | "degraded";
  authRequirement: "required" | "not_required" | "unknown";
  needsAuthentication: boolean | "unknown";
  reasons: string[];
  protectedRoutes: string[];
  blockedPaths: string[];
  authEndpointsFound: string[];
  unauthenticatedStatuses: { unauthorized: number; forbidden: number };
  wafChallengeDetected?: boolean;
  classifications: AccessClassificationEntry[];
  nextSteps: string[];
}

export interface AuthDetectionInput {
  targetOrigin: string;
  inventory?: Inventory;
  anon?: AnonReport;
  webObservations?: readonly { path: string; headStatus: number | null; optionsStatus: number | null; headerNames?: readonly string[] }[];
  browserApiRoutes?: readonly string[];
}

export function classifyAccessResponse(params: {
  path: string;
  source: "backend" | "web";
  status: number | null;
  headerNames?: readonly string[];
}): AccessClassificationEntry | null {
  const hdrs = (params.headerNames ?? []).map((h) => h.toLowerCase());
  const waf = detectWafChallenge(hdrs, params.status);
  if (waf.detected) {
    return {
      path: params.path,
      source: params.source,
      status: params.status,
      classification: "waf_challenge",
      detail: `Hosting/WAF anti-bot challenge (${waf.provider ?? "unknown"}, header ${waf.matchedHeader ?? "?"}) on ${params.path} (HTTP ${params.status ?? "?"}) prevented reaching the application. Authentication requirements cannot be determined.`,
    };
  }
  if (params.status === 429) {
    return {
      path: params.path,
      source: params.source,
      status: 429,
      classification: "network_or_server_failure",
      detail: `Rate limit (HTTP 429 Too Many Requests) on ${params.path} prevented completing this check. Authentication requirements cannot be determined from this response.`,
    };
  }
  if (params.status === null || params.status >= 500 || params.status === 0) {
    return {
      path: params.path,
      source: params.source,
      status: params.status,
      classification: "network_or_server_failure",
      detail: `Network or server failure on ${params.path} (HTTP ${params.status ?? "unreachable"}). Authentication requirements cannot be determined from this response.`,
    };
  }
  if (params.status === 401) {
    return {
      path: params.path,
      source: params.source,
      status: params.status,
      classification: "application_auth_wall",
      detail: `HTTP 401 Unauthorized on ${params.path} indicates an application authentication wall.`,
    };
  }
  if (params.status === 403) {
    return {
      path: params.path,
      source: params.source,
      status: params.status,
      classification: params.source === "backend" ? "authorization_failure" : "application_access_denial",
      detail: params.source === "backend"
        ? `HTTP 403 Forbidden on backend resource ${params.path} indicates an authorization/policy denial.`
        : `HTTP 403 Forbidden on web route ${params.path} indicates an application-level access denial (no WAF challenge headers observed).`,
    };
  }
  return null;
}

export function detectAuthRequirement(input: AuthDetectionInput): AuthRequirementAssessment {
  const origin = new URL(input.targetOrigin).origin;
  const reasons: string[] = [];
  const protectedRoutes = new Set<string>();
  const blockedPaths = new Set<string>();
  const authEndpointsFound = new Set<string>();
  const classifications: AccessClassificationEntry[] = [];
  const nextSteps: string[] = [];
  let unauthorized = 0;
  let forbidden = 0;
  let wafChallengeDetected = false;
  let serverFailureDetected = false;
  let webUnauthorized = 0;
  let webForbidden = 0;

  if (input.anon !== undefined) {
    for (const proj of input.anon.projects) {
      for (const r of proj.results) {
        const path = `${proj.ref}.${r.name}`;
        if (r.httpStatus === 401 || r.outcome === "unauthorized") {
          unauthorized++;
          protectedRoutes.add(path);
          const entry = classifyAccessResponse({ path, source: "backend", status: r.httpStatus ?? 401 });
          if (entry) classifications.push(entry);
        } else if (r.httpStatus === 403 || r.outcome === "permission_denied") {
          forbidden++;
          protectedRoutes.add(path);
          const entry = classifyAccessResponse({ path, source: "backend", status: r.httpStatus ?? 403 });
          if (entry) classifications.push(entry);
        } else if (r.outcome === "server_error" || (r.httpStatus !== null && r.httpStatus >= 500)) {
          serverFailureDetected = true;
          const entry = classifyAccessResponse({ path, source: "backend", status: r.httpStatus });
          if (entry) classifications.push(entry);
        }
      }
    }
    if (unauthorized > 0) reasons.push(`${unauthorized} backend resource(s) returned HTTP 401 Unauthorized without login.`);
    if (forbidden > 0) reasons.push(`${forbidden} backend resource(s) returned HTTP 403 Forbidden without login.`);
  }

  const invObs = input.inventory?.blockedByWaf
    ? [{
        path: input.inventory.page.url.startsWith("/") ? input.inventory.page.url : "/",
        headStatus: input.inventory.page.status,
        optionsStatus: null,
        headerNames: input.inventory.page.headerNames ?? [],
      }]
    : [];
  const allWebObs = [...(input.webObservations ?? []), ...invObs];

  for (const obs of allWebObs) {
    const hdrs = (obs.headerNames ?? []).map((h) => h.toLowerCase());
    if (hasWafChallengeHeaders(hdrs, obs.headStatus ?? obs.optionsStatus)) {
      wafChallengeDetected = true;
      blockedPaths.add(`${origin}${obs.path}`);
      const entry = classifyAccessResponse({
        path: `${origin}${obs.path}`,
        source: "web",
        status: obs.headStatus ?? obs.optionsStatus,
        headerNames: hdrs,
      });
      if (entry) {
        classifications.push(entry);
        reasons.push(entry.detail);
      }
      continue;
    }
    const status = obs.headStatus === 401 || obs.optionsStatus === 401
      ? 401
      : obs.headStatus === 403 || obs.optionsStatus === 403
        ? 403
        : obs.headStatus === 429 || obs.optionsStatus === 429
          ? 429
          : obs.headStatus === null && obs.optionsStatus === null
            ? null
            : (obs.headStatus !== null && obs.headStatus >= 500) || (obs.optionsStatus !== null && obs.optionsStatus >= 500)
              ? Math.max(obs.headStatus ?? 0, obs.optionsStatus ?? 0)
              : null;
    if (status === 401) {
      unauthorized++;
      webUnauthorized++;
      protectedRoutes.add(`${origin}${obs.path}`);
      const entry = classifyAccessResponse({ path: `${origin}${obs.path}`, source: "web", status: 401, headerNames: hdrs });
      if (entry) classifications.push(entry);
    } else if (status === 403) {
      forbidden++;
      webForbidden++;
      protectedRoutes.add(`${origin}${obs.path}`);
      const entry = classifyAccessResponse({ path: `${origin}${obs.path}`, source: "web", status: 403, headerNames: hdrs });
      if (entry) classifications.push(entry);
    } else if (status === 429 || (status !== null && status >= 500) || (obs.headStatus === null && obs.optionsStatus === null)) {
      serverFailureDetected = true;
      const entry = classifyAccessResponse({ path: `${origin}${obs.path}`, source: "web", status, headerNames: hdrs });
      if (entry) {
        classifications.push(entry);
        reasons.push(entry.detail);
      }
    }
  }
  if (webUnauthorized > 0) reasons.push(`${webUnauthorized} web route(s) returned HTTP 401 Unauthorized without login.`);
  if (webForbidden > 0) reasons.push(`${webForbidden} web route(s) returned HTTP 403 Forbidden without login.`);

  const candidatePaths: string[] = [
    ...(input.inventory?.routes.pages ?? []).map((p) => `${origin}${p.path.startsWith("/") ? "" : "/"}${p.path}`),
    ...(input.inventory?.routes.apiPaths ?? []).map((p) => `${origin}${p.path.startsWith("/") ? "" : "/"}${p.path}`),
    ...(input.inventory?.routes.robotsDisallow ?? []).map((p) => `${origin}${p.startsWith("/") ? "" : "/"}${p}`),
    ...(input.browserApiRoutes ?? []),
  ];

  for (const url of candidatePaths) {
    if (AUTH_ENDPOINT_RE.test(url)) authEndpointsFound.add(url);
    if (PROTECTED_ROUTE_RE.test(url)) protectedRoutes.add(url);
  }

  if (authEndpointsFound.size > 0) {
    reasons.push(`Discovered ${authEndpointsFound.size} login/signup endpoint(s) indicating authenticated features.`);
  }
  if (protectedRoutes.size > 0 && unauthorized === 0 && forbidden === 0) {
    reasons.push(`Discovered ${protectedRoutes.size} protected/private route hint(s) in unauthenticated inventory.`);
  }

  const hasConfirmedAuthNeed = unauthorized > 0 || forbidden > 0 || protectedRoutes.size > 0 || authEndpointsFound.size > 0;

  // WAF challenge prevents observing the real app: never claim auth is unnecessary.
  if (wafChallengeDetected && !hasConfirmedAuthNeed) {
    nextSteps.push("Request an authorized audit allowlist or bypass rule from the target owner (do not bypass WAF/anti-bot protections).");
    nextSteps.push("Alternatively, request a staging or preview URL without anti-bot restrictions.");
    nextSteps.push("Resume the audit using the preserved evidence once application access is available.");
    return {
      auditStatus: "blocked",
      authRequirement: "unknown",
      needsAuthentication: "unknown",
      reasons,
      protectedRoutes: [...protectedRoutes].slice(0, 50),
      blockedPaths: [...blockedPaths].slice(0, 50),
      authEndpointsFound: [...authEndpointsFound].slice(0, 20),
      unauthenticatedStatuses: { unauthorized, forbidden },
      wafChallengeDetected: true,
      classifications,
      nextSteps,
    };
  }

  if (wafChallengeDetected) {
    nextSteps.push("Some endpoints are blocked by a WAF/anti-bot challenge; request an authorized allowlist or unrestricted staging URL to complete coverage.");
  }

  if (hasConfirmedAuthNeed) {
    nextSteps.push("Public testing is complete. Authenticated testing requires two accounts. Please provide Account A and Account B through the secure credential input.");
    nextSteps.push("Or explicitly authorize temporary test account creation (temp_account_test) in scope.json if registration is supported.");
    return {
      auditStatus: wafChallengeDetected ? "blocked" : "auth_required",
      authRequirement: "required",
      needsAuthentication: true,
      reasons,
      protectedRoutes: [...protectedRoutes].slice(0, 50),
      blockedPaths: [...blockedPaths].slice(0, 50),
      authEndpointsFound: [...authEndpointsFound].slice(0, 20),
      unauthenticatedStatuses: { unauthorized, forbidden },
      ...(wafChallengeDetected ? { wafChallengeDetected: true } : {}),
      classifications,
      nextSteps,
    };
  }

  if (serverFailureDetected) {
    nextSteps.push("Target returned network or server errors; re-run or verify target availability before concluding authentication is unnecessary.");
    return {
      auditStatus: "degraded",
      authRequirement: "unknown",
      needsAuthentication: "unknown",
      reasons,
      protectedRoutes: [],
      blockedPaths: [],
      authEndpointsFound: [],
      unauthenticatedStatuses: { unauthorized, forbidden },
      classifications,
      nextSteps,
    };
  }

  return {
    auditStatus: "clear",
    authRequirement: "not_required",
    needsAuthentication: false,
    reasons,
    protectedRoutes: [],
    blockedPaths: [],
    authEndpointsFound: [],
    unauthenticatedStatuses: { unauthorized, forbidden },
    classifications,
    nextSteps: [],
  };
}

export function resolveClientEnvTokens(env: NodeJS.ProcessEnv = process.env): Partial<Record<RoleName, ResolvedRole>> {
  const roles: Partial<Record<RoleName, ResolvedRole>> = {};
  const roleKeys: readonly RoleName[] = ["user_a", "user_b", "admin_test_org", "tenant_2"];
  for (const role of roleKeys) {
    const envVar = DEFAULT_ROLE_ENV[role];
    const token = env[envVar]?.trim();
    if (!token) continue;
    if (/sb_secret_[A-Za-z0-9_-]{8,}/.test(token)) {
      throw new InvalidRequestError(`${envVar} contains a secret-class key (sb_secret_); refusing to use it for user isolation testing`);
    }
    const info = classifyKey(token, Date.now());
    if (info?.class === "secret") {
      throw new InvalidRequestError(`${envVar} contains a secret-class key (${info.role ?? info.format}); refusing to use it for user isolation testing`);
    }
    roles[role] = {
      role,
      envVar,
      token,
      fingerprint: fingerprint12(token),
      format: info?.format === "jwt" ? "jwt" : "bearer",
    };
  }
  return roles;
}

export interface TempAccountRecord {
  slot: "user_a" | "user_b";
  email: string;
  emailFingerprint: string;
  accountId?: string;
  token: string;
  tokenFingerprint: string;
  createdTestData: Array<{ id: string; deleteUrl: string }>;
}

export interface CleanupVerificationCheck {
  target: string;
  kind: "account" | "session" | "test_data";
  verified: boolean;
  httpStatus: number | null;
  detail: string;
}

export interface CleanupReport {
  attempted: boolean;
  accountsCreated: number;
  accountsDeleted: number;
  accountsUnremoved: Array<{ slot: string; accountId?: string; emailFingerprint: string; reason: string }>;
  sessionsRevoked: number;
  sessionsUnrevoked: Array<{ slot: string; tokenFingerprint: string; reason: string }>;
  testDataDeleted: number;
  testDataUnremoved: Array<{ id: string; url: string; reason: string }>;
  verificationChecks: CleanupVerificationCheck[];
  fullyClean: boolean;
}

export interface ConditionalAuthResult {
  startedUnauthenticated: true;
  assessment: AuthRequirementAssessment;
  strategy: "not_needed" | "client_credentials" | "temp_accounts" | "auth_required_not_authorized" | "blocked_by_waf" | "unknown_server_error";
  authenticatedTestingRan: boolean;
  tempAccountsUsed: number;
  cleanup?: CleanupReport;
  notes: string[];
}

export interface TempAccountLifecycleOptions {
  scope: Scope;
  policy: TempAccountsPolicy;
  transport?: typeof fetch;
  resolveHost?: (host: string) => Promise<readonly string[]>;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
  say?: (line: string) => void;
}

function getByDotPath(obj: unknown, dotPath: string): string | undefined {
  let current: unknown = obj;
  for (const part of dotPath.split(".")) {
    if (typeof current !== "object" || current === null || Array.isArray(current)) return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return typeof current === "string" || typeof current === "number" ? String(current) : undefined;
}

function extractTokenFromBody(json: unknown, explicitPath?: string): string | undefined {
  if (explicitPath !== undefined) return getByDotPath(json, explicitPath);
  for (const path of ["access_token", "session.access_token", "token", "data.access_token", "data.token"]) {
    const value = getByDotPath(json, path);
    if (value && value.length >= 8) return value;
  }
  return undefined;
}

function extractAccountIdFromBody(json: unknown, explicitPath?: string): string | undefined {
  if (explicitPath !== undefined) return getByDotPath(json, explicitPath);
  for (const path of ["user.id", "id", "data.user.id", "data.id", "account_id", "account.id"]) {
    const value = getByDotPath(json, path);
    if (value && value.length > 0) return value;
  }
  return undefined;
}

function assertSafeTempUrl(scope: Scope, rawUrl: string, kind: string): URL {
  const candidate = rawUrl.replace(/\{id\}/g, "placeholder");
  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    throw new UsageError(`temp_accounts.${kind} is not a valid URL`);
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port) {
    throw new InvalidRequestError(`temp_accounts.${kind} must be clean https without credentials or port`);
  }
  if (!isUrlInScope(scope, candidate)) {
    throw new OutOfScopeError(`temp_accounts.${kind} (${u.hostname}) is outside scope.targets`);
  }
  if ((kind === "delete_url" || kind === "test_data_delete_url") && FORBIDDEN_DELETE_PATH_RE.test(u.pathname)) {
    throw new ActionNotAllowedError(`Refusing cleanup URL ${u.pathname}: deleting logs, audit tables, or security records is strictly prohibited`);
  }
  return u;
}

export async function runWithTempAccounts<T>(
  opts: TempAccountLifecycleOptions,
  executeAuthenticated: (
    accounts: readonly TempAccountRecord[],
    isolationRoles: Partial<Record<RoleName, ResolvedRole>>,
  ) => Promise<T>,
): Promise<{ result?: T; error?: unknown; cleanup: CleanupReport; accountsUsed: number }> {
  const { scope, policy } = opts;
  const say = opts.say ?? (() => undefined);
  const env = opts.env ?? process.env;
  const now = opts.now ?? Date.now;

  if (!scope.allowed_actions.includes("temp_account_test")) {
    throw new ActionNotAllowedError(
      'Creating temporary test accounts requires explicit "temp_account_test" permission in scope.allowed_actions',
    );
  }
  assertWindowOpen(scope, now());

  assertSafeTempUrl(scope, policy.signup_url, "signup_url");
  if (policy.login_url) assertSafeTempUrl(scope, policy.login_url, "login_url");
  if (policy.logout_url) assertSafeTempUrl(scope, policy.logout_url, "logout_url");
  if (policy.delete_url) assertSafeTempUrl(scope, policy.delete_url, "delete_url");
  if (policy.profile_url) assertSafeTempUrl(scope, policy.profile_url, "profile_url");
  if (policy.test_data_create_url) assertSafeTempUrl(scope, policy.test_data_create_url, "test_data_create_url");
  if (policy.test_data_delete_url) assertSafeTempUrl(scope, policy.test_data_delete_url, "test_data_delete_url");

  const realNetwork = opts.transport === undefined;
  const transport = opts.transport ?? (createPinnedTransport() as typeof fetch);
  const resolveHost = opts.resolveHost ?? (realNetwork ? resolveAll : undefined);
  const maxAccounts = Math.min(Math.max(policy.max_accounts, 1), 2);
  const engShort = engagementId(scope).slice(0, 8);
  const cleanupToken = policy.cleanup_token_env ? env[policy.cleanup_token_env]?.trim() : undefined;

  const sendSafe = async (urlStr: string, init: RequestInit): Promise<Response> => {
    const u = new URL(urlStr);
    if (u.protocol !== "https:") throw new InvalidRequestError("temporary account lifecycle only allows https");
    if (resolveHost !== undefined) {
      const addresses = await resolveHost(u.hostname);
      if (addresses.length === 0 || addresses.some((a) => !isPublicAddress(a))) {
        throw new OutOfScopeError(`${u.hostname} resolves to a non-public address; refusing connection`);
      }
    }
    return transport(urlStr, { ...init, redirect: "manual", signal: AbortSignal.timeout(15_000) });
  };

  const accounts: TempAccountRecord[] = [];
  const cleanup: CleanupReport = {
    attempted: false,
    accountsCreated: 0,
    accountsDeleted: 0,
    accountsUnremoved: [],
    sessionsRevoked: 0,
    sessionsUnrevoked: [],
    testDataDeleted: 0,
    testDataUnremoved: [],
    verificationChecks: [],
    fullyClean: true,
  };

  let result: T | undefined;
  let execError: unknown;
  const slots: Array<"user_a" | "user_b"> = maxAccounts === 2 ? ["user_a", "user_b"] : ["user_a"];

  try {
    // 1. Provision up to 2 minimal temporary test accounts (low-impact, sequential).
    for (const slot of slots) {
      const nonce = randomBytes(4).toString("hex");
      const email = `audit-${engShort}-${slot}-${nonce}@${policy.email_domain}`;
      const password = `Au!${randomBytes(18).toString("base64url")}`;
      say(`temp-auth         creating temporary account (${slot})`);

      const signupRes = await sendSafe(policy.signup_url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!signupRes.ok) {
        throw new TransportError(`temporary account signup failed for ${slot}: HTTP ${signupRes.status}`);
      }
      const signupJson = (await signupRes.json().catch(() => ({}))) as unknown;
      let token = extractTokenFromBody(signupJson, policy.token_json_path);
      let accountId = extractAccountIdFromBody(signupJson, policy.account_id_json_path);

      if (!token && policy.login_url) {
        const loginRes = await sendSafe(policy.login_url, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ email, password }),
        });
        if (!loginRes.ok) {
          accounts.push({
            slot,
            email,
            emailFingerprint: fingerprint12(email),
            ...(accountId !== undefined ? { accountId } : {}),
            token: "",
            tokenFingerprint: "",
            createdTestData: [],
          });
          cleanup.accountsCreated++;
          throw new TransportError(`temporary account login failed for ${slot}: HTTP ${loginRes.status}`);
        }
        const loginJson = (await loginRes.json().catch(() => ({}))) as unknown;
        token = extractTokenFromBody(loginJson, policy.token_json_path);
        accountId ??= extractAccountIdFromBody(loginJson, policy.account_id_json_path);
      }

      if (!token) {
        accounts.push({
          slot,
          email,
          emailFingerprint: fingerprint12(email),
          ...(accountId !== undefined ? { accountId } : {}),
          token: "",
          tokenFingerprint: "",
          createdTestData: [],
        });
        cleanup.accountsCreated++;
        throw new TransportError(`temporary account signup/login did not return a session token for ${slot}`);
      }

      const record: TempAccountRecord = {
        slot,
        email,
        emailFingerprint: fingerprint12(email),
        ...(accountId !== undefined ? { accountId } : {}),
        token,
        tokenFingerprint: fingerprint12(token),
        createdTestData: [],
      };
      accounts.push(record);
      cleanup.accountsCreated++;

      // Optional single minimal canary record per account for IDOR/isolation verification.
      if (policy.test_data_create_url && policy.test_data_delete_url) {
        const createRes = await sendSafe(policy.test_data_create_url, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ label: `audit-canary-${engShort}-${slot}`, audit_ephemeral: true }),
        });
        if (createRes.ok) {
          const dataJson = (await createRes.json().catch(() => ({}))) as unknown;
          const recordId = extractAccountIdFromBody(dataJson);
          if (recordId) {
            const deleteUrl = policy.test_data_delete_url.includes("{id}")
              ? policy.test_data_delete_url.replace(/\{id\}/g, encodeURIComponent(recordId))
              : `${policy.test_data_delete_url}${policy.test_data_delete_url.includes("?") ? "&" : "?"}id=${encodeURIComponent(recordId)}`;
            record.createdTestData.push({ id: recordId, deleteUrl });
          }
        }
      }
    }

    const isolationRoles: Partial<Record<RoleName, ResolvedRole>> = {};
    for (const acc of accounts) {
      isolationRoles[acc.slot] = {
        role: acc.slot,
        envVar: `TEMP_${acc.slot.toUpperCase()}_TOKEN`,
        token: acc.token,
        fingerprint: acc.tokenFingerprint,
        format: classifyKey(acc.token, now())?.format === "jwt" ? "jwt" : "bearer",
      };
    }

    result = await executeAuthenticated(accounts, isolationRoles);
  } catch (err) {
    execError = err;
  } finally {
    // 2. Guaranteed cleanup of ONLY audit-created data, sessions, and temporary accounts.
    cleanup.attempted = accounts.length > 0;
    for (const acc of accounts) {
      for (const item of acc.createdTestData) {
        try {
          assertSafeTempUrl(scope, item.deleteUrl, "test_data_delete_url");
          const delRes = await sendSafe(item.deleteUrl, {
            method: "DELETE",
            headers: {
              ...(acc.token ? { authorization: `Bearer ${acc.token}` } : {}),
              accept: "application/json",
            },
          });
          if (delRes.ok || delRes.status === 404 || delRes.status === 410) {
            cleanup.testDataDeleted++;
            // Verify deletion via GET.
            const verifyRes = await sendSafe(item.deleteUrl, {
              method: "GET",
              headers: { ...(acc.token ? { authorization: `Bearer ${acc.token}` } : {}) },
            }).catch(() => null);
            const verified = verifyRes === null ? false : verifyRes.status === 404 || verifyRes.status === 410 || verifyRes.status === 401 || verifyRes.status === 403;
            cleanup.verificationChecks.push({
              target: item.deleteUrl,
              kind: "test_data",
              verified,
              httpStatus: verifyRes?.status ?? null,
              detail: verified
                ? `Confirmed temporary record ${item.id} is no longer readable.`
                : `Could not confirm deletion of temporary record ${item.id} (status ${verifyRes?.status ?? "error"}).`,
            });
            if (!verified) {
              cleanup.testDataUnremoved.push({ id: item.id, url: item.deleteUrl, reason: `verification returned HTTP ${verifyRes?.status ?? "error"}` });
            }
          } else {
            cleanup.testDataUnremoved.push({ id: item.id, url: item.deleteUrl, reason: `DELETE returned HTTP ${delRes.status}` });
          }
        } catch (e) {
          cleanup.testDataUnremoved.push({ id: item.id, url: item.deleteUrl, reason: (e as Error).message });
        }
      }

      if (acc.token && policy.logout_url) {
        try {
          const logoutRes = await sendSafe(policy.logout_url, {
            method: "POST",
            headers: { authorization: `Bearer ${acc.token}`, accept: "application/json" },
          });
          if (logoutRes.ok || logoutRes.status === 204 || logoutRes.status === 401) {
            cleanup.sessionsRevoked++;
          } else {
            cleanup.sessionsUnrevoked.push({ slot: acc.slot, tokenFingerprint: acc.tokenFingerprint, reason: `logout returned HTTP ${logoutRes.status}` });
          }
        } catch (e) {
          cleanup.sessionsUnrevoked.push({ slot: acc.slot, tokenFingerprint: acc.tokenFingerprint, reason: (e as Error).message });
        }
      } else if (acc.token) {
        cleanup.sessionsUnrevoked.push({ slot: acc.slot, tokenFingerprint: acc.tokenFingerprint, reason: "no logout_url declared in temp_accounts policy" });
      }

      if (!policy.delete_url) {
        cleanup.accountsUnremoved.push({
          slot: acc.slot,
          ...(acc.accountId !== undefined ? { accountId: acc.accountId } : {}),
          emailFingerprint: acc.emailFingerprint,
          reason: "no delete_url declared in temp_accounts policy; owner must remove account manually",
        });
      } else {
        try {
          const delTarget = policy.delete_url.includes("{id}")
            ? policy.delete_url.replace(/\{id\}/g, encodeURIComponent(acc.accountId ?? ""))
            : policy.delete_url;
          if (policy.delete_url.includes("{id}") && !acc.accountId) {
            cleanup.accountsUnremoved.push({
              slot: acc.slot,
              emailFingerprint: acc.emailFingerprint,
              reason: "signup/login response did not return an account ID required for delete_url",
            });
          } else {
            assertSafeTempUrl(scope, delTarget, "delete_url");
            const bearer = cleanupToken ?? acc.token;
            const delRes = await sendSafe(delTarget, {
              method: policy.delete_method,
              headers: {
                ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
                "content-type": "application/json",
                accept: "application/json",
              },
              ...(policy.delete_method === "POST" || !policy.delete_url.includes("{id}")
                ? { body: JSON.stringify({ ...(acc.accountId ? { id: acc.accountId } : {}), email: acc.email }) }
                : {}),
            });
            if (delRes.ok || delRes.status === 204 || delRes.status === 404 || delRes.status === 410) {
              cleanup.accountsDeleted++;
            } else {
              cleanup.accountsUnremoved.push({
                slot: acc.slot,
                ...(acc.accountId !== undefined ? { accountId: acc.accountId } : {}),
                emailFingerprint: acc.emailFingerprint,
                reason: `account delete returned HTTP ${delRes.status}`,
              });
            }
          }
        } catch (e) {
          cleanup.accountsUnremoved.push({
            slot: acc.slot,
            ...(acc.accountId !== undefined ? { accountId: acc.accountId } : {}),
            emailFingerprint: acc.emailFingerprint,
            reason: (e as Error).message,
          });
        }
      }

      // 3. Verify that the temporary session/account is rejected after deletion/logout.
      if (acc.token && policy.profile_url) {
        try {
          const checkRes = await sendSafe(policy.profile_url, {
            method: "GET",
            headers: { authorization: `Bearer ${acc.token}`, accept: "application/json" },
          });
          const rejected = checkRes.status === 401 || checkRes.status === 403 || checkRes.status === 404;
          cleanup.verificationChecks.push({
            target: policy.profile_url,
            kind: "session",
            verified: rejected,
            httpStatus: checkRes.status,
            detail: rejected
              ? `Temporary ${acc.slot} session is no longer accepted (HTTP ${checkRes.status}).`
              : `WARNING: temporary ${acc.slot} session still accepted after cleanup (HTTP ${checkRes.status})!`,
          });
          if (!rejected) {
            const alreadyUnrevoked = cleanup.sessionsUnrevoked.some((s) => s.slot === acc.slot);
            if (!alreadyUnrevoked) {
              cleanup.sessionsUnrevoked.push({
                slot: acc.slot,
                tokenFingerprint: acc.tokenFingerprint,
                reason: `post-cleanup profile check still returned HTTP ${checkRes.status}`,
              });
            }
          }
        } catch (e) {
          cleanup.verificationChecks.push({
            target: policy.profile_url,
            kind: "session",
            verified: false,
            httpStatus: null,
            detail: `Could not verify ${acc.slot} session invalidation: ${(e as Error).message}`,
          });
        }
      }
    }

    cleanup.fullyClean =
      cleanup.accountsUnremoved.length === 0 &&
      cleanup.sessionsUnrevoked.length === 0 &&
      cleanup.testDataUnremoved.length === 0 &&
      cleanup.verificationChecks.every((c) => c.verified);
  }

  return {
    ...(result !== undefined ? { result } : {}),
    ...(execError !== undefined ? { error: execError } : {}),
    cleanup,
    accountsUsed: accounts.length,
  };
}

export function buildTempAccountIsolationConfig(
  targetOrigin: string,
  protectedRoutes: readonly string[],
  roles: Partial<Record<RoleName, ResolvedRole>>,
  accounts: readonly TempAccountRecord[],
): IsolationConfig {
  const origin = new URL(targetOrigin).origin;
  const horizontal = accounts.flatMap((acc) =>
    acc.createdTestData.map((d) => ({
      name: `temp_canary_${acc.slot}_${d.id}`,
      url: d.deleteUrl,
      ownerRole: acc.slot,
      attackerRole: (acc.slot === "user_a" ? "user_b" : "user_a") as RoleName,
      ownerId: d.id,
    })),
  );
  const bypass = protectedRoutes
    .filter((r) => r.startsWith("https://"))
    .slice(0, 15)
    .map((url, idx) => ({
      name: `protected_route_${idx + 1}`,
      url: url.startsWith("https://") ? url : `${origin}${url}`,
      attackerRoles: ["anon"] as RoleName[],
      baselineRole: "user_a" as RoleName,
    }));

  return {
    roles,
    horizontal: horizontal.filter((h) => roles[h.attackerRole] !== undefined),
    vertical: [],
    tenant: [],
    bypass,
    massAssignment: [],
  };
}

export function summarizeConditionalAuth(ca: ConditionalAuthResult): string {
  const lines = [
    `conditional auth  status=${ca.assessment.auditStatus}, authRequirement=${ca.assessment.authRequirement}, strategy=${ca.strategy}, needsAuth=${String(ca.assessment.needsAuthentication)}, ranAuthenticated=${ca.authenticatedTestingRan}`,
  ];
  if (ca.assessment.reasons.length > 0) lines.push(`  reasons         ${ca.assessment.reasons.join(" ")}`);
  if (ca.assessment.nextSteps.length > 0) lines.push(`  next steps      ${ca.assessment.nextSteps.join(" | ")}`);
  if (ca.cleanup !== undefined) {
    lines.push(
      `  cleanup         created=${ca.cleanup.accountsCreated} deleted=${ca.cleanup.accountsDeleted} unremoved=${ca.cleanup.accountsUnremoved.length} testDataDeleted=${ca.cleanup.testDataDeleted} testDataUnremoved=${ca.cleanup.testDataUnremoved.length} fullyClean=${ca.cleanup.fullyClean}`,
    );
  }
  return lines.join("\n");
}

export function isStrangerAuthError(e: unknown): e is StrangerTestError {
  return e instanceof StrangerTestError;
}
