import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import {
  ActionNotAllowedError,
  AuthorizationMissingError,
  KillSwitchError,
  OutOfScopeError,
  UsageError,
} from "../errors.js";
import { createGuard, type Guard, type GuardOptions } from "../guard.js";
import { hostMatches } from "../platform.js";
import { assertWindowOpen, engagementId, loadScope, type Scope } from "../scope.js";

export interface VerifiedScopeSummary {
  engagementId: string;
  scopePath: string;
  evidenceDir: string;
  killFile: string;
  authorized: boolean;
  authorizedAt: string;
  windowStart: string;
  windowEnd: string;
  windowOpen: boolean;
  environment: Scope["environment"];
  targets: {
    hosts: string[];
    apiBases: string[];
    supabaseProjects: string[];
    firebaseProjects: string[];
    firebaseBuckets: string[];
  };
  allowedActions: string[];
  canaryTables: string[];
  limits: {
    maxRequests: number;
    maxRequestsPerSecond: number;
  };
  remainingRequests: number;
  killSwitchActive: boolean;
}

export interface VerifyScopeOptions {
  requireOpenWindow?: boolean;
  requireNotKilled?: boolean;
  requiredActions?: readonly ("read" | "canary_write" | "temp_account_test")[];
  targetUrl?: string;
  supabaseRef?: string;
  guardOptions?: GuardOptions;
  now?: () => number;
}

export interface VerifiedScopeContext {
  scope: Scope;
  scopePath: string;
  evidenceDir: string;
  killFile: string;
  engagementId: string;
  guard: Guard;
  summary: VerifiedScopeSummary;
}

function normalizeUrlForScopeCheck(rawUrl: string): URL {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new UsageError(`invalid target URL: ${rawUrl}`);
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port) {
    throw new UsageError(`target URL must be a clean https origin/URL without credentials or port: ${rawUrl}`);
  }
  return u;
}

export function isUrlInScope(scope: Scope, rawUrl: string): boolean {
  const u = normalizeUrlForScopeCheck(rawUrl);
  const host = u.hostname.toLowerCase();
  const projectHosts = scope.targets.supabase_projects.map((r) => `${r}.supabase.co`);
  const patterns = [...scope.targets.hosts, ...projectHosts];
  if (patterns.some((p) => hostMatches(host, p))) return true;
  const firebaseProjects = new Set<string>(scope.targets.firebase_projects ?? []);
  const firebaseBuckets = new Set<string>((scope.targets.firebase_buckets ?? []).map((b) => b.toLowerCase()));
  if (firebaseProjects.size > 0 || firebaseBuckets.size > 0) {
    if (host === "firestore.googleapis.com") {
      const m = /^\/v1\/projects\/([a-z0-9-]+)\/databases\/\(default\)\/documents(?:\/|$)/i.exec(u.pathname);
      if (m !== null && firebaseProjects.has(m[1]!.toLowerCase())) return true;
    }
    if (host === "firebasestorage.googleapis.com") {
      const m = /^\/v0\/b\/([^/]+)\/o(?:\/|$)/i.exec(u.pathname);
      if (m !== null) {
        const bucket = decodeURIComponent(m[1]!).toLowerCase();
        if (firebaseBuckets.has(bucket)) return true;
        for (const proj of firebaseProjects) {
          if (bucket === proj || bucket === `${proj}.appspot.com` || bucket === `${proj}.firebasestorage.app`) {
            return true;
          }
        }
      }
    }
  }
  return scope.targets.api_bases.some((b) => {
    const base = new URL(b);
    if (u.origin !== base.origin) return false;
    const prefix = base.pathname.endsWith("/") ? base.pathname : `${base.pathname}/`;
    return u.pathname === base.pathname || u.pathname.startsWith(prefix);
  });
}

/**
 * Derive a default primary target URL strictly from an already-validated scope.
 * Never invents authorization or accepts unapproved hosts.
 */
export function resolveTargetUrlFromScope(scope: Scope, explicitUrl?: string, explicitSupabaseRef?: string): string {
  if (explicitUrl !== undefined) {
    normalizeUrlForScopeCheck(explicitUrl);
    if (!isUrlInScope(scope, explicitUrl)) {
      throw new OutOfScopeError(`${new URL(explicitUrl).hostname} is not declared in scope.targets`);
    }
    return explicitUrl;
  }
  if (explicitSupabaseRef !== undefined) {
    if (!/^[a-z]{20}$/.test(explicitSupabaseRef)) {
      throw new UsageError("supabaseRef must be a 20-letter lowercase project ref");
    }
    if (!scope.targets.supabase_projects.includes(explicitSupabaseRef)) {
      throw new OutOfScopeError(`Supabase project ${explicitSupabaseRef} is not declared in scope.targets.supabase_projects`);
    }
    return `https://${explicitSupabaseRef}.supabase.co`;
  }
  const exactHost = scope.targets.hosts.find((h) => !h.startsWith("*."));
  if (exactHost !== undefined) return `https://${exactHost}`;
  const firstSupabase = scope.targets.supabase_projects[0];
  if (firstSupabase !== undefined) return `https://${firstSupabase}.supabase.co`;
  const firstApiBase = scope.targets.api_bases[0];
  if (firstSupabase === undefined && firstApiBase !== undefined) return firstApiBase;
  throw new UsageError("scope contains no exact host, Supabase project, or api_base to target; specify targetUrl explicitly");
}

/**
 * Single authorization and verification gate for Big Mode CLI and MCP tools.
 * Never creates synthetic/self-check scopes.
 */
export function verifyScopeAuthorization(
  rawScopePath: string,
  opts: VerifyScopeOptions = {},
): VerifiedScopeContext {
  const scopePath = resolve(rawScopePath);
  const scope = loadScope(scopePath);
  const now = opts.now ?? Date.now;
  const nowMs = now();
  const killFile = opts.guardOptions?.killFile ?? join(dirname(scopePath), "STOP");
  const evidenceDir = `${scopePath}.evidence`;
  const killSwitchActive = existsSync(killFile);

  let windowOpen = true;
  try {
    assertWindowOpen(scope, nowMs);
  } catch (e) {
    windowOpen = false;
    if (opts.requireOpenWindow !== false) throw e;
  }

  if (opts.requireNotKilled !== false && killSwitchActive) {
    throw new KillSwitchError(`kill switch engaged: kill file ${killFile} present`);
  }

  if (opts.requiredActions !== undefined) {
    for (const action of opts.requiredActions) {
      if (!scope.allowed_actions.includes(action)) {
        throw new ActionNotAllowedError(`scope does not allow required action "${action}"`);
      }
    }
  }

  if (opts.supabaseRef !== undefined) {
    if (!/^[a-z]{20}$/.test(opts.supabaseRef)) {
      throw new UsageError("supabaseRef must be a 20-letter lowercase project ref");
    }
    if (!scope.targets.supabase_projects.includes(opts.supabaseRef)) {
      throw new OutOfScopeError(`Supabase project ${opts.supabaseRef} is not declared in scope.targets.supabase_projects`);
    }
  }

  if (opts.targetUrl !== undefined) {
    normalizeUrlForScopeCheck(opts.targetUrl);
    if (!isUrlInScope(scope, opts.targetUrl)) {
      throw new OutOfScopeError(`${new URL(opts.targetUrl).hostname} is not declared in scope.targets`);
    }
  }

  const guard = createGuard(scope, {
    ...(opts.guardOptions ?? {}),
    killFile,
    now,
  });
  const stats = guard.stats();
  const engId = engagementId(scope);

  const summary: VerifiedScopeSummary = {
    engagementId: engId,
    scopePath,
    evidenceDir,
    killFile,
    authorized: scope.authorization.authorized,
    authorizedAt: scope.authorization.authorized_at,
    windowStart: scope.window.start,
    windowEnd: scope.window.end,
    windowOpen,
    environment: scope.environment,
    targets: {
      hosts: [...scope.targets.hosts],
      apiBases: [...scope.targets.api_bases],
      supabaseProjects: [...scope.targets.supabase_projects],
      firebaseProjects: [...(scope.targets.firebase_projects ?? [])],
      firebaseBuckets: [...(scope.targets.firebase_buckets ?? [])],
    },
    allowedActions: [...scope.allowed_actions],
    canaryTables: [...scope.canary_tables],
    limits: {
      maxRequests: scope.limits.max_requests,
      maxRequestsPerSecond: scope.limits.max_requests_per_second,
    },
    remainingRequests: stats.remaining,
    killSwitchActive: stats.killed || killSwitchActive,
  };

  return { scope, scopePath, evidenceDir, killFile, engagementId: engId, guard, summary };
}

/**
 * Load a scope for read-only / post-engagement verification (works even after the window closes).
 */
export function loadScopeWithoutWindowCheck(rawScopePath: string): {
  scope: Scope;
  scopePath: string;
  evidenceDir: string;
  engagementId: string;
} {
  const scopePath = resolve(rawScopePath);
  const scope = loadScope(scopePath);
  return {
    scope,
    scopePath,
    evidenceDir: `${scopePath}.evidence`,
    engagementId: engagementId(scope),
  };
}

export interface SessionAuthOptions {
  requireAuth?: boolean;
  authTokenEnv?: string;
  env?: NodeJS.ProcessEnv;
}

export interface SessionAuthState {
  authRequired: boolean;
  authTokenEnv: string;
  authenticated: boolean;
  verify(candidateToken: string | undefined): void;
}

function digestToken(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

export function createSessionAuth(opts: SessionAuthOptions = {}): SessionAuthState {
  const authTokenEnv = opts.authTokenEnv ?? "STRANGER_TEST_MCP_TOKEN";
  const env = opts.env ?? process.env;
  const expected = env[authTokenEnv]?.trim() ?? "";
  const authRequired = opts.requireAuth === true || expected.length > 0;

  if (opts.requireAuth === true && expected.length === 0) {
    throw new AuthorizationMissingError(
      `MCP authentication is required, but environment variable ${authTokenEnv} is not set`,
    );
  }

  const expectedDigest = expected.length > 0 ? digestToken(expected) : null;
  let authenticated = !authRequired;

  return {
    authRequired,
    authTokenEnv,
    get authenticated(): boolean {
      return authenticated;
    },
    verify(candidateToken: string | undefined): void {
      if (!authRequired) {
        authenticated = true;
        return;
      }
      if (candidateToken === undefined || candidateToken.trim() === "") {
        throw new AuthorizationMissingError(
          `MCP session authentication required; supply a valid bearer token matching ${authTokenEnv}`,
        );
      }
      const normalized = candidateToken.trim().replace(/^Bearer\s+/i, "");
      if (expectedDigest === null || normalized.length === 0) {
        throw new AuthorizationMissingError("MCP authentication token is invalid");
      }
      const actualDigest = digestToken(normalized);
      if (!timingSafeEqual(actualDigest, expectedDigest)) {
        throw new AuthorizationMissingError("MCP authentication token is invalid");
      }
      authenticated = true;
    },
  };
}
