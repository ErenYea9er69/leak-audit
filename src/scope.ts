import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { z } from "zod";
import {
  AuthorizationMissingError,
  ScopeInvalidError,
  ScopeNotFoundError,
  StrangerTestError,
  WindowExpiredError,
  WindowNotOpenError,
} from "./errors.js";
import {
  HOSTNAME_RE,
  HOST_PATTERN_RE,
  hostMatches,
  isBlockedHost,
  isBlockedPath,
  isMultiTenantBase,
  isPlatformSupabaseHost,
  isSharedHostingApex,
} from "./platform.js";

// Hard ceilings in code. A typo in a scope file cannot raise them.
export const MAX_WINDOW_DAYS = 30;
export const MAX_REQUESTS_CAP = 2000;
export const MAX_RPS_CAP = 5;
const MAX_SCOPE_FILE_BYTES = 256 * 1024;

// The prefix is a safety rule, not style: a typo such as `profiles` in this list would make the guard accept DELETE and
// PATCH against a real table. A table that is not called canary_* can never be written to, whatever the scope says.
const tableName = z.string().regex(/^canary_[a-z0-9_]{1,56}$/, "canary tables must be named canary_<something>: lowercase letters, digits, underscore");

const AuthorizationSchema = z.strictObject({
  authorized: z.literal(true, { message: "explicit confirmation of ownership or authorization (authorized: true) is required" }),
  authorized_at: z.iso.datetime({ offset: true }),
  include_first_party_backends: z.boolean().default(true),
});

const WindowSchema = z.strictObject({
  start: z.iso.datetime({ offset: true }),
  end: z.iso.datetime({ offset: true }),
});

const TargetsSchema = z.strictObject({
  hosts: z.array(z.string().max(253).regex(HOST_PATTERN_RE, "lowercase DNS name, optional leading *.")).max(50).default([]),
  api_bases: z.array(z.string().max(500)).max(50).default([]),
  supabase_projects: z.array(z.string().regex(/^[a-z]{20}$/, "Supabase project ref is 20 lowercase letters")).max(10).default([]),
  firebase_projects: z.array(z.string().regex(/^[a-z0-9][a-z0-9-]{4,30}$/, "Firebase project ID")).max(10).default([]),
  firebase_buckets: z.array(z.string().regex(/^[a-z0-9][a-z0-9._-]{2,100}$/, "exact Firebase Storage bucket")).max(10).default([]),
});

const FirstPartyEvidenceSchema = z.strictObject({
  kind: z.enum(["firebase_project", "firebase_bucket", "supabase_project"]),
  id: z.string().min(1).max(160),
  source: z.string().min(1).max(200),
  discovered_at: z.iso.datetime({ offset: true }),
});

const LimitsSchema = z.strictObject({
  max_requests: z.number().int().min(1).max(MAX_REQUESTS_CAP),
  max_requests_per_second: z.number().positive().max(MAX_RPS_CAP),
});

const TempAccountsPolicySchema = z.strictObject({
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
  cleanup_token_env: z.string().regex(/^[A-Z_][A-Z0-9_]{0,63}$/, "uppercase env var name").optional(),
  token_json_path: z.string().regex(/^[a-zA-Z0-9_.-]{1,80}$/).optional(),
  account_id_json_path: z.string().regex(/^[a-zA-Z0-9_.-]{1,80}$/).optional(),
});

const ScopeSchema = z
  .strictObject({
    version: z.literal(1),
    authorization: AuthorizationSchema,
    window: WindowSchema,
    environment: z.enum(["auto", "production", "staging", "preview", "development", "unknown"]).default("auto"),
    targets: TargetsSchema,
    allowed_actions: z.array(z.enum(["read", "canary_write", "temp_account_test"])).min(1).max(3).default(["read"]),
    canary_tables: z.array(tableName).max(20).default([]),
    read_only_post_rpcs: z.array(z.string().regex(/^[a-z_][a-z0-9_]{0,62}$/i, "RPC name must be a plain identifier")).max(100).optional(),
    first_party_evidence: z.array(FirstPartyEvidenceSchema).max(40).optional(),
    temp_accounts: TempAccountsPolicySchema.optional(),
    limits: LimitsSchema,
  })
  .superRefine((s, ctx) => {
    const add = (path: (string | number)[], message: string) => ctx.addIssue({ code: "custom", path, message });

    const start = Date.parse(s.window.start);
    const end = Date.parse(s.window.end);
    if (end <= start) add(["window", "end"], "must be after window.start");
    else if (end - start > MAX_WINDOW_DAYS * 86_400_000) add(["window", "end"], `window is longer than ${MAX_WINDOW_DAYS} days`);

    const t = s.targets;
    if (t.hosts.length + t.api_bases.length + t.supabase_projects.length + t.firebase_projects.length === 0) {
      add(["targets"], "declare at least one host, api_base, supabase_project, or firebase_project");
    }

    t.hosts.forEach((h, i) => {
      const wildcard = h.startsWith("*.");
      const base = wildcard ? h.slice(2) : h;
      if (isBlockedHost(base)) add(["targets", "hosts", i], `${h} is platform infrastructure and can never be a target`);
      else if (!wildcard && isPlatformSupabaseHost(base)) add(["targets", "hosts", i], `${h} is a Supabase platform host, not a project; list the project under supabase_projects`);
      if (!wildcard && isSharedHostingApex(base)) {
        add(["targets", "hosts", i], `${h} is a shared hosting domain, not an app; list your own subdomain of it`);
      }
      if (wildcard && isMultiTenantBase(base)) {
        add(["targets", "hosts", i], `${h} would authorise other people's apps on a shared domain; list exact hosts instead`);
      }
    });

    t.api_bases.forEach((b, i) => {
      const path = ["targets", "api_bases", i];
      let u: URL;
      try {
        u = new URL(b);
      } catch {
        add(path, "not a valid URL");
        return;
      }
      if (u.protocol !== "https:") add(path, "must be https");
      if (u.username || u.password || u.search || u.hash) add(path, "no credentials, query string or fragment");
      if (u.port) add(path, "no port; non-default ports are never contacted");
      const rawPath = /^https:\/\/[^/?#]+(\/[^?#]*)?/i.exec(b)?.[1] ?? "";
      if (b.includes("\\")) add(path, "backslashes are not allowed; URL() would silently turn them into slashes");
      else if (rawPath !== "" && rawPath !== u.pathname) add(path, "path must be written in canonical form (no dot segments, backslashes or odd encodings)");
      if (/%|;|\/\//.test(u.pathname)) add(path, "path must not contain percent-encoding, semicolons or empty segments");
      if (!HOSTNAME_RE.test(u.hostname)) add(path, "host must be a DNS name (no IP addresses, no localhost)");
      else if (isBlockedHost(u.hostname)) add(path, `${u.hostname} is platform infrastructure and can never be a target`);
      else if (isPlatformSupabaseHost(u.hostname)) add(path, `${u.hostname} is a Supabase platform host, not a project; list the project under supabase_projects`);
      else if (isSharedHostingApex(u.hostname)) add(path, `${u.hostname} is a shared hosting domain, not an app; use your own subdomain of it`);
      if (isBlockedPath(u.pathname)) add(path, "auth endpoints can never be a target");
    });

    if (new Set(s.allowed_actions).size !== s.allowed_actions.length) add(["allowed_actions"], "duplicate action");
    if (s.allowed_actions.includes("canary_write")) {
      if (s.canary_tables.length === 0) add(["canary_tables"], "canary_write requires at least one canary table");
      if (t.supabase_projects.length === 0) add(["targets", "supabase_projects"], "canary_write requires a Supabase project");
    }
    if (s.temp_accounts !== undefined) {
      const checkTempUrl = (field: string, raw: string | undefined): void => {
        if (raw === undefined) return;
        const normalized = raw.replace(/\{id\}/g, "placeholder");
        let u: URL;
        try {
          u = new URL(normalized);
        } catch {
          add(["temp_accounts", field], "not a valid URL");
          return;
        }
        if (u.protocol !== "https:") add(["temp_accounts", field], "must be https");
        if (u.username || u.password || u.port) add(["temp_accounts", field], "no credentials or non-default ports");
        const inHosts = t.hosts.some((p) => hostMatches(u.hostname.toLowerCase(), p));
        const inProjects = t.supabase_projects.some((ref) => u.hostname.toLowerCase() === `${ref}.supabase.co`);
        const inApis = t.api_bases.some((b) => {
          try {
            const base = new URL(b);
            return u.origin === base.origin;
          } catch {
            return false;
          }
        });
        if (!inHosts && !inProjects && !inApis) {
          add(["temp_accounts", field], `${u.hostname} must be declared in scope.targets`);
        }
      };
      checkTempUrl("signup_url", s.temp_accounts.signup_url);
      checkTempUrl("login_url", s.temp_accounts.login_url);
      checkTempUrl("logout_url", s.temp_accounts.logout_url);
      checkTempUrl("delete_url", s.temp_accounts.delete_url);
      checkTempUrl("profile_url", s.temp_accounts.profile_url);
      checkTempUrl("test_data_create_url", s.temp_accounts.test_data_create_url);
      checkTempUrl("test_data_delete_url", s.temp_accounts.test_data_delete_url);
    }
  });

export type Scope = z.infer<typeof ScopeSchema>;
export type TempAccountsPolicy = z.infer<typeof TempAccountsPolicySchema>;
export type FirstPartyEvidence = z.infer<typeof FirstPartyEvidenceSchema>;

// Only objects produced by parseScope are accepted by createGuard. A hand-built object is rejected.
const validated = new WeakSet<object>();

const sources = new WeakMap<object, string>();
export function scopeSource(scope: Scope): string | undefined {
  return sources.get(scope);
}

/** Identifies one engagement: authorization confirmation + window. */
export function engagementId(scope: Scope): string {
  return createHash("sha256").update(JSON.stringify([scope.authorization, scope.window])).digest("hex").slice(0, 32);
}

/** Build a validated minimal scope draft from just a target URL and explicit authorization confirmation. */
export function buildSimpleScopeDraft(params: {
  targetUrl: string;
  authorized: true;
  days?: number;
  maxRequests?: number;
  maxRequestsPerSecond?: number;
  canaryTables?: readonly string[];
  nowMs?: number;
}): Scope {
  let u: URL;
  try {
    u = new URL(params.targetUrl);
  } catch {
    throw new ScopeInvalidError(`invalid target URL: ${params.targetUrl}`);
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port) {
    throw new ScopeInvalidError("target URL must be an https URL without credentials or non-default port");
  }
  const host = u.hostname.toLowerCase();
  const urlSupabaseRef = /^([a-z]{20})\.supabase\.co$/.exec(host)?.[1];
  const nowMs = params.nowMs ?? Date.now();
  const start = new Date(nowMs - 60_000);
  const days = Math.min(Math.max(params.days ?? 7, 1), MAX_WINDOW_DAYS);
  const canaryTables = [...(params.canaryTables ?? [])];
  return parseScope({
    version: 1,
    authorization: {
      authorized: params.authorized,
      authorized_at: start.toISOString(),
      include_first_party_backends: true,
    },
    window: {
      start: start.toISOString(),
      end: new Date(nowMs + days * 86_400_000).toISOString(),
    },
    environment: "auto",
    targets: {
      hosts: urlSupabaseRef === undefined ? [host] : [],
      api_bases: [],
      supabase_projects: urlSupabaseRef !== undefined ? [urlSupabaseRef] : [],
      firebase_projects: [],
      firebase_buckets: [],
    },
    allowed_actions: canaryTables.length > 0 ? ["read", "canary_write"] : ["read"],
    canary_tables: canaryTables,
    limits: {
      max_requests: params.maxRequests ?? 200,
      max_requests_per_second: params.maxRequestsPerSecond ?? 2,
    },
  });
}

function deepFreeze<T>(o: T): T {
  if (o !== null && typeof o === "object" && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
}

function formatIssues(issues: readonly z.core.$ZodIssue[]): string {
  return issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
}

export function parseScope(raw: unknown): Scope {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new ScopeInvalidError("scope must be a JSON object");
  }
  const auth = (raw as Record<string, unknown>)["authorization"];
  if (auth === undefined || auth === null) {
    throw new AuthorizationMissingError("authorization confirmation is missing; confirm authorized: true to proceed");
  }
  const result = ScopeSchema.safeParse(raw);
  if (!result.success) {
    const authIssues = result.error.issues.filter((i) => i.path[0] === "authorization");
    if (authIssues.length > 0) {
      throw new AuthorizationMissingError(`authorization confirmation is invalid: ${formatIssues(authIssues)}`, {
        issues: authIssues,
      });
    }
    throw new ScopeInvalidError(`scope is invalid: ${formatIssues(result.error.issues)}`, {
      issues: result.error.issues,
    });
  }
  const scope = deepFreeze(result.data);
  validated.add(scope);
  return scope;
}

export function assertValidated(scope: Scope): void {
  if (!validated.has(scope)) {
    throw new ScopeInvalidError("scope was not produced by loadScope/parseScope; refusing to run");
  }
}

export function loadScope(path: string): Scope {
  let content: string;
  try {
    const st = statSync(path);
    if (!st.isFile()) throw new ScopeNotFoundError(`${path} is not a file`);
    if (st.size > MAX_SCOPE_FILE_BYTES) throw new ScopeInvalidError(`${path} is larger than ${MAX_SCOPE_FILE_BYTES} bytes`);
    content = readFileSync(path, "utf8");
  } catch (e) {
    if (e instanceof StrangerTestError) throw e;
    throw new ScopeNotFoundError(`cannot read scope file ${path}: ${(e as Error).message}`);
  }
  content = content.replace(/^\uFEFF/, "");
  let raw: unknown;
  try {
    raw = JSON.parse(content);
  } catch (e) {
    throw new ScopeInvalidError(`${path} is not valid JSON: ${(e as Error).message}`);
  }
  const dup = findDuplicateKey(content);
  if (dup !== null) throw new ScopeInvalidError(`${path} has the key ${dup} twice; keep one`);
  const scope = parseScope(raw);
  sources.set(scope, resolve(path));
  return scope;
}

/** Walks text that JSON.parse already accepted and returns the dotted path of the first repeated object key. */
export function findDuplicateKey(src: string): string | null {
  let i = 0;
  const skip = (): void => {
    while (i < src.length && " \t\n\r".includes(src[i]!)) i++;
  };
  const string = (): string => {
    const start = i++;
    while (src[i] !== '"') i += src[i] === "\\" ? 2 : 1;
    i++;
    return JSON.parse(src.slice(start, i)) as string;
  };
  const value = (path: string): string | null => {
    skip();
    const c = src[i];
    if (c === "{") {
      i++;
      const seen = new Set<string>();
      for (;;) {
        skip();
        if (src[i] === "}") { i++; return null; }
        if (src[i] === ",") { i++; continue; }
        const key = string();
        const here = path === "" ? key : `${path}.${key}`;
        if (seen.has(key)) return here;
        seen.add(key);
        skip();
        i++;
        const d = value(here);
        if (d !== null) return d;
      }
    }
    if (c === "[") {
      i++;
      let n = 0;
      for (;;) {
        skip();
        if (src[i] === "]") { i++; return null; }
        if (src[i] === ",") { i++; continue; }
        const d = value(`${path}[${n++}]`);
        if (d !== null) return d;
      }
    }
    if (c === '"') { string(); return null; }
    while (i < src.length && !",}] \t\n\r".includes(src[i]!)) i++;
    return null;
  };
  return value("");
}

export function windowBounds(scope: Scope): { start: number; end: number } {
  return { start: Date.parse(scope.window.start), end: Date.parse(scope.window.end) };
}

export function assertWindowOpen(scope: Scope, nowMs: number): void {
  const { start, end } = windowBounds(scope);
  if (nowMs < start) throw new WindowNotOpenError(`engagement window opens at ${scope.window.start}`);
  if (nowMs > end) throw new WindowExpiredError(`engagement window closed at ${scope.window.end}`);
}
