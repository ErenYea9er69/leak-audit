import { readFileSync, statSync } from "node:fs";
import { z } from "zod";
import { InvalidRequestError, ScopeInvalidError, ScopeNotFoundError, StrangerTestError } from "../errors.js";
import { classifyKey, fingerprint12 } from "../recon/keys.js";
import { findDuplicateKey } from "../scope.js";
import { DEFAULT_ROLE_ENV, ROLE_NAMES, type IsolationConfig, type MassAssignmentTarget, type ResolvedRole, type RoleName } from "./types.js";

// Loads and validates the Phase 5 two-account isolation config.
// Prefer `tokenEnv` / `anonKeyEnv` so credentials stay in environment variables rather than JSON on disk.
// A secret-class key (service_role, sb_secret_, postgres, etc.) is refused immediately: two-account isolation
// tests real user/tenant boundaries, never RLS-bypassing credentials.

const MAX_CONFIG_BYTES = 256 * 1024;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const ENV_NAME = /^[A-Z_][A-Z0-9_]{0,63}$/;
const SAFE_VALUE = /^[A-Za-z0-9._:-]{1,128}$/;

const roleSchema = z.strictObject({
  /** Env var holding this role's bearer JWT or key (preferred). */
  tokenEnv: z.string().regex(ENV_NAME, "uppercase environment variable name").optional(),
  /** Raw token (memory/testing only; prefer tokenEnv for files). */
  token: z.string().min(1).max(8192).optional(),
  /** Optional override for the publishable apikey env var sent with this role's bearer token. */
  apiKeyEnv: z.string().regex(ENV_NAME, "uppercase environment variable name").optional(),
  /** Optional raw publishable apikey. */
  apiKey: z.string().min(1).max(8192).optional(),
  /** Optional URL returning 2xx when this role's credential is valid (non-PostgREST APIs). */
  controlUrl: z.string().url().max(2048).optional(),
});

const horizontalSchema = z
  .strictObject({
    name: z.string().trim().min(1).max(120),
    url: z.string().url().max(2048).optional(),
    table: z.string().regex(IDENT).optional(),
    schema: z.string().regex(IDENT).optional(),
    idColumn: z.string().regex(IDENT).optional(),
    ownerId: z.string().regex(SAFE_VALUE).optional(),
    ownerRole: z.enum(ROLE_NAMES).optional(),
    attackerRole: z.enum(ROLE_NAMES).optional(),
    select: z.string().min(1).max(300).optional(),
  })
  .refine((t) => t.url !== undefined || (t.table !== undefined && t.idColumn !== undefined && t.ownerId !== undefined), {
    message: "provide either url or table+idColumn+ownerId",
  });

const verticalSchema = z
  .strictObject({
    name: z.string().trim().min(1).max(120),
    url: z.string().url().max(2048).optional(),
    table: z.string().regex(IDENT).optional(),
    rpc: z.string().regex(IDENT).optional(),
    schema: z.string().regex(IDENT).optional(),
    adminRole: z.enum(ROLE_NAMES).optional(),
    attackerRoles: z.array(z.enum(ROLE_NAMES)).min(1).max(5).optional(),
  })
  .refine((t) => t.url !== undefined || t.table !== undefined || t.rpc !== undefined, {
    message: "provide url, table, or rpc",
  });

const tenantSchema = z
  .strictObject({
    name: z.string().trim().min(1).max(120),
    url: z.string().url().max(2048).optional(),
    table: z.string().regex(IDENT).optional(),
    schema: z.string().regex(IDENT).optional(),
    idColumn: z.string().regex(IDENT).optional(),
    tenantColumn: z.string().regex(IDENT).optional(),
    tenantId: z.string().regex(SAFE_VALUE).optional(),
    ownerId: z.string().regex(SAFE_VALUE).optional(),
    ownerRole: z.enum(ROLE_NAMES).optional(),
    attackerRole: z.enum(ROLE_NAMES).optional(),
  })
  .refine(
    (t) => t.url !== undefined || (t.table !== undefined && (t.tenantColumn !== undefined && t.tenantId !== undefined || t.idColumn !== undefined && t.ownerId !== undefined)),
    { message: "provide url or table with tenantColumn+tenantId (or idColumn+ownerId)" },
  );

const bypassSchema = z.strictObject({
  name: z.string().trim().min(1).max(120),
  url: z.string().url().max(2048),
  schema: z.string().regex(IDENT).optional(),
  attackerRoles: z.array(z.enum(ROLE_NAMES)).min(1).max(5).optional(),
  baselineRole: z.enum(ROLE_NAMES).optional(),
  note: z.string().max(300).optional(),
});

const massAssignmentSchema = z.strictObject({
  name: z.string().trim().min(1).max(120),
  projectRef: z.string().regex(/^[a-z]{20}$/, "projectRef must be a Supabase project ref"),
  table: z.string().regex(/^canary_[a-z0-9_]{1,56}$/, "Phase 6 only writes to a canary_<name> table"),
  idColumn: z.string().regex(IDENT),
  recordId: z.string().regex(SAFE_VALUE, "recordId must be a literal id value, not a filter expression"),
  ownerColumn: z.string().regex(IDENT),
  ownerId: z.string().regex(SAFE_VALUE, "ownerId must be a literal id value"),
  actorRole: z.enum(ROLE_NAMES).default("user_a"),
  restoreRole: z.enum(ROLE_NAMES).default("admin_test_org"),
  injected: z.record(z.string().regex(IDENT), z.unknown()).refine((v) => Object.keys(v).length > 0 && Object.keys(v).length <= 40, {
    message: "injected must contain 1-40 field names",
  }),
});

const rawConfigSchema = z.strictObject({
  version: z.literal(1),
  supabaseUrl: z.string().url().max(500).optional(),
  anonKeyEnv: z.string().regex(ENV_NAME).optional(),
  anonKey: z.string().min(1).max(8192).optional(),
  roles: z.strictObject({
    anon: roleSchema.optional(),
    user_a: roleSchema.optional(),
    user_b: roleSchema.optional(),
    admin_test_org: roleSchema.optional(),
    tenant_2: roleSchema.optional(),
  }),
  horizontal: z.array(horizontalSchema).max(100).default([]),
  vertical: z.array(verticalSchema).max(100).default([]),
  tenant: z.array(tenantSchema).max(100).default([]),
  bypass: z.array(bypassSchema).max(100).default([]),
  mass_assignment: z.array(massAssignmentSchema).max(20).default([]),
});

function assertNotSecret(value: string, label: string): void {
  if (/sb_secret_[A-Za-z0-9_-]{8,}/.test(value)) {
    throw new InvalidRequestError(`${label} is a secret-class key (sb_secret_); refusing to load it for isolation testing`);
  }
  const info = classifyKey(value, Date.now());
  if (info?.class === "secret") {
    throw new InvalidRequestError(`${label} is a secret-class key (${info.role ?? info.format}); refusing to load it for isolation testing`);
  }
}

function formatCredential(value: string, role: RoleName): ResolvedRole["format"] {
  if (value.startsWith("sb_publishable_")) return "sb_publishable";
  const info = classifyKey(value, Date.now());
  if (info?.format === "jwt") return "jwt";
  return role === "anon" ? "sb_publishable" : "bearer";
}

function resolveEnvOrRaw(raw: string | undefined, envVar: string | undefined, env: NodeJS.ProcessEnv): string | undefined {
  if (raw !== undefined) return raw;
  if (envVar !== undefined) {
    const v = env[envVar];
    if (v !== undefined && v.trim() !== "") return v.trim();
  }
  return undefined;
}

export function parseIsolationConfig(raw: unknown, env: NodeJS.ProcessEnv = process.env): IsolationConfig {
  const parsed = rawConfigSchema.safeParse(raw);
  if (!parsed.success) {
    const msg = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
    throw new ScopeInvalidError(`isolation config is invalid: ${msg}`);
  }
  const data = parsed.data;
  const anonKeyEnv = data.anonKeyEnv ?? "ANON_KEY";
  const anonKey = resolveEnvOrRaw(data.anonKey, data.anonKeyEnv, env) ?? (data.anonKeyEnv === undefined && env["ANON_KEY"]?.trim() ? env["ANON_KEY"].trim() : undefined);
  if (anonKey !== undefined) assertNotSecret(anonKey, "anonKey");

  const roles: Partial<Record<RoleName, ResolvedRole>> = {};
  for (const roleName of ROLE_NAMES) {
    const entry = data.roles[roleName];
    if (entry === undefined) continue;
    const envVar = entry.tokenEnv ?? DEFAULT_ROLE_ENV[roleName];
    const token = resolveEnvOrRaw(entry.token, entry.tokenEnv, env);
    const apiKey = resolveEnvOrRaw(entry.apiKey, entry.apiKeyEnv, env) ?? anonKey;
    if (token !== undefined) assertNotSecret(token, `roles.${roleName}`);
    if (apiKey !== undefined) assertNotSecret(apiKey, `roles.${roleName}.apiKey`);

    const primary = roleName === "anon" ? (token ?? apiKey) : token;
    if (primary === undefined) continue;
    const resolved: ResolvedRole = {
      role: roleName,
      envVar,
      ...(roleName !== "anon" && token !== undefined ? { token } : {}),
      ...(apiKey !== undefined ? { apiKey } : roleName === "anon" ? { apiKey: primary } : {}),
      fingerprint: fingerprint12(primary),
      format: formatCredential(primary, roleName),
      ...(entry.controlUrl !== undefined ? { controlUrl: entry.controlUrl } : {}),
    };
    roles[roleName] = resolved;
  }

  const massAssignment: MassAssignmentTarget[] = data.mass_assignment.map((target) => ({
    ...target,
    actorRole: target.actorRole,
    restoreRole: target.restoreRole,
  }));
  for (const target of massAssignment) {
    let bytes: number;
    try {
      bytes = Buffer.byteLength(JSON.stringify(target.injected), "utf8");
    } catch {
      throw new ScopeInvalidError(`mass_assignment target ${target.name}: injected values must be JSON serializable`);
    }
    if (bytes > 48 * 1024) throw new ScopeInvalidError(`mass_assignment target ${target.name}: injected values exceed 48 KiB`);
  }

  return {
    ...(data.supabaseUrl !== undefined ? { supabaseUrl: data.supabaseUrl } : {}),
    ...(anonKey !== undefined ? { anonKey } : {}),
    anonKeyEnv,
    roles,
    horizontal: data.horizontal,
    vertical: data.vertical,
    tenant: data.tenant,
    bypass: data.bypass,
    massAssignment,
  };
}

export function loadIsolationConfig(path: string, env: NodeJS.ProcessEnv = process.env): IsolationConfig {
  let content: string;
  try {
    const st = statSync(path);
    if (!st.isFile()) throw new ScopeNotFoundError(`${path} is not a file`);
    if (st.size > MAX_CONFIG_BYTES) throw new ScopeInvalidError(`${path} is larger than ${MAX_CONFIG_BYTES} bytes`);
    content = readFileSync(path, "utf8");
  } catch (e) {
    if (e instanceof StrangerTestError) throw e;
    throw new ScopeNotFoundError(`cannot read isolation config ${path}: ${(e as Error).message}`);
  }
  content = content.replace(/^\uFEFF/, "");
  let raw: unknown;
  try {
    raw = JSON.parse(content);
  } catch (e) {
    throw new ScopeInvalidError(`${path} is not valid JSON: ${(e as Error).message}`);
  }
  const dup = findDuplicateKey(content);
  if (dup !== null) throw new ScopeInvalidError(`${path} has duplicate key ${dup}`);
  return parseIsolationConfig(raw, env);
}
