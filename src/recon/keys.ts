import { createHash } from "node:crypto";

// What a key found in a public bundle is. Supabase has two generations (Supabase docs, "API keys"):
//   legacy    anon and service_role: long-lived JWTs whose `role` claim is the Postgres role
//   current   sb_publishable_... and sb_secret_...: opaque strings
// A publishable key (or anon JWT) is meant to be public: it is what a stranger's browser already holds, and what the
// anonymous checks in the next section send. A secret key (or service_role JWT) bypasses row level security. This file
// exists so that recon can never mistake one for the other: a secret-class value is described (kind, length) and is
// never handed on, never stored. Severity and reporting of such a key belong to the secret-exposure section.

export type KeyClass = "publishable" | "secret" | "user_token" | "unknown";
export type KeyFormat = "sb_publishable" | "sb_secret" | "jwt";

export interface KeyInfo {
  format: KeyFormat;
  class: KeyClass;
  /** `role` claim of a JWT. */
  role?: string;
  /** Supabase project ref from the `ref` claim. */
  ref?: string;
  issuer?: string;
  exp?: number;
  expired?: boolean;
}

// Postgres roles that bypass row level security or administer the project. A token that claims one of them is secret-class
// whoever signed it: a self-hosted project or a custom issuer must not be able to hide a service_role key behind an
// `iss` the classifier does not know.
export const PRIVILEGED_ROLES: ReadonlySet<string> = new Set([
  "service_role", "supabase_admin", "postgres", "supabase_auth_admin", "supabase_storage_admin", "supabase_read_only_user",
  "dashboard_user", "pgbouncer", "authenticator",
]);

const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX_SEGMENT = 8192;

export interface Jwt {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

function segment(s: string): Record<string, unknown> | null {
  if (s.length === 0 || s.length > MAX_SEGMENT || !B64URL.test(s)) return null;
  try {
    const v: unknown = JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Decodes header and payload. The signature is not checked: recon cannot, and does not need to. */
export function decodeJwt(token: string): Jwt | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h, p, sig] = parts as [string, string, string];
  if (sig.length === 0 || sig.length > MAX_SEGMENT || !B64URL.test(sig)) return null;
  const header = segment(h);
  const payload = segment(p);
  return header !== null && payload !== null ? { header, payload } : null;
}

export function classifyKey(value: string, nowMs: number): KeyInfo | null {
  if (value.startsWith("sb_publishable_")) return { format: "sb_publishable", class: "publishable" };
  if (value.startsWith("sb_secret_")) return { format: "sb_secret", class: "secret" };
  const jwt = decodeJwt(value);
  if (jwt === null) return null;
  const { payload } = jwt;
  const role = typeof payload["role"] === "string" ? payload["role"] : undefined;
  const ref = typeof payload["ref"] === "string" && /^[a-z]{20}$/.test(payload["ref"]) ? payload["ref"] : undefined;
  const issuer = typeof payload["iss"] === "string" ? payload["iss"].slice(0, 64) : undefined;
  const exp = typeof payload["exp"] === "number" && Number.isFinite(payload["exp"]) ? payload["exp"] : undefined;
  const supabaseStyle = (role === "anon" || role === "service_role" || role === "authenticated") && (issuer?.startsWith("supabase") === true || ref !== undefined);
  const privileged = role !== undefined && PRIVILEGED_ROLES.has(role);
  const cls: KeyClass = privileged ? "secret" : !supabaseStyle ? "unknown" : role === "anon" ? "publishable" : role === "service_role" ? "secret" : "user_token";
  return {
    format: "jwt",
    class: cls,
    ...(role !== undefined ? { role } : {}),
    ...(ref !== undefined ? { ref } : {}),
    ...(issuer !== undefined ? { issuer } : {}),
    ...(exp !== undefined ? { exp, expired: exp * 1000 < nowMs } : {}),
  };
}

/** Short fingerprint to tell two keys apart in a report. Only ever computed for publishable-class values. */
export function fingerprint12(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 12);
}
