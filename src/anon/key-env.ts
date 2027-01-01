import { UsageError } from "../errors.js";
import { classifyKey, fingerprint12 } from "../recon/keys.js";

export interface ValidatedPublishableKey {
  value: string;
  format: "sb_publishable" | "jwt";
  fingerprint: string;
  envName: string;
}

/** Validate a Supabase project origin for direct Supabase checks inside Big Mode. */
export function validateSupabaseProjectUrl(raw: string): { ref: string; origin: string } {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new UsageError("expected a valid Supabase project URL");
  }
  const match = /^([a-z]{20})\.supabase\.co$/.exec(u.hostname.toLowerCase());
  if (
    u.protocol !== "https:" ||
    match === null ||
    u.port !== "" ||
    u.username ||
    u.password ||
    u.pathname !== "/" ||
    u.search ||
    u.hash
  ) {
    throw new UsageError(
      "Supabase project URL must be the exact origin https://<20-letter-ref>.supabase.co with no path, query, credentials, or port",
    );
  }
  return { ref: match[1]!, origin: `https://${match[1]}.supabase.co` };
}

/**
 * Read and validate a publishable Supabase key from an environment variable.
 * Refuses secret keys, authenticated-user tokens, expired JWTs, and mismatched project refs.
 */
export function readValidatedPublishableKey(
  projectRef: string,
  envName: string,
  env: NodeJS.ProcessEnv = process.env,
  nowMs: number = Date.now(),
): ValidatedPublishableKey {
  if (!/^[A-Z_][A-Z0-9_]{0,127}$/.test(envName)) {
    throw new UsageError("--anon-key-env needs an uppercase environment variable name");
  }
  if (!/^[a-z]{20}$/.test(projectRef)) {
    throw new UsageError("Supabase project ref must be 20 lowercase letters");
  }
  const key = env[envName];
  if (key === undefined || key.trim() === "") {
    throw new UsageError(
      `environment variable ${envName} is empty; set it to the project's publishable key or legacy anon JWT`,
    );
  }
  const keyInfo = classifyKey(key, nowMs);
  if (
    keyInfo === null ||
    keyInfo.class !== "publishable" ||
    (keyInfo.format !== "sb_publishable" && keyInfo.format !== "jwt")
  ) {
    throw new UsageError(
      `the value in ${envName} is not a publishable Supabase key; secret keys and authenticated-user tokens are refused`,
    );
  }
  if (keyInfo.expired === true) {
    throw new UsageError(`the publishable JWT in ${envName} is expired`);
  }
  if (keyInfo.ref !== undefined && keyInfo.ref !== projectRef) {
    throw new UsageError(`the publishable JWT in ${envName} does not match Supabase project ${projectRef}`);
  }
  return {
    value: key,
    format: keyInfo.format,
    fingerprint: fingerprint12(key),
    envName,
  };
}
