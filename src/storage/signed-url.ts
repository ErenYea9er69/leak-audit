import { decodeJwt } from "../recon/keys.js";
import type { SignedUrlFinding } from "./types.js";

// Analyzes Supabase signed URLs for excessive TTL and path guessability without ever logging the raw token.

export const MAX_RECOMMENDED_TTL_SECONDS = 3600;

const SEQUENTIAL_OR_GUESSABLE = /(?:^|\/)(?:\d{1,8}|avatar|profile|invoice|receipt|export|backup|report|user|file|doc|image|photo)(?:[-_.]?\d{0,6})?\.[a-z0-9]{1,8}$/i;
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

export function analyzeSignedUrl(rawUrl: string): SignedUrlFinding {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return { ttlSeconds: null, excessiveTtl: false, guessablePath: false, verdict: "INCONCLUSIVE", detail: "Invalid signed URL." };
  }
  const pathMatch = /\/storage\/v1\/object\/sign\/([^/]+)\/(.+)$/.exec(u.pathname);
  const bucket = pathMatch?.[1];
  const objectPath = pathMatch?.[2] ?? u.pathname;
  const token = u.searchParams.get("token");

  let ttlSeconds: number | null = null;
  let expiresAt: string | undefined;
  if (token !== null) {
    const jwt = decodeJwt(token);
    const exp = jwt?.payload["exp"];
    const iat = jwt?.payload["iat"];
    if (typeof exp === "number" && Number.isFinite(exp)) {
      expiresAt = new Date(exp * 1000).toISOString();
      if (typeof iat === "number" && Number.isFinite(iat) && exp >= iat) {
        ttlSeconds = exp - iat;
      }
    }
  }
  const excessiveTtl = ttlSeconds !== null && ttlSeconds > MAX_RECOMMENDED_TTL_SECONDS;
  const guessablePath = !UUID_RE.test(objectPath) && SEQUENTIAL_OR_GUESSABLE.test(objectPath);
  const verdict: SignedUrlFinding["verdict"] = excessiveTtl ? "EXPOSED" : ttlSeconds !== null ? "PROTECTED" : "INCONCLUSIVE";
  const parts: string[] = [];
  if (ttlSeconds !== null) parts.push(`TTL ${ttlSeconds}s${excessiveTtl ? ` (exceeds ${MAX_RECOMMENDED_TTL_SECONDS}s)` : ""}`);
  else parts.push("TTL could not be decoded from token");
  if (guessablePath) parts.push("object path appears guessable/predictable");

  return {
    ...(bucket !== undefined ? { bucket } : {}),
    ttlSeconds,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    excessiveTtl,
    guessablePath,
    verdict,
    detail: parts.join("; "),
  };
}
