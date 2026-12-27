// Outside-in authentication & session lifecycle analyzers.
// Never logs, stores, or returns raw JWTs, passwords, or session cookies.

import type { AuthFinding } from "./types.js";

const MAX_ACCESS_TOKEN_TTL_SECONDS = 24 * 60 * 60; // 24 hours

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    const padded = segment.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(segment.length / 4) * 4, "=");
    const text = Buffer.from(padded, "base64").toString("utf8");
    const parsed = JSON.parse(text);
    return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * Inspects JWT header & claims (alg: none, missing exp, excessive lifetime).
 * The raw token is discarded immediately; findings only cite header/claim names and durations.
 */
export function analyzeJwtClaims(object: string, token: string): AuthFinding[] {
  const parts = token.split(".");
  if (parts.length !== 3) return [];
  const header = decodeBase64UrlJson(parts[0]!);
  const payload = decodeBase64UrlJson(parts[1]!);
  if (!header || !payload) return [];

  const findings: AuthFinding[] = [];
  const alg = typeof header["alg"] === "string" ? header["alg"] : "";
  if (alg.toLowerCase() === "none" || alg === "") {
    findings.push({
      id: "auth.jwt.alg_none",
      category: "jwt_validation",
      code: "jwt_alg_none",
      severity: "critical",
      object,
      title: `JWT uses unsigned or missing algorithm ("${alg || "missing"}")`,
      detail: "Tokens without a strong enforced signing algorithm can be forged by attackers.",
      remediation: "Enforce an explicit allowlist of strong algorithms (RS256/ES256 or HS256 with strong secret) and reject alg=none.",
    });
  }

  const exp = typeof payload["exp"] === "number" ? payload["exp"] : undefined;
  const iat = typeof payload["iat"] === "number" ? payload["iat"] : undefined;
  if (exp === undefined) {
    findings.push({
      id: "auth.jwt.missing_exp",
      category: "jwt_validation",
      code: "jwt_missing_exp",
      severity: "high",
      object,
      title: "JWT lacks an expiration (exp) claim",
      detail: "A stolen token without an expiration stays valid indefinitely unless revoked server-side.",
      remediation: "Always include a short-lived `exp` claim on access tokens and rotate via refresh tokens.",
    });
  } else if (iat !== undefined && exp - iat > MAX_ACCESS_TOKEN_TTL_SECONDS) {
    const hours = Math.round((exp - iat) / 3600);
    findings.push({
      id: "auth.jwt.long_ttl",
      category: "jwt_validation",
      code: "jwt_excessive_lifetime",
      severity: "medium",
      object,
      title: `JWT lifetime is excessive (${hours} hours)`,
      detail: "Long-lived access tokens increase the window of abuse if intercepted or leaked.",
      remediation: "Reduce access token TTL (e.g., 15–60 minutes) and use rotating refresh tokens.",
    });
  }

  return findings;
}

/** Checks whether a logged-out session token is still accepted by a protected endpoint. */
export function evaluateLogoutInvalidation(
  object: string,
  statusAfterLogout: number,
): AuthFinding | null {
  if (statusAfterLogout >= 200 && statusAfterLogout < 300) {
    return {
      id: "auth.logout.token_still_valid",
      category: "jwt_validation",
      code: "logout_does_not_invalidate_session",
      severity: "high",
      object,
      title: "Session token remained accepted after logout",
      detail: `Replaying the previous session token after logout returned HTTP ${statusAfterLogout} instead of 401/403.`,
      remediation: "Invalidate sessions/refresh tokens server-side on logout and keep access tokens short-lived.",
    };
  }
  return null;
}

/** Checks an OAuth authorization URL for missing `state` (CSRF) or suspicious `redirect_uri`. */
export function analyzeOAuthAuthorizeUrl(authorizeUrl: string, expectedOrigin: string): AuthFinding[] {
  const findings: AuthFinding[] = [];
  let u: URL;
  try {
    u = new URL(authorizeUrl);
  } catch {
    return [];
  }
  const state = u.searchParams.get("state");
  if (!state || state.length < 8) {
    findings.push({
      id: "auth.oauth.missing_state",
      category: "jwt_validation",
      code: "oauth_missing_or_weak_state",
      severity: "medium",
      object: `${u.origin}${u.pathname}`,
      title: "OAuth authorization request lacks a strong state parameter",
      detail: "Missing or short OAuth `state` parameters weaken protection against login CSRF and account linking attacks.",
      remediation: "Generate a cryptographically random `state` value bound to the browser session and verify it on callback.",
    });
  }
  const redirectUri = u.searchParams.get("redirect_uri");
  if (redirectUri) {
    try {
      const r = new URL(redirectUri);
      const exp = new URL(expectedOrigin);
      if (r.origin !== exp.origin) {
        findings.push({
          id: "auth.oauth.cross_origin_redirect",
          category: "jwt_validation",
          code: "oauth_cross_origin_redirect_uri",
          severity: "high",
          object: `${u.origin}${u.pathname}`,
          title: `OAuth redirect_uri points to a different origin (${r.origin})`,
          detail: "If the authorization server does not enforce an exact redirect allowlist, tokens or codes may leak to an attacker-controlled domain.",
          remediation: "Restrict OAuth redirect URIs to an exact allowlist of owned HTTPS callback URLs.",
        });
      }
    } catch {
      // ignore invalid redirect_uri
    }
  }
  return findings;
}

/** Compares existing vs non-existing account responses to flag account enumeration. */
export function compareEnumerationResponses(
  object: string,
  existing: { status: number; bodyLength: number },
  missing: { status: number; bodyLength: number },
): AuthFinding | null {
  const statusDiff = existing.status !== missing.status;
  const sizeDiff = Math.abs(existing.bodyLength - missing.bodyLength) > 40;
  if (!statusDiff && !sizeDiff) return null;
  return {
    id: "auth.enum",
    category: "rate_limit",
    code: "account_enumeration_signal",
    severity: "low",
    object,
    title: "Login/reset response differs between existing and unknown accounts",
    detail: statusDiff
      ? `Status codes differed (${existing.status} vs ${missing.status}).`
      : `Response sizes differed substantially (${existing.bodyLength} vs ${missing.bodyLength} bytes).`,
    remediation: "Return uniform status codes, generic messages, and comparable timing for existing and non-existing accounts.",
  };
}
