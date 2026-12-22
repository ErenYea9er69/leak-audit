// Phase 10: Auth & session (B, R) types.
// Raw cookie values and auth tokens are NEVER written to reports or disk.

export type AuthSeverity = "critical" | "high" | "medium" | "low" | "info";
export type AuthCategory =
  | "cookie_flags"
  | "token_storage"
  | "cache_headers"
  | "jwt_validation"
  | "middleware_only_auth"
  | "rate_limit"
  | "reset_flow";

export interface AuthFinding {
  id: string;
  category: AuthCategory;
  severity: AuthSeverity;
  code: string;
  title: string;
  object: string;
  detail: string;
  file?: string;
  line?: number;
  remediation?: string;
}

export interface CookieCheckResult {
  name: string;
  url: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
}

export interface RateLimitCheckResult {
  url: string;
  attempts: number;
  saw429: boolean;
  rateLimitHeaders: string[];
  correlationIds: string[];
}

export interface AuthReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  requests: { attempted: number; cap: number };
  ledgerHead?: { seq: number; sha256: string };
  summary: {
    totalFindings: number;
    bySeverity: Record<AuthSeverity, number>;
    byCategory: Record<AuthCategory, number>;
    cookiesChecked: number;
    insecureCookies: number;
    rateLimitedEndpoints: number;
  };
  cookies: CookieCheckResult[];
  rateLimits: RateLimitCheckResult[];
  findings: AuthFinding[];
  notTested: string[];
}
