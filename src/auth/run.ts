import { RedactionError } from "../errors.js";
import type { Guard } from "../guard.js";
import type { Ledger } from "../ledger.js";
import type { Recorder } from "../recorder.js";
import type { Redactor } from "../redact.js";
import { createFetcher, ReconAbort } from "../recon/fetcher.js";
import { VERSION } from "../version.js";
import {
  analyzeBundleTokenStorage,
  analyzeCacheHeaders,
  analyzeServerJwtAndAuth,
  analyzeSetCookieHeaders,
  type AuthSourceFile,
} from "./checks.js";
import type { AuthCategory, AuthFinding, AuthReport, AuthSeverity, CookieCheckResult, RateLimitCheckResult } from "./types.js";

export interface AuthOptions {
  guard?: Guard;
  recorder?: Recorder;
  redactor: Redactor;
  ledger?: Ledger;
  /** Private/authenticated page URLs to inspect for Set-Cookie and Cache-Control headers. */
  inspectUrls?: readonly string[];
  /** Endpoints for bounded GET rate-limit checks (strictly capped by maxRequests). */
  rateLimitUrls?: readonly string[];
  rateLimitAttempts?: number;
  bundleFiles?: readonly AuthSourceFile[];
  serverFiles?: readonly AuthSourceFile[];
  maxRequests?: number;
  now?: () => number;
}

function sanitizeAuthReport(report: AuthReport, redactor: Redactor): AuthReport {
  const walk = (v: unknown, depth: number, key?: string): unknown => {
    if (depth > 20) throw new RedactionError("auth report nests too deeply");
    if (typeof v === "string" && key === "sha256" && /^[0-9a-f]{64}$/.test(v)) return v;
    if (typeof v === "string") return redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1, k)]));
    }
    return v;
  };
  const clean = walk(report, 0) as AuthReport;
  const text = JSON.stringify(clean);
  if (JSON.stringify(walk(clean, 0)) !== text) throw new RedactionError("auth report is not stable under redaction; nothing was written");
  return clean;
}

export async function runAuth(opts: AuthOptions): Promise<AuthReport> {
  const now = opts.now ?? Date.now;
  const startedAt = now();
  const findings: AuthFinding[] = [];
  const cookies: CookieCheckResult[] = [];
  const rateLimits: RateLimitCheckResult[] = [];
  const notTested: string[] = [];

  if (opts.bundleFiles !== undefined && opts.bundleFiles.length > 0) {
    findings.push(...analyzeBundleTokenStorage(opts.bundleFiles));
  } else {
    notTested.push("No JS bundle files supplied; localStorage/sessionStorage token check was skipped.");
  }

  if (opts.serverFiles !== undefined && opts.serverFiles.length > 0) {
    findings.push(...analyzeServerJwtAndAuth(opts.serverFiles));
  } else {
    notTested.push("No server source files supplied; JWT validation and middleware-only auth checks were skipped.");
  }

  let attempted = 0;
  let cap = 0;
  if (opts.guard !== undefined && opts.recorder !== undefined) {
    cap = Math.max(1, opts.maxRequests ?? Math.min(60, Math.floor(opts.guard.stats().remaining * 0.3)));
    const f = createFetcher({ guard: opts.guard, recorder: opts.recorder, maxRequests: cap });
    let seq = 0;
    try {
      for (const url of opts.inspectUrls ?? []) {
        if (f.remaining() <= 0) break;
        const out = await f.get(url, `auth.inspect.${++seq}`);
        if (!out.ok) continue;
        const setCookie = out.got.headers["set-cookie"];
        let hasSessionCookie = false;
        if (setCookie !== undefined) {
          const parsed = analyzeSetCookieHeaders(url, [setCookie]);
          cookies.push(...parsed.cookies);
          findings.push(...parsed.findings);
          hasSessionCookie = parsed.cookies.some((c) => /(?:session|sid|auth|token|jwt|sb-|__session|next-auth|access|refresh|user_id|csrf|logged_in|remember_me)/i.test(c.name));
        }
        const parsedUrl = new URL(url);
        const looksPrivatePath = /\/(?:api\/me|api\/private|account|profile|dashboard|admin|settings|billing|orders|invoices|messages|auth)\b/i.test(parsedUrl.pathname);
        if (hasSessionCookie || looksPrivatePath) {
          findings.push(...analyzeCacheHeaders(url, out.got.headers));
        } else {
          notTested.push(`Cache-Control private/no-store check skipped on public unauthenticated URL ${url} (no session cookie or private path).`);
        }
      }

      const attempts = Math.min(10, Math.max(2, opts.rateLimitAttempts ?? 5));
      for (const url of opts.rateLimitUrls ?? []) {
        const ids: string[] = [];
        const rlHeaders = new Set<string>();
        let saw429 = false;
        let onlyNotFoundOrMethodNotAllowed = true;
        let done = 0;
        for (let i = 1; i <= attempts; i++) {
          if (f.remaining() <= 0) break;
          const id = `auth.rl.${++seq}`;
          ids.push(id);
          const out = await f.get(url, id);
          if (!out.ok) break;
          done++;
          if (out.got.status !== 404 && out.got.status !== 405) onlyNotFoundOrMethodNotAllowed = false;
          if (out.got.status === 429) saw429 = true;
          for (const h of Object.keys(out.got.headers)) {
            if (/^(?:retry-after|x-ratelimit-|ratelimit-)/i.test(h)) rlHeaders.add(h.toLowerCase());
          }
          if (saw429) break;
        }
        rateLimits.push({ url, attempts: done, saw429, rateLimitHeaders: [...rlHeaders].sort(), correlationIds: ids });
        if (!saw429 && rlHeaders.size === 0 && done >= 2 && !onlyNotFoundOrMethodNotAllowed) {
          findings.push({
            id: `auth.rl.missing.${rateLimits.length}`,
            category: "rate_limit",
            severity: "medium",
            code: "no_rate_limit_observed",
            title: "No rate-limit signal observed within bounded probe",
            object: url,
            detail: `Sent ${done} sequential GET request(s); saw no HTTP 429 or Retry-After / RateLimit-* headers.`,
            remediation: "Enforce rate limiting on auth, OTP, signup, and password-reset endpoints.",
          });
        }
      }
    } catch (e) {
      if (!(e instanceof ReconAbort)) throw e;
      notTested.push(`Auth HTTP probes stopped early: ${e.code}`);
    }
    attempted = f.spent;
  } else if ((opts.inspectUrls?.length ?? 0) > 0 || (opts.rateLimitUrls?.length ?? 0) > 0) {
    notTested.push("Live cookie/cache/rate-limit probes skipped (requires guard and recorder).");
  }

  notTested.push("Password-reset POST flows, token single-use/reuse, and Host-header poisoning probes are not sent (guard blocks custom Host headers and non-canary POST).");

  const bySeverity: Record<AuthSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byCategory: Record<AuthCategory, number> = {
    cookie_flags: 0,
    token_storage: 0,
    cache_headers: 0,
    jwt_validation: 0,
    middleware_only_auth: 0,
    rate_limit: 0,
    reset_flow: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity]++;
    byCategory[f.category]++;
  }

  const head = opts.ledger?.head();
  const report: AuthReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    requests: { attempted, cap },
    ...(head !== undefined ? { ledgerHead: head } : {}),
    summary: {
      totalFindings: findings.length,
      bySeverity,
      byCategory,
      cookiesChecked: cookies.length,
      insecureCookies: findings.filter((f) => f.category === "cookie_flags").length,
      rateLimitedEndpoints: rateLimits.filter((r) => r.saw429 || r.rateLimitHeaders.length > 0).length,
    },
    cookies,
    rateLimits,
    findings,
    notTested,
  };

  return sanitizeAuthReport(report, opts.redactor);
}

export function summarizeAuth(r: AuthReport): string {
  const lines = [
    `auth              ${r.summary.totalFindings} finding(s): critical:${r.summary.bySeverity.critical} high:${r.summary.bySeverity.high} medium:${r.summary.bySeverity.medium} low:${r.summary.bySeverity.low}`,
    `checks            cookies:${r.summary.cookiesChecked} rate_limited_endpoints:${r.summary.rateLimitedEndpoints} requests:${r.requests.attempted}/${r.requests.cap}`,
  ];
  for (const f of r.findings.slice(0, 15)) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.code} ${f.object}: ${f.title}`);
  }
  for (const item of r.notTested) lines.push(`  not tested        ${item}`);
  return lines.join("\n");
}
