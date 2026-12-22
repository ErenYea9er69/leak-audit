import type { AuthFinding, CookieCheckResult } from "./types.js";

// Pure analyzers for Phase 10 Auth & Session checks.
// Cookie values are parsed in memory and immediately discarded — only cookie names and flags are retained.

export interface AuthSourceFile {
  name: string;
  content: string;
}

export function analyzeSetCookieHeaders(url: string, rawCookies: readonly string[]): {
  cookies: CookieCheckResult[];
  findings: AuthFinding[];
} {
  const cookies: CookieCheckResult[] = [];
  const findings: AuthFinding[] = [];
  let seq = 0;

  for (const header of rawCookies) {
    const parts = header.split(";").map((p) => p.trim());
    const first = parts[0] ?? "";
    const eq = first.indexOf("=");
    const name = (eq === -1 ? first : first.slice(0, eq)).trim() || "(unnamed)";
    const attrs = parts.slice(1).map((p) => p.toLowerCase());
    const httpOnly = attrs.includes("httponly");
    const secure = attrs.includes("secure");
    const sameSiteAttr = parts.find((p) => /^samesite\s*=/i.test(p));
    const sameSite = sameSiteAttr !== undefined ? sameSiteAttr.split("=")[1]?.trim() ?? null : null;

    cookies.push({ name, url, httpOnly, secure, sameSite });

    const looksSession = /(?:session|sid|auth|token|jwt|sb-|__session|next-auth|access|refresh|user_id|csrf|logged_in|remember_me)/i.test(name);
    if (!looksSession) continue;

    if (!httpOnly) {
      findings.push({
        id: `auth.ck.${++seq}.httponly`,
        category: "cookie_flags",
        severity: "high",
        code: "cookie_missing_httponly",
        title: `Session cookie "${name}" is missing HttpOnly`,
        object: `${url} (${name})`,
        detail: "Without HttpOnly, client-side JavaScript (including XSS) can read this session cookie.",
        remediation: "Set the HttpOnly attribute on all session and auth cookies.",
      });
    }
    if (!secure) {
      findings.push({
        id: `auth.ck.${++seq}.secure`,
        category: "cookie_flags",
        severity: "high",
        code: "cookie_missing_secure",
        title: `Session cookie "${name}" is missing Secure`,
        object: `${url} (${name})`,
        detail: "Without Secure, the browser may send this cookie over unencrypted HTTP connections.",
        remediation: "Set the Secure attribute on all session and auth cookies.",
      });
    }
    if (sameSite === null || sameSite.toLowerCase() === "none") {
      findings.push({
        id: `auth.ck.${++seq}.samesite`,
        category: "cookie_flags",
        severity: "medium",
        code: "cookie_weak_samesite",
        title: `Session cookie "${name}" has weak or missing SameSite (${sameSite ?? "missing"})`,
        object: `${url} (${name})`,
        detail: "Missing SameSite or SameSite=None increases CSRF exposure.",
        remediation: "Set SameSite=Lax or SameSite=Strict on session cookies.",
      });
    }
  }

  return { cookies, findings };
}

export function analyzeCacheHeaders(url: string, headers: Readonly<Record<string, string>>): AuthFinding[] {
  const cc = (headers["cache-control"] ?? "").toLowerCase();
  if (cc.includes("no-store") || cc.includes("private")) return [];
  return [
    {
      id: `auth.cache.1`,
      category: "cache_headers",
      severity: cc.includes("public") ? "high" : "medium",
      code: "missing_private_cache_control",
      title: "Private/authenticated response lacks Cache-Control: no-store or private",
      object: url,
      detail: `Observed Cache-Control: ${cc || "(missing)"}. Shared proxies or browser caches may store sensitive data.`,
      remediation: "Set Cache-Control: private, no-store on all authenticated or user-specific responses.",
    },
  ];
}

function lineOf(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

export function analyzeBundleTokenStorage(files: readonly AuthSourceFile[]): AuthFinding[] {
  const findings: AuthFinding[] = [];
  let seq = 0;
  const re = /(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`]([^"'`]*(?:token|jwt|auth|session|sb-)[^"'`]*)["'`]/gi;
  for (const file of files) {
    re.lastIndex = 0;
    for (let m = re.exec(file.content); m !== null; m = re.exec(file.content)) {
      findings.push({
        id: `auth.store.${++seq}`,
        category: "token_storage",
        severity: "medium",
        code: "token_in_web_storage",
        title: `Auth/session key "${m[1]}" stored in Web Storage`,
        object: file.name,
        detail: "Tokens in localStorage/sessionStorage are accessible to any script running in the origin (XSS impact).",
        file: file.name,
        line: lineOf(file.content, m.index),
        remediation: "Prefer HttpOnly, Secure, SameSite cookies for session tokens when feasible.",
      });
    }
  }
  return findings;
}

export function analyzeServerJwtAndAuth(files: readonly AuthSourceFile[]): AuthFinding[] {
  const findings: AuthFinding[] = [];
  let seq = 0;

  for (const file of files) {
    const content = file.content;
    const isMiddleware = /(?:^|\/)middleware\.(?:[jt]sx?)$/i.test(file.name);
    const isRouteHandler =
      /(?:^|\/)(?:app\/api\/.*\/route|pages\/api\/.*|routes?\/.*|controllers?\/.*|handlers?\/.*|functions\/.*\/index|actions?)\.(?:[cm]?[jt]sx?)$/i.test(file.name) ||
      /"use server"|'use server'|Deno\.serve\s*\(/.test(content);

    // 1. JWT decode without verify
    const decodeMatch = /\b(?:jwt\.decode|decodeJwt)\s*\(/.exec(content);
    const hasVerify = /\b(?:jwt\.verify|jwtVerify|verifyJwt|auth\.getUser)\s*\(/.test(content);
    if (decodeMatch !== null && !hasVerify) {
      findings.push({
        id: `auth.jwt.${++seq}.decode`,
        category: "jwt_validation",
        severity: "critical",
        code: "jwt_decode_without_verify",
        title: "JWT decoded without cryptographic signature verification",
        object: file.name,
        detail: "Detected jwt.decode/decodeJwt without a corresponding verify call in the same file.",
        file: file.name,
        line: lineOf(content, decodeMatch.index),
        remediation: "Verify the JWT signature, issuer, audience, and expiration server-side before trusting claims.",
      });
    }

    // 2. alg: 'none' or ignoreExpiration: true
    const noneAlg = /algorithms\s*:\s*\[[^\]]*["']none["']|ignoreExpiration\s*:\s*true/i.exec(content);
    if (noneAlg !== null) {
      findings.push({
        id: `auth.jwt.${++seq}.weak_opt`,
        category: "jwt_validation",
        severity: "critical",
        code: "jwt_weak_verification_option",
        title: "Weak JWT verification option detected (alg=none or ignoreExpiration)",
        object: file.name,
        detail: `Matched unsafe option: ${noneAlg[0]}`,
        file: file.name,
        line: lineOf(content, noneAlg.index),
        remediation: "Disallow alg 'none' and enforce exp, iss, and aud validation.",
      });
    }

    // 3. Trusting client-editable user_metadata for authz
    const userMeta = /\.user_metadata\.(?:role|is_admin|admin|permissions|org_id|tenant_id)\b/.exec(content);
    if (userMeta !== null) {
      findings.push({
        id: `auth.jwt.${++seq}.user_meta`,
        category: "jwt_validation",
        severity: "high",
        code: "trusts_user_metadata_claim",
        title: "Server authorization trusts user-editable user_metadata claim",
        object: file.name,
        detail: `Matched ${userMeta[0]}. Users can edit user_metadata via Supabase auth APIs.`,
        file: file.name,
        line: lineOf(content, userMeta.index),
        remediation: "Authorize using app_metadata or a server-managed roles table instead.",
      });
    }

    // 4. Middleware-only auth check on route handlers / server actions
    if (!isMiddleware && isRouteHandler) {
      const checksAuth = /\b(?:getUser|getServerSession|getClaims|verifyJwt|jwtVerify|requireAuth|requireAdmin|auth\(\))\b/.test(content);
      const accessesData = /\b(?:\.from\s*\(|prisma\.|db\.|sql`|supabase\.)/.test(content);
      if (accessesData && !checksAuth) {
        findings.push({
          id: `auth.mw.${++seq}`,
          category: "middleware_only_auth",
          severity: "high",
          code: "handler_missing_auth_check",
          title: "Route handler / server action accesses data without an inline auth check",
          object: file.name,
          detail: "Handler performs database/backend operations with no recognized auth check inside the file (may rely on middleware only).",
          file: file.name,
          line: 1,
          remediation: "Re-verify session and authorization inside every route handler and Server Action (defense in depth against middleware bypasses).",
        });
      }
    }
  }

  return findings;
}
