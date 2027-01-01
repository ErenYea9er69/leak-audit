import { renameSync, writeFileSync } from "node:fs";
import { UsageError } from "../errors.js";
import { detectWafChallenge } from "../security/waf.js";
import { resolve } from "node:path";
import type { Guard } from "../guard.js";
import type { Recorder } from "../recorder.js";
import type { Scope } from "../scope.js";
import { VERSION } from "../version.js";
import { createFetcher, ReconAbort } from "../recon/fetcher.js";
import { analyzeCors, analyzeWebHeaders, classifyCors, summarizeWebFindings, type WebFinding, type WebObservation } from "./checks.js";

export const WEB_USAGE = "stranger-test web <scope.json> <https-url> [--path </path> ...] [--max-requests N] [--out <file>]";
export const WEB_DESCRIPTION = "Run bounded, non-mutating web response checks: security headers, CORS, visible session-cookie flags, and server banners.";

interface WebReport {
  schema: 1;
  tool: string;
  target: { origin: string; startPath: string; environment: Scope["environment"] };
  startedAt: string;
  finishedAt: string;
  testOrigin: string;
  status: "completed" | "blocked";
  blockedReason?: string;
  requests: { attempted: number; cap: number };
  observations: WebObservation[];
  findings: WebFinding[];
  counts: ReturnType<typeof summarizeWebFindings>;
  notTested: string[];
}

const TEST_ORIGIN = "https://stranger-test.invalid";
const SESSION_COOKIE = /(?:session|sid|auth|token|jwt|sb-|__session|next-auth|access|refresh|user_id|csrf|logged_in|remember_me)/i;

function splitSetCookie(value: string): string[] {
  // Expires attributes contain a comma, but the next cookie starts with name=value.
  return value.split(/,(?=\s*[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}\s*=)/).map((v) => v.trim()).filter(Boolean);
}

function cookieFindings(path: string, raw: string): WebFinding[] {
  const out: WebFinding[] = [];
  let seq = 0;
  for (const cookie of splitSetCookie(raw)) {
    const first = cookie.split(";", 1)[0] ?? "";
    const name = first.slice(0, first.indexOf("=") < 0 ? first.length : first.indexOf("=")).trim();
    if (!SESSION_COOKIE.test(name)) continue;
    const attrs = cookie.split(";").slice(1).map((v) => v.trim().toLowerCase());
    const httpOnly = attrs.includes("httponly");
    const secure = attrs.includes("secure");
    const sameSite = attrs.find((v) => v.startsWith("samesite="))?.split("=", 2)[1] ?? "";
    if (!httpOnly) out.push({ id: `web.cookie.${++seq}.httponly`, code: "session_cookie_missing_httponly", category: "cookies", severity: "high", grade: "PROVEN", title: `Session cookie ${name || "(unnamed)"} lacks HttpOnly`, object: path, evidence: "The response set a session-like cookie without HttpOnly. The cookie value is not retained.", remediation: "Set HttpOnly on session and authentication cookies unless client-side access is an explicit, reviewed requirement." });
    if (!secure) out.push({ id: `web.cookie.${++seq}.secure`, code: "session_cookie_missing_secure", category: "cookies", severity: "high", grade: "PROVEN", title: `Session cookie ${name || "(unnamed)"} lacks Secure`, object: path, evidence: "The response set a session-like cookie without Secure.", remediation: "Set Secure on session and authentication cookies." });
    if (sameSite === "" || sameSite === "none") out.push({ id: `web.cookie.${++seq}.samesite`, code: "session_cookie_weak_samesite", category: "cookies", severity: "medium", grade: "PROVEN", title: `Session cookie ${name || "(unnamed)"} has weak or missing SameSite`, object: path, evidence: `Observed SameSite value: ${sameSite || "missing"}.`, remediation: "Use SameSite=Lax or Strict where application flows permit. If None is required, pair it with Secure and explicit CSRF protection." });
  }
  return out;
}

function safePath(url: URL): string {
  return `${url.pathname}${url.search === "" ? "" : "?…"}`;
}

function writePrivateJson(path: string, value: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  renameSync(tmp, path);
}

export async function webCommand(scope: Scope, scopePath: string, guard: Guard, recorder: Recorder, args: string[], out: (line: string) => void): Promise<number> {
  const [rawTarget, ...flags] = args;
  if (rawTarget === undefined || rawTarget.startsWith("--")) throw new UsageError("web needs an https URL");
  let base: URL;
  try {
    base = new URL(rawTarget);
  } catch {
    throw new UsageError("web needs a valid https URL");
  }
  if (base.protocol !== "https:" || base.username || base.password || base.hash || base.search !== "") throw new UsageError("web target must be an https URL without credentials, query, or fragment");

  const paths = [base.pathname || "/"];
  let maxRequests = Math.min(30, Math.max(2, Math.floor(guard.stats().remaining * 0.15)));
  let output = `${resolve(scopePath)}.web.json`;
  for (let i = 0; i < flags.length; i++) {
    const flag = flags[i]!;
    if (flag === "--path") {
      const value = flags[++i];
      if (value === undefined || !value.startsWith("/") || value.startsWith("//") || value.includes("#") || value.includes("?")) throw new UsageError("--path needs a same-origin absolute path without query or fragment");
      const parsed = new URL(value, base.origin);
      if (parsed.origin !== base.origin || parsed.username || parsed.password) throw new UsageError("--path must stay on the starting origin");
      if (!paths.includes(parsed.pathname)) paths.push(parsed.pathname);
      if (paths.length > 12) throw new UsageError("web checks are limited to 12 paths per run");
    } else if (flag === "--max-requests") {
      const value = flags[++i];
      if (value === undefined || !/^\d{1,3}$/.test(value) || Number(value) < 2 || Number(value) > 100) throw new UsageError("--max-requests must be a whole number from 2 to 100");
      maxRequests = Number(value);
    } else if (flag === "--out") {
      const value = flags[++i];
      if (value === undefined || value.trim() === "") throw new UsageError("--out needs a file name");
      output = resolve(value);
    } else throw new UsageError(`unknown web option: ${flag}`);
  }

  const startedAt = new Date().toISOString();
  const fetcher = createFetcher({ guard, recorder, maxRequests });
  const observations: WebObservation[] = [];
  const findings: WebFinding[] = [];
  const notTested: string[] = [
    "Only HEAD and OPTIONS were sent. Application GET, POST, PUT, PATCH, DELETE, Server Actions, and business workflows were not replayed.",
    "No authenticated session was supplied. User-specific cache behavior, account isolation, and role authorization require the auth/isolation phases.",
    "No payloads were sent for SQL injection, XSS, SSRF, command injection, path traversal, file upload, or deserialization checks.",
    "TLS certificate chain, DNS records, cloud IAM, container runtime, and deployment-provider controls were not independently enumerated by this phase.",
  ];
  let seq = 0;
  let blockedReason: string | undefined;
  try {
    for (const path of paths) {
      if (blockedReason !== undefined) {
        notTested.push(`Blocked path skipped after WAF/anti-bot challenge: ${path}`);
        continue;
      }
      if (fetcher.remaining() < 2) {
        notTested.push(`Remaining path not tested because the web phase request cap was reached: ${path}`);
        continue;
      }
      const url = new URL(path, base.origin).href;
      const pathLabel = path;
      const head = await fetcher.request(url, `web.head.${++seq}`, { method: "HEAD", headers: { Origin: TEST_ORIGIN } });
      const headHeaders: Record<string, string> = head.ok ? head.got.headers : {};
      const headWaf = detectWafChallenge(headHeaders, head.ok ? head.got.status : null);
      if (headWaf.detected) {
        blockedReason = `WAF/anti-bot challenge (${headWaf.provider ?? "unknown"}, ${headWaf.matchedHeader ?? "?"}) detected on ${path} (HTTP ${head.ok ? head.got.status : "?"}); stopped further requests to avoid hitting blocked endpoints.`;
        notTested.push(blockedReason);
        observations.push({
          path: pathLabel,
          headStatus: head.ok ? head.got.status : null,
          optionsStatus: null,
          ...(head.ok && headHeaders["content-type"] !== undefined ? { contentType: headHeaders["content-type"] } : {}),
          headerNames: Object.keys(headHeaders).sort(),
          cors: { allowOrigin: "none", allowCredentials: false, varyIncludesOrigin: false },
        });
        continue;
      }
      const options = await fetcher.request(url, `web.options.${++seq}`, {
        method: "OPTIONS",
        headers: {
          Origin: TEST_ORIGIN,
          "Access-Control-Request-Method": "GET",
          "Access-Control-Request-Headers": "authorization,content-type",
        },
      });
      const optionsHeaders: Record<string, string> = options.ok ? options.got.headers : {};
      const optionsWaf = detectWafChallenge(optionsHeaders, options.ok ? options.got.status : null);
      if (optionsWaf.detected) {
        blockedReason = `WAF/anti-bot challenge (${optionsWaf.provider ?? "unknown"}, ${optionsWaf.matchedHeader ?? "?"}) detected on ${path} OPTIONS (HTTP ${options.ok ? options.got.status : "?"}); stopped further requests to avoid hitting blocked endpoints.`;
        notTested.push(blockedReason);
      }
      const headUseful = head.ok && head.got.status >= 200 && head.got.status < 400;
      const optionsUseful = options.ok && options.got.status >= 200 && options.got.status < 300 && !optionsWaf.detected;
      if (!headUseful) notTested.push(`Response-header checks for ${path} were inconclusive because HEAD did not return a usable 2xx/3xx response.`);
      if (!optionsUseful) notTested.push(`CORS preflight for ${path} was not confirmed because OPTIONS did not return a 2xx response.`);
      const combinedFindings = [
        ...(headUseful ? analyzeWebHeaders(pathLabel, headHeaders) : []),
        ...(headUseful ? analyzeCors(pathLabel, headHeaders, TEST_ORIGIN, "HEAD") : []),
        ...(optionsUseful ? analyzeCors(pathLabel, optionsHeaders, TEST_ORIGIN, "OPTIONS") : []),
        ...(headUseful && headHeaders["set-cookie"] !== undefined ? cookieFindings(pathLabel, headHeaders["set-cookie"]!) : []),
      ];
      // Keep findings idempotent when HEAD and OPTIONS independently expose the same CORS behavior.
      for (const item of combinedFindings) if (!findings.some((existing) => existing.code === item.code && existing.object === item.object)) findings.push(item);
      observations.push({
        path: pathLabel,
        headStatus: head.ok ? head.got.status : null,
        optionsStatus: options.ok ? options.got.status : null,
        ...(head.ok && headHeaders["content-type"] !== undefined ? { contentType: headHeaders["content-type"] } : {}),
        headerNames: [...new Set([...Object.keys(headHeaders), ...Object.keys(optionsHeaders)])].sort(),
        cors: optionsUseful ? classifyCors(optionsHeaders, TEST_ORIGIN) : { allowOrigin: "none", allowCredentials: false, varyIncludesOrigin: false },
      });
    }
  } catch (error) {
    if (!(error instanceof ReconAbort)) throw error;
    notTested.push(`Web checks stopped early: ${error.code}`);
  }

  const report: WebReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    target: { origin: base.origin, startPath: base.pathname, environment: scope.environment },
    startedAt,
    finishedAt: new Date().toISOString(),
    testOrigin: TEST_ORIGIN,
    status: blockedReason !== undefined ? "blocked" : "completed",
    ...(blockedReason !== undefined ? { blockedReason } : {}),
    requests: { attempted: fetcher.spent, cap: fetcher.cap },
    observations,
    findings,
    counts: summarizeWebFindings(findings),
    notTested,
  };
  writePrivateJson(output, report);
  out(`web posture     ${findings.length} finding(s): high:${report.counts.high} medium:${report.counts.medium} low:${report.counts.low} info:${report.counts.info}`);
  out(`paths           ${observations.length}/${paths.length}`);
  out(`requests        ${fetcher.spent}/${fetcher.cap}`);
  for (const item of findings.slice(0, 20)) out(`  [${item.severity.toUpperCase()}] ${item.code} ${item.object}: ${item.title}`);
  for (const item of notTested) out(`  not tested      ${item}`);
  out(`report          ${output}`);
  out(`evidence        ${resolve(scopePath)}.evidence (run verify to check the ledger)`);
  return 0;
}
