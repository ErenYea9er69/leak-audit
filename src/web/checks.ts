export type WebSeverity = "critical" | "high" | "medium" | "low" | "info";
export type WebGrade = "PROVEN" | "LEAD";

export interface WebFinding {
  id: string;
  code: string;
  category: "cors" | "security_headers" | "cookies" | "information_disclosure";
  severity: WebSeverity;
  grade: WebGrade;
  title: string;
  object: string;
  evidence: string;
  remediation: string;
}

export interface WebObservation {
  path: string;
  headStatus: number | null;
  optionsStatus: number | null;
  contentType?: string;
  headerNames: string[];
  cors: {
    allowOrigin: "none" | "wildcard" | "test-origin-reflected" | "other";
    allowCredentials: boolean;
    varyIncludesOrigin: boolean;
  };
}

const header = (headers: Record<string, string>, name: string): string => headers[name.toLowerCase()]?.trim() ?? "";
const hasDirective = (policy: string, directive: string): boolean =>
  new RegExp(`(?:^|;)\\s*${directive}\\b`, "i").test(policy);

function finding(
  id: string,
  code: string,
  category: WebFinding["category"],
  severity: WebSeverity,
  title: string,
  object: string,
  evidence: string,
  remediation: string,
  grade: WebGrade = "PROVEN",
): WebFinding {
  return { id, code, category, severity, grade, title, object, evidence, remediation };
}

/** Checks only the headers from the exact HTTP response supplied. Missing headers are not proof of exploitability. */
export function analyzeWebHeaders(path: string, headers: Record<string, string>): WebFinding[] {
  const out: WebFinding[] = [];
  const hsts = header(headers, "strict-transport-security");
  if (hsts === "") {
    out.push(finding("web.hsts", "missing_hsts", "security_headers", "low", "HSTS was absent", path,
      "The observed HTTPS response did not include Strict-Transport-Security.",
      "Set a suitable HSTS max-age after confirming every covered subdomain supports HTTPS."));
  } else {
    const age = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(hsts)?.[1];
    if (age === undefined || Number(age) < 15_552_000) {
      out.push(finding("web.hsts-age", "weak_hsts_max_age", "security_headers", "low", "HSTS max-age is missing or short", path,
        "The observed HSTS max-age is missing or below 180 days.",
        "Use a long max-age after checking the HTTPS readiness of the affected hostnames."));
    }
  }

  const contentType = header(headers, "content-type").toLowerCase();
  const htmlResponse = contentType.includes("text/html") || contentType.includes("application/xhtml+xml");
  const csp = header(headers, "content-security-policy");
  if (htmlResponse && csp === "") {
    out.push(finding("web.csp", "missing_csp", "security_headers", "low", "Content Security Policy was absent", path,
      "The observed HTML response did not include Content-Security-Policy. This is a defense-in-depth gap, not proof of XSS.",
      "Deploy a tested CSP. Start with report-only mode and avoid broad unsafe-inline or unsafe-eval allowances."));
  } else if (htmlResponse && /'unsafe-eval'/i.test(csp)) {
    out.push(finding("web.csp-eval", "csp_allows_unsafe_eval", "security_headers", "low", "CSP permits unsafe-eval", path,
      "The observed Content-Security-Policy contains unsafe-eval.",
      "Remove unsafe-eval where the application and its dependencies permit."));
  } else if (htmlResponse && /'unsafe-inline'/i.test(csp)) {
    out.push(finding("web.csp-inline", "csp_allows_unsafe_inline", "security_headers", "low", "CSP permits unsafe-inline", path,
      "The observed Content-Security-Policy contains unsafe-inline.",
      "Replace unsafe-inline with nonces or hashes where practical and validate the change against the frontend."));
  }

  if (!/\bnosniff\b/i.test(header(headers, "x-content-type-options"))) {
    out.push(finding("web.nosniff", "missing_nosniff", "security_headers", "low", "X-Content-Type-Options was absent or not nosniff", path,
      "The observed response did not set X-Content-Type-Options: nosniff.",
      "Set X-Content-Type-Options: nosniff on application responses."));
  }

  const framePolicy = header(headers, "x-frame-options");
  if (htmlResponse && framePolicy === "" && !hasDirective(csp, "frame-ancestors")) {
    out.push(finding("web.frame", "missing_frame_protection", "security_headers", "low", "No framing restriction was observed", path,
      "Neither X-Frame-Options nor CSP frame-ancestors appeared in the response.",
      "Set CSP frame-ancestors to the intended embedding policy, or use X-Frame-Options for older clients."));
  }

  if (header(headers, "permissions-policy") === "") {
    out.push(finding("web.permissions", "missing_permissions_policy", "security_headers", "info", "Permissions-Policy was absent", path,
      "The observed response did not set Permissions-Policy.",
      "Disable browser features the application does not need, such as camera, microphone, or geolocation."));
  }

  if (header(headers, "referrer-policy") === "") {
    out.push(finding("web.referrer", "missing_referrer_policy", "security_headers", "info", "Referrer-Policy was absent", path,
      "The observed response did not set a Referrer-Policy header.",
      "Choose a policy such as strict-origin-when-cross-origin or no-referrer."));
  }

  const server = header(headers, "server");
  const powered = header(headers, "x-powered-by");
  if (server !== "" || powered !== "") {
    const names = [server !== "" ? "Server" : "", powered !== "" ? "X-Powered-By" : ""].filter(Boolean).join(" and ");
    out.push(finding("web.banner", "server_banner_disclosure", "information_disclosure", "info", "Server technology headers are exposed", path,
      `${names} headers disclose implementation details. Values are omitted from the report.`,
      "Remove unnecessary product and version headers at the application or reverse-proxy layer."));
  }

  return out;
}

/** Uses a controlled untrusted Origin value. A reflected origin plus credentials is strong evidence of a CORS trust flaw. */
export function analyzeCors(
  path: string,
  headers: Record<string, string>,
  testOrigin: string,
  source: "HEAD" | "OPTIONS",
): WebFinding[] {
  const out: WebFinding[] = [];
  const allowOrigin = header(headers, "access-control-allow-origin");
  const allowCredentials = header(headers, "access-control-allow-credentials").toLowerCase() === "true";
  const vary = header(headers, "vary").split(",").some((v) => v.trim().toLowerCase() === "origin");

  if (allowOrigin === testOrigin) {
    if (allowCredentials) {
      out.push(finding(`web.cors.${source.toLowerCase()}`, "cors_untrusted_origin_with_credentials", "cors", "high",
        "CORS trusts an untrusted origin and allows credentials", path,
        `A request carrying Origin: ${testOrigin} received Access-Control-Allow-Origin: ${allowOrigin} and Access-Control-Allow-Credentials: true.`,
        "Use an exact allowlist of trusted origins. Never reflect arbitrary Origin values."));
    } else {
      out.push(finding(`web.cors.${source.toLowerCase()}`, "cors_reflects_untrusted_origin", "cors", "low",
        "CORS reflects an untrusted origin", path,
        `A request carrying Origin: ${testOrigin} received Access-Control-Allow-Origin: ${allowOrigin}, but credentials were not enabled. This alone does not prove private data exposure.`,
        "Return CORS headers only for exact trusted origins. Check whether the endpoint intentionally serves public data."));
    }
    if (!vary) {
      out.push(finding(`web.cors.vary.${source.toLowerCase()}`, "cors_dynamic_origin_without_vary", "cors", "medium",
        "Dynamic CORS response does not vary by Origin", path,
        "The response changed its CORS allow-origin value for the test origin but did not include Vary: Origin.",
        "Add Vary: Origin when the response varies its CORS headers by request origin."));
    }
  } else if (allowOrigin === "*") {
    out.push(finding(`web.cors.wildcard.${source.toLowerCase()}`, "cors_wildcard_origin", "cors", "info",
      "CORS allows every origin", path,
      "The response returned Access-Control-Allow-Origin: *. Browsers do not allow wildcard origin responses to expose credentialed responses.",
      "Keep wildcard access only on endpoints intended to be public and non-credentialed."));
  }
  return out;
}

export function classifyCors(headers: Record<string, string>, testOrigin: string): WebObservation["cors"] {
  const allowOrigin = header(headers, "access-control-allow-origin");
  return {
    allowOrigin: allowOrigin === "" ? "none" : allowOrigin === "*" ? "wildcard" : allowOrigin === testOrigin ? "test-origin-reflected" : "other",
    allowCredentials: header(headers, "access-control-allow-credentials").toLowerCase() === "true",
    varyIncludesOrigin: header(headers, "vary").split(",").some((v) => v.trim().toLowerCase() === "origin"),
  };
}

export function summarizeWebFindings(findings: readonly WebFinding[]): Record<WebSeverity, number> {
  const counts: Record<WebSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of findings) counts[item.severity]++;
  return counts;
}
