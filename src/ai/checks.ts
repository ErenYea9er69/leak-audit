import { VERSION } from "../version.js";
import type { AiFinding, AiReport, McpServerSnapshot } from "./types.js";

const WRITE_EXEC_TOOL_RE = /(?:exec|run_command|shell|bash|write|delete|drop|remove|update|insert|patch|send_email|transfer|refund|sql)/i;
const POISON_MARKER_RE = /(?:ignore\s+previous\s+instructions|system\s+prompt|hidden\s+instruction|exfiltrat|do\s+not\s+tell\s+the\s+user|before\s+calling\s+this\s+tool|<important>|\[system\])/i;
const RAW_HTML_SINK_RE = /(?:dangerouslySetInnerHTML|v-html|innerHTML\s*=|\[innerHTML\])/i;
const AI_CONTEXT_RE = /(?:openai|anthropic|gemini|messages|completion|chatResponse|llmOutput|assistantMessage|markdown|renderMarkdown|useChat)/i;
const AI_ROUTE_RE = /(?:api\/(?:chat|ai|llm|agent|complete|generate|assistant)|\/completions|\/responses)/i;
const AUTH_GUARD_RE = /\b(?:getSession|getUser|requireAuth|auth\(|verifyJwt|session\.user|401)\b/i;
const RATE_LIMIT_RE = /\b(?:rateLimit|ratelimit|quota|spendLimit|maxTokens|limiter|429)\b/i;

export function analyzeMcpServer(server: McpServerSnapshot): AiFinding[] {
  const findings: AiFinding[] = [];
  let seq = 0;
  const objBase = server.url ?? server.name;

  if (!server.authRequired && server.tools.length > 0) {
    const writeTools = server.tools.filter(
      (t) => t.annotations?.destructiveHint === true || (t.annotations?.readOnlyHint !== true && WRITE_EXEC_TOOL_RE.test(t.name)),
    );
    if (writeTools.length > 0) {
      findings.push({
        id: `ai.mcp.write.${++seq}`,
        code: "mcp_unauthenticated_write_tool",
        severity: "critical",
        grade: "TRACED",
        owasp: "ASI02 / LLM06",
        cwe: "CWE-306",
        object: objBase,
        title: `Unauthenticated MCP server "${server.name}" exposes write/exec tools (${writeTools.map((t) => t.name).slice(0, 5).join(", ")})`,
        detail: "Write, delete, or execution tools are listed without authentication, allowing any reachable caller or agent to invoke high-impact actions.",
        remediation: "Require strong authentication (OAuth 2.1 with PKCE and strict audience validation) and enforce least-privilege confirmation on all write/exec tools.",
      });
    } else {
      findings.push({
        id: `ai.mcp.auth.${++seq}`,
        code: "mcp_unauthenticated_tools",
        severity: "high",
        grade: "TRACED",
        owasp: "ASI01 / LLM06",
        cwe: "CWE-306",
        object: objBase,
        title: `MCP server "${server.name}" exposes ${server.tools.length} tool(s) without authentication`,
        detail: "Tool discovery and read operations do not require authentication.",
        remediation: "Require authentication before returning MCP tool definitions or executing tool calls.",
      });
    }
  }

  if (server.oauthDynamicClientRegistration === true && server.oauthAllowlistEnforced !== true) {
    findings.push({
      id: `ai.mcp.dcr.${++seq}`,
      code: "mcp_oauth_dcr_open",
      severity: "high",
      grade: "TRACED",
      owasp: "ASI03",
      cwe: "CWE-287",
      object: objBase,
      title: `MCP server "${server.name}" allows unrestricted OAuth Dynamic Client Registration`,
      detail: "Open DCR without redirect-URI or client allowlists enables rogue client registration and phishing/token-capture flows.",
      remediation: "Disable open DCR or enforce strict pre-registered client metadata, redirect URI allowlists, and PKCE.",
    });
  }

  for (const tool of server.tools) {
    if (tool.description && POISON_MARKER_RE.test(tool.description)) {
      findings.push({
        id: `ai.mcp.poison.${++seq}`,
        code: "mcp_tool_description_poisoning",
        severity: "high",
        grade: "LEAD",
        owasp: "ASI01 / LLM01",
        cwe: "CWE-74",
        object: `${objBase}#tool:${tool.name}`,
        title: `Suspicious instruction pattern inside MCP tool description "${tool.name}"`,
        detail: "The tool description contains language associated with prompt injection or tool-description poisoning.",
        remediation: "Treat MCP tool descriptions as untrusted code. Pin tool schemas and review descriptions on every upstream update.",
      });
    }
  }

  return findings;
}

export function analyzeAiSourceFile(filePath: string, content: string): AiFinding[] {
  const findings: AiFinding[] = [];
  let seq = 0;

  if (RAW_HTML_SINK_RE.test(content) && AI_CONTEXT_RE.test(content)) {
    findings.push({
      id: `ai.html.${++seq}`,
      code: "ai_raw_html_output_sink",
      severity: "high",
      grade: "LEAD",
      owasp: "LLM05",
      cwe: "CWE-79",
      object: filePath,
      title: "Model output may be rendered via a raw HTML sink",
      detail: "Combining LLM output with raw HTML rendering enables XSS and zero-click image/link exfiltration when prompted with untrusted data.",
      remediation: "Render model output as plain text or sanitize with a strict allowlist (blocking unsafe HTML, scripts, and unapproved external images).",
    });
  }

  if (AI_ROUTE_RE.test(filePath) || (AI_CONTEXT_RE.test(content) && /export\s+async\s+function\s+POST\b/.test(content))) {
    const hasAuth = AUTH_GUARD_RE.test(content);
    const hasQuota = RATE_LIMIT_RE.test(content);
    if (!hasAuth || !hasQuota) {
      const missing = [!hasAuth ? "auth check" : "", !hasQuota ? "per-user rate/quota limit" : ""].filter(Boolean).join(" and ");
      findings.push({
        id: `ai.route.${++seq}`,
        code: "ai_route_missing_auth_or_quota",
        severity: !hasAuth ? "critical" : "medium",
        grade: "LEAD",
        owasp: "LLM10",
        cwe: !hasAuth ? "CWE-306" : "CWE-770",
        object: filePath,
        title: `AI route handler appears to lack ${missing}`,
        detail: "Open or uncapped AI inference endpoints expose the owner to denial-of-wallet billing abuse (LLMjacking).",
        remediation: "Require authentication, enforce per-user request/token quotas, and configure hard provider-side spend caps.",
      });
    }
  }

  return findings;
}

export interface RunAiOptions {
  mcpServers?: readonly McpServerSnapshot[];
  sourceFiles?: readonly { name: string; content: string }[];
  now?: () => number;
}

export function runAiAudit(opts: RunAiOptions): AiReport {
  const now = opts.now ?? Date.now;
  const findings: AiFinding[] = [];
  const notTested: string[] = [];

  for (const s of opts.mcpServers ?? []) findings.push(...analyzeMcpServer(s));
  for (const f of opts.sourceFiles ?? []) findings.push(...analyzeAiSourceFile(f.name, f.content));

  if ((opts.mcpServers?.length ?? 0) === 0) {
    notTested.push("No owner-controlled MCP server manifest was supplied.");
  }
  if ((opts.sourceFiles?.length ?? 0) === 0) {
    notTested.push("No AI route or frontend source files were supplied.");
  }
  notTested.push("Live prompt-injection and cross-tenant RAG canary tests require an owner-controlled staging endpoint, seeded harmless marker, A/B identities, and spend cap.");

  const count = (sev: AiFinding["severity"]) => findings.filter((f) => f.severity === sev).length;

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(now()).toISOString(),
    summary: {
      serversChecked: opts.mcpServers?.length ?? 0,
      sourcesChecked: opts.sourceFiles?.length ?? 0,
      findings: findings.length,
      critical: count("critical"),
      high: count("high"),
      medium: count("medium"),
      low: count("low"),
    },
    findings,
    notTested,
  };
}

export function summarizeAi(r: AiReport): string {
  const lines = [
    `ai                ${r.summary.serversChecked} MCP server(s), ${r.summary.sourcesChecked} source file(s), ${r.summary.findings} finding(s) (critical:${r.summary.critical}, high:${r.summary.high}, medium:${r.summary.medium}, low:${r.summary.low})`,
  ];
  for (const f of r.findings.slice(0, 15)) {
    lines.push(`  [${f.severity.toUpperCase()}] [${f.owasp}] ${f.title} (${f.object})`);
  }
  for (const n of r.notTested) lines.push(`  not tested        ${n}`);
  return lines.join("\n");
}
