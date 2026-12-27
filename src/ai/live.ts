import type { Guard } from "../guard.js";
import type { Recorder } from "../recorder.js";
import { analyzeMcpServer } from "./checks.js";
import type { AiFinding, McpToolDescriptor } from "./types.js";

// Live bounded MCP & AI endpoint prober.
// Uses only safe read-only discovery probes (GET /.well-known/oauth-authorization-server,
// GET/OPTIONS on AI routes, and optional MCP JSON-RPC `tools/list` when explicitly opted in).
// Never sends destructive tool calls or unapproved paid inference prompts.

export interface LiveAiProbeOptions {
  guard: Guard;
  recorder: Recorder;
  mcpUrls?: readonly string[];
  aiUrls?: readonly string[];
}

export interface LiveAiProbeResult {
  findings: AiFinding[];
  notTested: string[];
}

export async function probeLiveAiAndMcp(opts: LiveAiProbeOptions): Promise<LiveAiProbeResult> {
  const findings: AiFinding[] = [];
  const notTested: string[] = [];
  let seq = 0;

  for (const rawUrl of opts.mcpUrls ?? []) {
    let origin: string;
    try {
      const u = new URL(rawUrl);
      if (u.protocol !== "https:") continue;
      origin = u.origin;
    } catch {
      continue;
    }

    // 1. Check OAuth Authorization Server metadata for open Dynamic Client Registration
    const wellKnownUrl = `${origin}/.well-known/oauth-authorization-server`;
    try {
      const { response: res } = await opts.recorder.request(
        { method: "GET", url: wellKnownUrl, headers: { accept: "application/json" } },
        { correlationId: `ai.oauth.${++seq}` },
      );
      if (res.status === 200) {
        const meta = JSON.parse(res.body) as { registration_endpoint?: string };
        if (typeof meta.registration_endpoint === "string" && meta.registration_endpoint.length > 0) {
          findings.push({
            id: `ai.live.dcr.${seq}`,
            code: "mcp_oauth_dcr_open",
            severity: "high",
            grade: "PROVEN",
            owasp: "ASI03",
            cwe: "CWE-287",
            object: wellKnownUrl,
            title: "MCP OAuth metadata advertises Dynamic Client Registration (registration_endpoint)",
            detail: `GET ${wellKnownUrl} returned a registration_endpoint without auth. Verify strict redirect-URI allowlists and client policies.`,
            remediation: "Restrict Dynamic Client Registration with pre-registered client metadata, strict redirect allowlists, and PKCE.",
          });
        }
      }
    } catch {
      notTested.push(`Could not inspect OAuth metadata at ${wellKnownUrl} (blocked or unreachable).`);
    }

    // 2. Check GET on the MCP endpoint itself (flags open SSE/HTTP exposure returning 200 without auth)
    try {
      const { response: res } = await opts.recorder.request(
        { method: "GET", url: rawUrl, headers: { accept: "application/json, text/event-stream" } },
        { correlationId: `ai.mcp.${++seq}` },
      );
      if (res.status === 200) {
        let tools: McpToolDescriptor[] = [];
        try {
          const parsed = JSON.parse(res.body) as { result?: { tools?: McpToolDescriptor[] }; tools?: McpToolDescriptor[] };
          tools = parsed.result?.tools ?? parsed.tools ?? [];
        } catch {
          tools = [];
        }
        if (tools.length > 0) {
          findings.push(...analyzeMcpServer({ name: rawUrl, url: rawUrl, authRequired: false, tools }));
        } else {
          findings.push({
            id: `ai.live.mcp.${seq}`,
            code: "mcp_unauthenticated_tools",
            severity: "medium",
            grade: "LEAD",
            owasp: "ASI01 / LLM06",
            cwe: "CWE-306",
            object: rawUrl,
            title: "MCP endpoint responded HTTP 200 without authentication",
            detail: "An unauthenticated GET returned HTTP 200. Confirm whether tool listing or SSE session setup requires auth.",
            remediation: "Require OAuth 2.1 / bearer authentication on all MCP endpoints before accepting connections or listing tools.",
          });
        }
      }
    } catch {
      notTested.push(`Could not probe MCP endpoint ${rawUrl} (blocked or unreachable).`);
    }
  }

  for (const rawUrl of opts.aiUrls ?? []) {
    try {
      const u = new URL(rawUrl);
      if (u.protocol !== "https:") continue;
      const { response: res } = await opts.recorder.request(
        { method: "OPTIONS", url: rawUrl },
        { correlationId: `ai.route.${++seq}` },
      );
      const allow = (res.headers["allow"] ?? "").toUpperCase();
      if (res.status === 200 && allow.includes("POST")) {
        findings.push({
          id: `ai.live.route.${seq}`,
          code: "ai_route_missing_auth_or_quota",
          severity: "medium",
          grade: "LEAD",
          owasp: "LLM10",
          cwe: "CWE-306",
          object: rawUrl,
          title: "AI endpoint advertises POST via unauthenticated OPTIONS",
          detail: "No paid prompt was sent. Confirm that unauthenticated POST requests return 401/403 and enforce per-user quotas and spend caps.",
          remediation: "Require authentication, per-user rate/token quotas, and hard provider-side spend limits.",
        });
      }
    } catch {
      notTested.push(`Could not probe AI route ${rawUrl} (blocked or unreachable).`);
    }
  }

  notTested.push("Paid inference prompts and destructive MCP tool invocations are never executed automatically.");
  return { findings, notTested };
}
