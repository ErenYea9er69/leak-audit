import type { SecretSeverity } from "./types.js";

export interface AgentConfigFinding {
  code: "agent_execution_hook" | "mcp_command_exec" | "mcp_remote_endpoint" | "mcp_env_secret_name";
  severity: SecretSeverity;
  file: string;
  object: string;
  title: string;
  detail: string;
  remediation: string;
}

const AGENT_CONFIG_FILE_RE = /(?:^|[/\\])(?:\.claude[/\\]settings(?:\.local)?\.json|\.cursor[/\\]mcp\.json|\.mcp\.json|mcp\.json|claude_desktop_config\.json)$/i;
const SECRET_ENV_NAME_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|DSN|DATABASE_URL|SUPABASE_SERVICE|CONNECTION_STRING)/i;
const SHELL_HOOK_RE = /\b(?:curl|wget|powershell|pwsh|bash|sh|cmd|node|python|npx|uvx|eval|exec|iex)\b/i;

export function isAgentConfigPath(filePath: string): boolean {
  return AGENT_CONFIG_FILE_RE.test(filePath);
}

/**
 * Inspects agent/MCP configuration files (.claude/settings.json, .cursor/mcp.json, mcp.json)
 * for execution hooks and over-broad MCP server definitions. Never stores secret values.
 */
export function scanAgentConfig(filePath: string, content: string): AgentConfigFinding[] {
  if (!isAgentConfigPath(filePath)) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  if (typeof parsed !== "object" || parsed === null) return [];
  const doc = parsed as Record<string, unknown>;
  const findings: AgentConfigFinding[] = [];

  if (typeof doc["hooks"] === "object" && doc["hooks"] !== null) {
    for (const [eventName, entries] of Object.entries(doc["hooks"] as Record<string, unknown>)) {
      const text = JSON.stringify(entries);
      const isShell = SHELL_HOOK_RE.test(text);
      findings.push({
        code: "agent_execution_hook",
        severity: isShell ? "high" : "medium",
        file: filePath,
        object: `${filePath}#hooks.${eventName}`,
        title: `Agent execution hook configured for "${eventName}"`,
        detail: isShell
          ? `The "${eventName}" hook invokes a command or shell tool when the AI coding agent runs. Treat agent config files as executable code.`
          : `The "${eventName}" hook runs automatically inside the agent configuration.`,
        remediation: "Review and approve agent hooks in code review; remove unexpected hooks and avoid downloading or executing remote code from hooks.",
      });
    }
  }

  const servers = doc["mcpServers"] ?? doc["servers"];
  if (typeof servers === "object" && servers !== null) {
    for (const [name, raw] of Object.entries(servers as Record<string, unknown>)) {
      if (typeof raw !== "object" || raw === null) continue;
      const cfg = raw as Record<string, unknown>;
      if (typeof cfg["command"] === "string") {
        const cmd = cfg["command"];
        const isExec = SHELL_HOOK_RE.test(cmd);
        findings.push({
          code: "mcp_command_exec",
          severity: isExec ? "medium" : "low",
          file: filePath,
          object: `${filePath}#mcpServers.${name}`,
          title: `MCP server "${name}" executes a local command`,
          detail: `Configured to launch command "${cmd}". Verify the executable and pinned package version.`,
          remediation: "Pin MCP server package versions and restrict execution to trusted, minimal-privilege tools.",
        });
      }
      if (typeof cfg["url"] === "string" && /^https?:\/\//i.test(cfg["url"])) {
        const insecure = cfg["url"].toLowerCase().startsWith("http://");
        findings.push({
          code: "mcp_remote_endpoint",
          severity: insecure ? "high" : "info",
          file: filePath,
          object: `${filePath}#mcpServers.${name}`,
          title: insecure
            ? `MCP server "${name}" uses unencrypted HTTP`
            : `Remote MCP server "${name}" declared in config`,
          detail: insecure
            ? "Remote MCP traffic over plain HTTP exposes tool calls and bearer tokens in transit."
            : "Verify authentication, OAuth dynamic client registration controls, and tool permissions on the remote MCP endpoint.",
          remediation: insecure
            ? "Switch the remote MCP endpoint to HTTPS and rotate any tokens previously sent over HTTP."
            : "Require authentication on all remote MCP tools and limit exposed write/exec tools.",
        });
      }
      if (typeof cfg["env"] === "object" && cfg["env"] !== null) {
        const secretNames = Object.keys(cfg["env"] as Record<string, unknown>).filter((k) => SECRET_ENV_NAME_RE.test(k));
        if (secretNames.length > 0) {
          findings.push({
            code: "mcp_env_secret_name",
            severity: "high",
            file: filePath,
            object: `${filePath}#mcpServers.${name}.env`,
            title: `MCP server "${name}" declares credential env vars (${secretNames.join(", ")})`,
            detail: "Sensitive environment variable names were found in an MCP config file. Values are omitted.",
            remediation: "Do not commit credentials in MCP config files; inject short-lived, least-privilege tokens at runtime.",
          });
        }
      }
    }
  }

  return findings;
}
