export type AiSeverity = "critical" | "high" | "medium" | "low" | "info";
export type AiGrade = "PROVEN" | "TRACED" | "LEAD";

export interface McpToolDescriptor {
  name: string;
  description?: string;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
  };
}

export interface McpServerSnapshot {
  name: string;
  url?: string;
  authRequired: boolean;
  oauthDynamicClientRegistration?: boolean;
  oauthAllowlistEnforced?: boolean;
  tools: McpToolDescriptor[];
}

export interface AiFinding {
  id: string;
  code:
    | "mcp_unauthenticated_tools"
    | "mcp_unauthenticated_write_tool"
    | "mcp_oauth_dcr_open"
    | "mcp_tool_description_poisoning"
    | "ai_raw_html_output_sink"
    | "ai_route_missing_auth_or_quota";
  severity: AiSeverity;
  grade: AiGrade;
  owasp: string;
  cwe: string;
  object: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface AiReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  summary: {
    serversChecked: number;
    sourcesChecked: number;
    findings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  findings: AiFinding[];
  notTested: string[];
}
