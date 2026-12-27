export type EgressSeverity = "critical" | "high" | "medium" | "low" | "info";
export type EgressGrade = "PROVEN" | "TRACED" | "LEAD";

export interface OutboundVendorEvent {
  vendor: string;
  destination: string;
  category?: "analytics" | "session_replay" | "support" | "chat" | "error_tracking" | "other";
  fields: string[];
}

export interface OAuthGrantSnapshot {
  appName: string;
  scopes: string[];
  lastUsedDate?: string;
}

export interface EgressFinding {
  id: string;
  code:
    | "vendor_receives_credential"
    | "vendor_receives_pii"
    | "oauth_overbroad_scope"
    | "oauth_stale_grant";
  severity: EgressSeverity;
  grade: EgressGrade;
  cwe: string;
  object: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface EgressReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  summary: {
    vendorEventsChecked: number;
    oauthGrantsChecked: number;
    findings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  findings: EgressFinding[];
  notTested: string[];
}
