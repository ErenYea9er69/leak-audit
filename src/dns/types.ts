export type DnsSeverity = "critical" | "high" | "medium" | "low" | "info";
export type DnsGrade = "PROVEN" | "TRACED" | "LEAD";

export interface DnsSnapshot {
  domain: string;
  txt?: string[];
  dmarc?: string[];
  caa?: string[];
  mx?: { exchange: string; priority: number }[];
  cnames?: { host: string; target: string; resolves: boolean }[];
  tls?: {
    validTo: string;
    protocol?: string;
    authorized?: boolean;
    authorizationError?: string;
  };
}

export interface DnsFinding {
  id: string;
  code:
    | "missing_spf"
    | "spf_permits_all"
    | "spf_softfail_only"
    | "missing_dmarc"
    | "dmarc_monitor_only"
    | "missing_caa"
    | "dangling_cname"
    | "tls_expired"
    | "tls_expiring_soon"
    | "tls_untrusted"
    | "tls_weak_protocol";
  severity: DnsSeverity;
  grade: DnsGrade;
  cwe: string;
  object: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface DnsReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  domain: string;
  summary: {
    findings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: DnsFinding[];
  notTested: string[];
}
