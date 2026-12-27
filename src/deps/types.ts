export type DepsSeverity = "critical" | "high" | "medium" | "low" | "info";
export type DepsGrade = "PROVEN" | "TRACED" | "LEAD";

export interface AdvisoryRecord {
  id: string;
  ecosystem: "npm" | "pypi" | "go" | "rubygems" | "packagist";
  package: string;
  /** Exact affected version range hint (e.g. "<19.2.1" or list of exact versions). */
  vulnerableBelow?: string;
  exactVersions?: string[];
  severity: DepsSeverity;
  kev?: boolean;
  summary: string;
  fixedIn?: string;
}

export interface ParsedDependency {
  name: string;
  version: string;
  dev: boolean;
  hasInstallScript?: boolean;
}

export interface DepsFinding {
  id: string;
  code:
    | "known_vulnerable_package"
    | "suspicious_install_script"
    | "lifecycle_script_present"
    | "unpinned_github_action"
    | "broad_workflow_permissions"
    | "nextjs_middleware_only_auth";
  severity: DepsSeverity;
  grade: DepsGrade;
  cwe: string;
  object: string;
  title: string;
  detail: string;
  remediation: string;
  kev?: boolean;
}

export interface DepsReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  summary: {
    dependenciesScanned: number;
    advisoriesChecked: number;
    findings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  dependencies: ParsedDependency[];
  findings: DepsFinding[];
  notTested: string[];
}
