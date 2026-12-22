// Phase 9: Secret exposure (B, R) types.
// Raw secret values are NEVER stored in findings or reports — only a 12-char SHA-256 fingerprint,
// classification, provider, length, location, and git exposure window metadata.

export type SecretClassification = "secret" | "publishable" | "identifier";
export type SecretSeverity = "critical" | "high" | "medium" | "low" | "info";
export type RotationUrgency = "immediate" | "high" | "medium" | "none";

export interface SecretPatternHit {
  fingerprint: string;
  provider: string;
  kind: string;
  classification: SecretClassification;
  severity: SecretSeverity;
  length: number;
  where: string;
  line: number;
  source: "bundle" | "repo" | "git_history";
}

export interface ExposureWindow {
  fingerprint: string;
  provider: string;
  kind: string;
  severity: SecretSeverity;
  firstSeenCommit?: string;
  firstSeenDate?: string;
  removedInCommit?: string;
  removedDate?: string;
  stillPresent: boolean;
  rotationUrgency: RotationUrgency;
  occurrences: number;
  locations: string[];
}

export interface TextInputFile {
  name: string;
  content: string;
}

export interface GitHistoryEntry {
  commit: string;
  date: string;
  /** Unified diff or commit patch text (e.g. from `git log -p`). */
  patch: string;
}

export interface SecretsReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  inputs: {
    bundleFiles: number;
    repoFiles: number;
    historyCommits: number;
  };
  summary: {
    secretFindings: number;
    criticalSecrets: number;
    highSecrets: number;
    publishableSuppressed: number;
    identifiersSuppressed: number;
    stillPresentSecrets: number;
  };
  /** Deduplicated critical/high/medium secret exposures with exposure windows. */
  exposures: ExposureWindow[];
  /** Individual hit locations (fingerprints only, never raw values). */
  hits: SecretPatternHit[];
  /** Counts of expected-public publishable keys/identifiers suppressed to prevent false positives. */
  suppressedByKind: Record<string, number>;
  notTested: string[];
}
