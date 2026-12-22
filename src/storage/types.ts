// Phase 8: Storage & Realtime types.
// Covers bucket listing probes, private object fetch & signed-URL TTL/guessability checks,
// SQL storage policy review (R), and realtime channel leak probes (B/P).

export type StorageSeverity = "critical" | "high" | "medium" | "low" | "info";
export type StorageVerdict = "EXPOSED" | "PROTECTED" | "INCONCLUSIVE";

export interface StorageBucketPolicy {
  bucket: string;
  isPublic: boolean;
  file?: string;
  line?: number;
}

export interface StoragePolicyFinding {
  id: string;
  severity: StorageSeverity;
  code: string;
  bucket: string;
  title: string;
  detail: string;
  file?: string;
  line?: number;
  remediation?: string;
}

export interface StorageObjectProbeResult {
  bucket: string;
  path: string;
  mode: "public_url" | "authenticated_url" | "signed_url" | "bucket_list";
  verdict: StorageVerdict;
  httpStatus: number | null;
  contentType?: string;
  bytes?: number | null;
  correlationId?: string;
  caveat?: string;
}

export interface SignedUrlFinding {
  bucket?: string;
  ttlSeconds: number | null;
  expiresAt?: string;
  excessiveTtl: boolean;
  guessablePath: boolean;
  verdict: StorageVerdict;
  detail: string;
}

export interface RealtimeProbeEvent {
  channel: string;
  table?: string;
  role: "anon" | "user_b";
  receivedForeignRow: boolean;
  eventCount: number;
  detail?: string;
}

export interface RealtimeAdapter {
  /** Optional caller-supplied WebSocket/Realtime probe. `src/storage/` never imports WebSocket directly. */
  subscribe(target: { projectRef: string; channel: string; table?: string; role: "anon" | "user_b" }): Promise<RealtimeProbeEvent>;
}

export interface StorageReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  complete: boolean;
  requests: { attempted: number; cap: number };
  ledgerHead?: { seq: number; sha256: string };
  summary: {
    bucketsDiscovered: number;
    publicBuckets: number;
    policyFindings: number;
    exposedObjects: number;
    protectedObjects: number;
    inconclusiveObjects: number;
    excessiveSignedUrls: number;
    realtimeLeaks: number;
  };
  buckets: StorageBucketPolicy[];
  policyFindings: StoragePolicyFinding[];
  objectProbes: StorageObjectProbeResult[];
  signedUrls: SignedUrlFinding[];
  realtimeProbes: RealtimeProbeEvent[];
  notTested: string[];
}
