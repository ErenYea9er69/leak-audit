import type { Guard } from "../guard.js";
import type { SqlFileInput } from "../internals/types.js";
import type { Ledger } from "../ledger.js";
import type { Recorder } from "../recorder.js";
import type { Redactor } from "../redact.js";
import { createFetcher, ReconAbort } from "../recon/fetcher.js";
import type { Inventory } from "../recon/inventory.js";
import { RedactionError } from "../errors.js";
import { VERSION } from "../version.js";
import { reviewStoragePolicies } from "./policy.js";
import { analyzeSignedUrl } from "./signed-url.js";
import type {
  RealtimeAdapter,
  RealtimeProbeEvent,
  SignedUrlFinding,
  StorageObjectProbeResult,
  StorageReport,
  StorageVerdict,
} from "./types.js";

export interface StorageProbeTarget {
  bucket: string;
  /** Optional known private object path inside the bucket. */
  privatePath?: string;
}

export interface StorageOptions {
  guard?: Guard;
  recorder?: Recorder;
  redactor: Redactor;
  ledger?: Ledger;
  projectRef?: string;
  anonKey?: string;
  inventory?: Inventory;
  sqlFiles?: readonly SqlFileInput[];
  buckets?: readonly StorageProbeTarget[];
  signedUrls?: readonly string[];
  realtimeAdapter?: RealtimeAdapter;
  maxRequests?: number;
  now?: () => number;
}

function classifyObjectStatus(status: number): StorageVerdict {
  if (status >= 200 && status < 300) return "EXPOSED";
  if (status === 400 || status === 401 || status === 403 || status === 404) return "PROTECTED";
  return "INCONCLUSIVE";
}

function sanitizeStorageReport(report: StorageReport, redactor: Redactor, rawSecrets: readonly string[]): StorageReport {
  const walk = (v: unknown, depth: number, key?: string): unknown => {
    if (depth > 20) throw new RedactionError("storage report nests too deeply");
    if (typeof v === "string" && key === "sha256" && /^[0-9a-f]{64}$/.test(v)) return v;
    if (typeof v === "string") return redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1, k)]));
    }
    return v;
  };
  const clean = walk(report, 0) as StorageReport;
  const text = JSON.stringify(clean);
  for (const s of rawSecrets) {
    if (s.length >= 8 && text.includes(s)) throw new RedactionError("a credential or signed token reached the storage report; nothing was written");
  }
  if (JSON.stringify(walk(clean, 0)) !== text) throw new RedactionError("storage report is not stable under redaction; nothing was written");
  return clean;
}

export async function runStorage(opts: StorageOptions): Promise<StorageReport> {
  const now = opts.now ?? Date.now;
  const startedAt = now();
  const notTested: string[] = [];
  const rawSecrets: string[] = [];
  if (opts.anonKey !== undefined) rawSecrets.push(opts.anonKey);
  for (const u of opts.signedUrls ?? []) {
    try {
      const tok = new URL(u).searchParams.get("token");
      if (tok !== null) rawSecrets.push(tok);
    } catch { /* ignore invalid URL */ }
  }

  // 1. Offline SQL policy review (R)
  const policyReview = opts.sqlFiles !== undefined && opts.sqlFiles.length > 0 ? reviewStoragePolicies(opts.sqlFiles) : { buckets: [], findings: [] };
  if (opts.sqlFiles === undefined || opts.sqlFiles.length === 0) {
    notTested.push("No SQL migrations supplied; storage.buckets / storage.objects policy review was skipped.");
  }

  // 2. Signed URL TTL & guessability analysis
  const signedUrls: SignedUrlFinding[] = (opts.signedUrls ?? []).map(analyzeSignedUrl);

  // 3. Bucket & private object probes (B/P)
  const objectProbes: StorageObjectProbeResult[] = [];
  const discoveredBuckets = new Set<string>();
  for (const b of opts.buckets ?? []) discoveredBuckets.add(b.bucket);
  for (const b of policyReview.buckets) discoveredBuckets.add(b.bucket);
  for (const r of opts.inventory?.resources ?? []) if (r.kind === "bucket") discoveredBuckets.add(r.name);

  let attempted = 0;
  let cap = 0;
  let complete = true;
  if (opts.guard !== undefined && opts.recorder !== undefined && opts.projectRef !== undefined && opts.anonKey !== undefined) {
    cap = Math.max(1, opts.maxRequests ?? Math.min(100, Math.floor(opts.guard.stats().remaining * 0.4)));
    const f = createFetcher({ guard: opts.guard, recorder: opts.recorder, maxRequests: cap });
    const origin = `https://${opts.projectRef}.supabase.co`;
    const headers: Record<string, string> = { apikey: opts.anonKey };
    if (opts.anonKey.startsWith("eyJ")) headers["authorization"] = `Bearer ${opts.anonKey}`;
    let seq = 0;

    try {
      for (const target of opts.buckets ?? []) {
        if (f.remaining() <= 0) {
          complete = false;
          notTested.push(`Storage probe for bucket "${target.bucket}" skipped: request budget exhausted.`);
          continue;
        }
        // Bucket listing probe via guard-approved read-only POST /storage/v1/object/list/<bucket> (limit <= 3)
        if (opts.guard.stats().remaining > 0) {
          const listUrl = `${origin}/storage/v1/object/list/${encodeURIComponent(target.bucket)}`;
          const listStep = `stg.list.${++seq}`;
          const listOut = await f.request(listUrl, listStep, {
            method: "POST",
            headers: { ...headers, "content-type": "application/json" },
            body: JSON.stringify({ prefix: "", limit: 3, offset: 0 }),
          });
          if (listOut.ok) {
            let count = 0;
            try {
              const parsed: unknown = JSON.parse(listOut.got.body);
              if (Array.isArray(parsed)) count = parsed.length;
            } catch { /* non-JSON */ }
            const exposed = listOut.got.status >= 200 && listOut.got.status < 300 && count > 0;
            objectProbes.push({
              bucket: target.bucket,
              path: "(list)",
              mode: "bucket_list",
              verdict: exposed ? "EXPOSED" : listOut.got.status >= 200 && listOut.got.status < 300 ? "PROTECTED" : classifyObjectStatus(listOut.got.status),
              httpStatus: listOut.got.status,
              bytes: Buffer.byteLength(listOut.got.body),
              correlationId: listStep,
              ...(exposed ? { caveat: `Listed ${count} object(s) anonymously via POST /storage/v1/object/list/${target.bucket}.` } : {}),
            });
          } else {
            objectProbes.push({ bucket: target.bucket, path: "(list)", mode: "bucket_list", verdict: "INCONCLUSIVE", httpStatus: null, correlationId: listStep, caveat: listOut.why });
          }
        }
        if (target.privatePath !== undefined) {
          const cleanPath = target.privatePath.replace(/^\/+/, "");
          const authUrl = `${origin}/storage/v1/object/authenticated/${encodeURIComponent(target.bucket)}/${cleanPath}`;
          const step = `stg.priv.${++seq}`;
          const out = await f.get(authUrl, step, { headers });
          if (out.ok) {
            objectProbes.push({
              bucket: target.bucket,
              path: cleanPath,
              mode: "authenticated_url",
              verdict: classifyObjectStatus(out.got.status),
              httpStatus: out.got.status,
              contentType: (out.got.headers["content-type"] ?? "").split(";")[0]!.trim(),
              bytes: Buffer.byteLength(out.got.body),
              correlationId: step,
            });
          } else {
            objectProbes.push({ bucket: target.bucket, path: cleanPath, mode: "authenticated_url", verdict: "INCONCLUSIVE", httpStatus: null, correlationId: step, caveat: out.why });
          }

          if (f.remaining() > 0) {
            const pubUrl = `${origin}/storage/v1/object/public/${encodeURIComponent(target.bucket)}/${cleanPath}`;
            const pubStep = `stg.pub.${++seq}`;
            const pubOut = await f.get(pubUrl, pubStep, { headers });
            if (pubOut.ok) {
              objectProbes.push({
                bucket: target.bucket,
                path: cleanPath,
                mode: "public_url",
                verdict: classifyObjectStatus(pubOut.got.status),
                httpStatus: pubOut.got.status,
                contentType: (pubOut.got.headers["content-type"] ?? "").split(";")[0]!.trim(),
                bytes: Buffer.byteLength(pubOut.got.body),
                correlationId: pubStep,
              });
            }
          }
        }
      }
    } catch (e) {
      if (!(e instanceof ReconAbort)) throw e;
      complete = false;
      notTested.push(`Storage HTTP probes stopped early: ${e.code}`);
    }
    attempted += f.spent;
  } else if ((opts.buckets ?? []).some((b) => b.privatePath !== undefined)) {
    notTested.push("Live private object fetch probes were skipped (requires guard, recorder, projectRef, and anonKey).");
  }

  // 4. Realtime leak probes (B/P)
  const realtimeProbes: RealtimeProbeEvent[] = [];
  const rtTables = (opts.inventory?.resources ?? []).filter((r) => r.kind === "realtime_table").map((r) => r.name);
  if (opts.realtimeAdapter !== undefined && opts.projectRef !== undefined && rtTables.length > 0) {
    for (const table of rtTables) {
      for (const role of ["anon", "user_b"] as const) {
        realtimeProbes.push(await opts.realtimeAdapter.subscribe({ projectRef: opts.projectRef, channel: `realtime:public:${table}`, table, role }));
      }
    }
  } else {
    notTested.push("Live Realtime channel subscription probes require an injected realtimeAdapter (src/storage never opens raw sockets directly).");
  }

  const head = opts.ledger?.head();
  const report: StorageReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    complete,
    requests: { attempted, cap },
    ...(head !== undefined ? { ledgerHead: head } : {}),
    summary: {
      bucketsDiscovered: discoveredBuckets.size,
      publicBuckets: policyReview.buckets.filter((b) => b.isPublic).length,
      policyFindings: policyReview.findings.length,
      exposedObjects: objectProbes.filter((p) => p.verdict === "EXPOSED").length,
      protectedObjects: objectProbes.filter((p) => p.verdict === "PROTECTED").length,
      inconclusiveObjects: objectProbes.filter((p) => p.verdict === "INCONCLUSIVE").length,
      excessiveSignedUrls: signedUrls.filter((s) => s.excessiveTtl).length,
      realtimeLeaks: realtimeProbes.filter((r) => r.receivedForeignRow).length,
    },
    buckets: policyReview.buckets,
    policyFindings: policyReview.findings,
    objectProbes,
    signedUrls,
    realtimeProbes,
    notTested: [...new Set(notTested)],
  };

  return sanitizeStorageReport(report, opts.redactor, rawSecrets);
}

export function summarizeStorage(r: StorageReport): string {
  const lines = [
    `storage           buckets:${r.summary.bucketsDiscovered} (public:${r.summary.publicBuckets}) policy_findings:${r.summary.policyFindings} objects(exposed:${r.summary.exposedObjects}, protected:${r.summary.protectedObjects}, inconclusive:${r.summary.inconclusiveObjects}) excessive_signed_urls:${r.summary.excessiveSignedUrls} realtime_leaks:${r.summary.realtimeLeaks}`,
  ];
  for (const f of r.policyFindings.slice(0, 15)) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.code} ${f.bucket}: ${f.title}`);
  }
  for (const p of r.objectProbes) {
    lines.push(`  ${p.verdict.padEnd(12)} ${p.mode} ${p.bucket}/${p.path} HTTP ${p.httpStatus ?? "?"}`);
  }
  for (const s of r.signedUrls) {
    lines.push(`  ${s.verdict.padEnd(12)} signed_url ${s.bucket ?? "?"}: ${s.detail}`);
  }
  for (const item of r.notTested) lines.push(`  not tested        ${item}`);
  return lines.join("\n");
}
