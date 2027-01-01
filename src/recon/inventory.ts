import { renameSync, writeFileSync } from "node:fs";
import { RedactionError } from "../errors.js";
import type { Redactor } from "../redact.js";
import type { ExposureResult } from "./exposure.js";
import type { Detection } from "./fingerprint.js";
import type { Reach } from "./fetcher.js";
import type { MergedResource } from "./resources.js";

// The inventory is what recon hands to the sections after it and to the report. It is the one place where recon output
// becomes something that may be written to disk, so it is held to the evidence rule: nothing in it can be a secret, a
// person's data, or the contents of a file. Keys appear as kind, length and a short hash; files as names and counts.
// The values the next section needs (the publishable key it will send) travel separately, in memory, as a Handoff,
// which has no serializer.

export interface KeyReport {
  format: "sb_publishable" | "sb_secret" | "jwt";
  class: "publishable" | "secret" | "user_token";
  role?: string;
  /** Short sha256 of the value. Only for publishable-class keys: lets two reports be compared without printing the key. */
  fingerprint?: string;
  length: number;
  expired?: boolean;
  where: string;
}

export interface SupabaseProjectReport {
  ref: string;
  /** Absent when only a key naming the project was found (a custom domain in front of Supabase is likely). */
  url?: string;
  customDomainSuspected: boolean;
  /** Whether the declared scope covers this project. The sections after recon refuse a project that is not in scope. */
  scope: Reach;
  publishableKeys: KeyReport[];
  /** How the key was tied to this project: its own `ref` claim, sitting next to the URL, or being the only project. */
  pairing: ("claim" | "adjacent" | "only-project")[];
  refMismatch: boolean;
}

export interface FirebaseProjectReport {
  projectId?: string;
  authDomain?: string;
  storageBucket?: string;
  databaseURL?: string;
  /** Present but not printed: message sender id, app id, measurement id, api key. */
  hasApiKey: boolean;
  apiKeyFingerprint?: string;
  where: string;
  scope: Reach;
}

export interface ApiBaseReport {
  origin: string;
  samplePaths: string[];
  mentions: number;
  scope: Reach;
}

export interface ThirdPartyReport {
  provider: string;
  kind: string;
  /** Printed for identifiers that are public on every page load (analytics ids); absent for keys. */
  id?: string;
  fingerprint?: string;
  length: number;
  count: number;
  where: string;
}

export interface SourceMapReport {
  script: string;
  map: string;
  via: "comment" | "inline" | "guess";
  status: "exposed" | "not_found" | "inconclusive";
  httpStatus: number | null;
  sources?: { total: number; firstParty: number; thirdParty: number; tooling: number };
  /** The map embeds the original source text. */
  hasSourcesContent?: boolean;
  /** The map was cut off at the read limit. */
  truncated?: boolean;
  /** First-party source paths, at most 60, home directory user names removed. */
  paths?: string[];
  homeDirectoryLeaked?: boolean;
  reason?: string;
}

export interface ResourceReport extends MergedResource {
  /** Where the name came from: the shipped code, the page, or original source recovered from a source map. */
  origins: ("bundle" | "page" | "source-map")[];
}

export interface Inventory {
  schema: 1;
  tool: string;
  target: { url: string; host: string };
  startedAt: string;
  finishedAt: string;
  /** false when the run stopped early; `aborted` says why. What is listed is what was found before the stop. */
  complete: boolean;
  blockedByWaf?: boolean;
  blockedReason?: string;
  aborted?: { code: string; message: string };
  requests: { attempted: number; cap: number; skipped: Record<string, number> };
  page: { url: string; status: number | null; contentType: string; redirects: number; headerNames?: string[] };
  stack: Detection[];
  backends: { supabase: SupabaseProjectReport[]; firebase: FirebaseProjectReport[]; apis: ApiBaseReport[] };
  thirdPartyKeys: ThirdPartyReport[];
  /**
   * Secret-class keys seen in public code: described, never kept. Each is critical on its own and is for the
   * secret-exposure section to confirm and rate; recon only makes sure it is never used or stored.
   */
  secretClassKeys: { kind: "supabase_secret_key" | "supabase_service_role_jwt" | "supabase_user_token"; length: number; where: string }[];
  otherJwtCount: number;
  scripts: { fetched: { path: string; bytes: number }[]; notFetched: { reason: string; count: number }[]; externalHosts: { host: string; scope: Reach; mentions: number }[] };
  sourceMaps: SourceMapReport[];
  routes: {
    pages: { path: string; via: string[] }[];
    apiPaths: { path: string; mentions: number }[];
    serverActions: { idPrefix: string; name?: string }[];
    graphql: { path: string; status: "answers" | "present" | "not_found" | "inconclusive"; httpStatus: number | null }[];
    robotsDisallow: string[];
    sitemap: { urls: number; samePathCount: number; foreignHosts: number };
  };
  resources: ResourceReport[];
  exposure: ExposureResult[];
  /** What this run did not or could not look at, for the report's not-tested section. */
  notTested: string[];
}

/** What the next section needs and a report must not contain. Held in memory only. */
export interface Handoff {
  supabase: { ref: string; url: string; keys: { value: string; format: "sb_publishable" | "jwt"; fingerprint: string }[]; scope: Reach }[];
  firebase: { projectId?: string; authDomain?: string; storageBucket?: string; databaseURL?: string }[];
  apiBases: string[];
}

export interface ReconResult {
  inventory: Inventory;
  handoff: Handoff;
}

/**
 * Masks every string in the inventory with the evidence redactor, then checks that masking changed nothing further
 * (a fixed point) and that none of `forbidden` (the raw key values recon saw) survives anywhere in the output.
 */
export function sanitizeInventory(inv: Inventory, redactor: Redactor, forbidden: readonly string[]): Inventory {
  const walk = (v: unknown, depth: number): unknown => {
    if (depth > 20) throw new RedactionError("inventory nests too deeply");
    if (typeof v === "string") return redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1)]));
    return v;
  };
  const clean = walk(inv, 0) as Inventory;
  const text = JSON.stringify(clean);
  for (const f of forbidden) {
    if (f.length >= 8 && text.includes(f)) throw new RedactionError("a key value reached the inventory; nothing was written");
  }
  const again = JSON.stringify(walk(clean, 0));
  if (again !== text) throw new RedactionError("the inventory is not stable under redaction; nothing was written");
  return clean;
}

/** A few lines for a terminal. */
export function summarize(inv: Inventory): string {
  const lines: string[] = [];
  const high = inv.stack.filter((d) => d.confidence !== "low").map((d) => `${d.name}${d.confidence === "medium" ? "?" : ""}`);
  lines.push(`target     ${inv.target.url}`);
  lines.push(`stack      ${high.length > 0 ? high.join(", ") : "nothing recognised"}`);
  for (const s of inv.backends.supabase) lines.push(`supabase   ${s.ref}  scope:${s.scope}  publishable keys:${s.publishableKeys.length}${s.customDomainSuspected ? "  custom domain suspected" : ""}`);
  for (const f of inv.backends.firebase) lines.push(`firebase   ${f.projectId ?? "(project id not found)"}  scope:${f.scope}`);
  for (const a of inv.backends.apis) lines.push(`api        ${a.origin}  scope:${a.scope}`);
  if (inv.secretClassKeys.length > 0) lines.push(`SECRET-CLASS KEYS IN PUBLIC CODE: ${inv.secretClassKeys.length} (described, not stored; confirm in the secret-exposure section)`);
  const by = (k: string): number => inv.resources.filter((r) => r.kind === k).length;
  lines.push(`resources  tables:${by("table")} buckets:${by("bucket")} rpc:${by("rpc")} edge functions:${by("edge_function")} collections:${by("firestore_collection")}`);
  lines.push(`routes     pages:${inv.routes.pages.length} api paths:${inv.routes.apiPaths.length} server actions:${inv.routes.serverActions.length}`);
  lines.push(`maps       ${inv.sourceMaps.filter((m) => m.status === "exposed").length} exposed of ${inv.sourceMaps.length} checked`);
  const exp = inv.exposure.filter((e) => e.status === "exposed" || e.status === "likely");
  lines.push(`exposure   ${exp.length} of ${inv.exposure.length} probes answered${exp.length > 0 ? `: ${exp.map((e) => `${e.path} (${e.status})`).join(", ")}` : ""}`);
  lines.push(`requests   ${inv.requests.attempted} of ${inv.requests.cap}${inv.complete ? "" : `  STOPPED EARLY: ${inv.aborted?.code ?? "?"}`}`);
  return lines.join("\n");
}

/** Writes the inventory to `path` through a temporary file, so a reader never sees half of it. Owner-only permissions. */
export function writeInventoryFile(path: string, inv: Inventory): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(inv, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  renameSync(tmp, path);
}
