import { isDeepStrictEqual } from "node:util";
import { ReconAbort } from "../recon/fetcher.js";
import { categoriesForColumn } from "../anon/sensitivity.js";
import type { AnonReport } from "../anon/types.js";
import {
  BudgetExceededError,
  KillSwitchError,
  LedgerCorruptError,
  LedgerWriteError,
  RedactionError,
  StrangerTestError,
  WindowExpiredError,
  WindowNotOpenError,
} from "../errors.js";
import type { Guard } from "../guard.js";
import type { IsolationConfig, MassAssignmentTarget, ResolvedRole, RoleName } from "../isolation/types.js";
import type { Ledger } from "../ledger.js";
import type { Recorder } from "../recorder.js";
import type { Redactor } from "../redact.js";
import type { Scope } from "../scope.js";
import { VERSION } from "../version.js";
import type { ExposureFieldResult, FieldInjectionResult, MassAssignmentReport, MassAssignmentResult } from "./types.js";

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const FATAL = [BudgetExceededError, KillSwitchError, LedgerCorruptError, LedgerWriteError, RedactionError, WindowExpiredError, WindowNotOpenError] as const;

interface ResponseSummary {
  status: number | null;
  body: string;
  errorCode?: string;
}

export interface MassAssignmentOptions {
  guard: Guard;
  recorder: Recorder;
  redactor: Redactor;
  scope: Scope;
  config: IsolationConfig;
  ledger?: Ledger;
  anonReport?: AnonReport;
  uiBundles?: readonly { name: string; content: string }[];
  /** Hard per-run cap. Each mutation reserves enough budget for write, readback, and possible restoration. */
  maxRequests?: number;
  now?: () => number;
}

function roleHeaders(role: ResolvedRole): Record<string, string> {
  if (role.apiKey === undefined) throw new Error("role has no publishable API key");
  const headers: Record<string, string> = {
    apikey: role.apiKey,
    "accept-profile": "public",
  };
  if (role.token !== undefined) headers.authorization = `Bearer ${role.token}`;
  return headers;
}

function rowFromBody(body: string): Record<string, unknown> | null {
  try {
    const data: unknown = JSON.parse(body);
    if (Array.isArray(data)) return data.length === 1 && isRecord(data[0]) ? data[0] : null;
    return isRecord(data) ? data : null;
  } catch {
    return null;
  }
}

function tableUrl(target: MassAssignmentTarget, select = true): string {
  const u = new URL(`https://${target.projectRef}.supabase.co/rest/v1/${target.table}`);
  u.searchParams.set(target.idColumn, `eq.${target.recordId}`);
  if (select) {
    u.searchParams.set("select", "*");
    u.searchParams.set("limit", "1");
  }
  return u.toString().replace(/%2A/g, "*");
}

function roleFor(config: IsolationConfig, name: RoleName): ResolvedRole | undefined {
  return config.roles[name];
}

function targetValid(scope: Scope, target: MassAssignmentTarget): string | null {
  if (!scope.allowed_actions.includes("canary_write")) return "scope does not authorize canary writes";
  if (!scope.canary_tables.includes(target.table)) return "table is not in scope.canary_tables";
  if (!scope.targets.supabase_projects.includes(target.projectRef)) return "project is not in scope.targets.supabase_projects";
  if (Object.hasOwn(target.injected, target.idColumn)) return "probe payload may not overwrite the record id used to pin the canary row";
  return null;
}

function safeTarget(target: MassAssignmentTarget): string {
  return `${target.projectRef}.supabase.co/rest/v1/${target.table}`;
}

function correlation(index: number, step: string): string {
  return `ma.${index}.${step}`;
}

function sensitiveCategories(table: string, field: string): string[] {
  const name = table.toLowerCase();
  const signals = {
    health: /patient|medical|health|clinic|diagnos|prescription|medication|allerg|immuniz|vaccin|therapy|hospital|diabet|mental|symptom/.test(name),
    person: /user|profile|customer|client|member|employee|patient|person|contact|account|student|staff|lead|subscriber|applicant|candidate|attendee|guest|passenger|driver|rider|author|owner|resident|volunteer|donor|tenant/.test(name),
    transaction: /invoice|payment|order|transaction|purchase|subscription|billing|receipt|charge|refund|payout/.test(name),
    messages: /message|chat|conversation|inbox|comment|diary|journal|feedback/.test(name),
  };
  return categoriesForColumn(field, signals);
}

function collectStrings(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 8) return;
  if (typeof value === "string") {
    if (value.length >= 8) out.add(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (isRecord(value)) {
    for (const item of Object.values(value)) collectStrings(item, out, depth + 1);
  }
}

function sqlStateFromBody(body: string): string | undefined {
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    return typeof parsed?.["code"] === "string" ? parsed["code"] : undefined;
  } catch {
    return undefined;
  }
}

function scanExposure(report: AnonReport | undefined, bundles: readonly { name: string; content: string }[] | undefined): ExposureFieldResult[] {
  if (report === undefined || !Array.isArray(report.projects)) return [];
  const out: ExposureFieldResult[] = [];
  for (const project of report.projects) {
    if (!isRecord(project) || !Array.isArray(project.results)) continue;
    for (const resource of project.results) {
      if (!isRecord(resource) || resource.kind !== "table" || resource.verdict !== "READABLE" || !Array.isArray(resource.columns) || typeof resource.name !== "string") continue;
      const table = resource.name;
      for (const field of resource.columns) {
        if (typeof field !== "string" || field.length === 0 || field.length > 128) continue;
        const categories = sensitiveCategories(table, field);
        if (categories.length === 0) continue;
        let reference: ExposureFieldResult["bundleReference"] = "not_checked";
        if (bundles !== undefined && bundles.length > 0) {
          const esc = field.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
          const pattern = new RegExp(`(?:\\.?\\b${esc}\\s*:|\\.\\s*${esc}\\b|\\?\\.\\s*${esc}\\b|\\[["']${esc}["']\\])`);
          reference = bundles.some((bundle) => pattern.test(bundle.content)) ? "found" : "not_found";
        }
        out.push({ schema: typeof resource.schema === "string" ? resource.schema : "public", table, field, sensitive: true, categories, bundleReference: reference });
      }
    }
  }
  return out;
}

async function send(
  opts: MassAssignmentOptions,
  index: number,
  step: string,
  method: "GET" | "PATCH",
  url: string,
  role: ResolvedRole,
  body?: string,
): Promise<ResponseSummary> {
  try {
    const result = await opts.recorder.request({
      method,
      url,
      headers: {
        ...roleHeaders(role),
        ...(method === "PATCH" ? { "content-profile": "public", "content-type": "application/json", prefer: "return=minimal" } : {}),
      },
      ...(body !== undefined ? { body } : {}),
    }, { correlationId: correlation(index, step) });
    return { status: result.response.status, body: result.response.body };
  } catch (e) {
    if (FATAL.some((type) => e instanceof type)) {
      const err = e as StrangerTestError;
      throw new ReconAbort(err.code, "Phase 6 stopped because the engagement guard or evidence ledger stopped the request");
    }
    return {
      status: null,
      body: "",
      ...(e instanceof StrangerTestError ? { errorCode: e.code } : {}),
    };
  }
}

function failedResult(target: MassAssignmentTarget, verdict: MassAssignmentResult["verdict"], caveat: string, ids: string[] = []): MassAssignmentResult {
  return {
    name: target.name,
    target: safeTarget(target),
    actorRole: target.actorRole,
    verdict,
    writeStatus: null,
    verifyStatus: null,
    fields: Object.keys(target.injected).map((field) => ({ field, verdict: "INCONCLUSIVE" })),
    cleanup: "unknown",
    correlationIds: ids,
    caveat,
  };
}

async function runTarget(opts: MassAssignmentOptions, target: MassAssignmentTarget, index: number, budget: { cap: number; spent: number }): Promise<MassAssignmentResult> {
  const invalid = targetValid(opts.scope, target);
  if (invalid !== null) return failedResult(target, "INCONCLUSIVE", invalid);
  const actor = roleFor(opts.config, target.actorRole);
  const restore = roleFor(opts.config, target.restoreRole);
  if (actor === undefined) return failedResult(target, "INCONCLUSIVE", `role ${target.actorRole} is not configured with a real credential`);
  if (restore === undefined) return failedResult(target, "INCONCLUSIVE", `restore role ${target.restoreRole} is not configured with a real credential`);
  if (actor.apiKey === undefined || (target.actorRole !== "anon" && actor.token === undefined)) {
    return failedResult(target, "INCONCLUSIVE", `role ${target.actorRole} is missing its publishable API key or user token`);
  }
  if (restore.apiKey === undefined || (target.restoreRole !== "anon" && restore.token === undefined)) {
    return failedResult(target, "INCONCLUSIVE", `restore role ${target.restoreRole} is missing its publishable API key or user token`);
  }

  // Six requests cover actor baseline, restore-role positive control, write, readback, restore, and restore verification.
  if (budget.cap - budget.spent < 6) return failedResult(target, "INCONCLUSIVE", "fewer than six Phase 6 requests remain; no write was attempted");
  const ids: string[] = [];
  const url = tableUrl(target);
  const before = await send(opts, index, "base", "GET", url, actor);
  budget.spent++;
  ids.push(correlation(index, "base"));
  if (before.status === null || before.status < 200 || before.status >= 300) {
    return failedResult(target, "INCONCLUSIVE", "the actor role did not produce a successful canary-row baseline", ids);
  }
  const original = rowFromBody(before.body);
  if (original === null || String(original[target.idColumn]) !== target.recordId || String(original[target.ownerColumn]) !== target.ownerId) {
    return failedResult(target, "INCONCLUSIVE", "the actor baseline did not verify the declared canary row and owner", ids);
  }
  const restoreBaseline = target.restoreRole === target.actorRole
    ? { status: before.status, body: before.body }
    : await send(opts, index, "control", "GET", url, restore);
  if (target.restoreRole !== target.actorRole) {
    budget.spent++;
    ids.push(correlation(index, "control"));
  }
  const restoreRow = rowFromBody(restoreBaseline.body);
  if (restoreBaseline.status === null || restoreBaseline.status < 200 || restoreBaseline.status >= 300 || restoreRow === null || String(restoreRow[target.idColumn]) !== target.recordId) {
    return failedResult(target, "INCONCLUSIVE", "the restore role failed its positive control; no write was attempted", ids);
  }

  const active: Record<string, unknown> = {};
  const fieldResults = new Map<string, FieldInjectionResult>();
  for (const [field, value] of Object.entries(target.injected)) {
    if (!Object.hasOwn(original, field) || !Object.hasOwn(restoreRow, field)) {
      fieldResults.set(field, { field, verdict: "INCONCLUSIVE" });
    } else if (isDeepStrictEqual(original[field], value)) {
      fieldResults.set(field, { field, verdict: "INCONCLUSIVE" });
    } else if (!isDeepStrictEqual(original[field], restoreRow[field])) {
      fieldResults.set(field, { field, verdict: "INCONCLUSIVE" });
    } else {
      active[field] = value;
    }
  }
  if (Object.keys(active).length === 0) {
    return {
      ...failedResult(target, "INCONCLUSIVE", "no injected property had a distinct, restorable value in the live canary baseline", ids),
      fields: [...fieldResults.values()],
      cleanup: "unchanged",
    };
  }

  const patchBody = JSON.stringify(active);
  const write = await send(opts, index, "write", "PATCH", url, actor, patchBody);
  budget.spent++;
  ids.push(correlation(index, "write"));
  const after = await send(opts, index, "readback", "GET", url, restore);
  budget.spent++;
  ids.push(correlation(index, "readback"));
  const updated = rowFromBody(after.body);
  if (updated === null || after.status === null || after.status < 200 || after.status >= 300) {
    return {
      ...failedResult(target, "INCONCLUSIVE", "the live readback failed after the write attempt; record cleanup needs operator review", ids),
      writeStatus: write.status,
      verifyStatus: after.status,
      cleanup: "unknown",
    };
  }

  const changed: Record<string, unknown> = {};
  for (const [field, value] of Object.entries(active)) {
    if (isDeepStrictEqual(updated[field], value)) {
      fieldResults.set(field, { field, verdict: "PERSISTED" });
      changed[field] = restoreRow[field];
    } else if (isDeepStrictEqual(updated[field], original[field])) {
      fieldResults.set(field, { field, verdict: "NOT_PERSISTED" });
    } else {
      fieldResults.set(field, { field, verdict: "INCONCLUSIVE" });
      changed[field] = restoreRow[field];
    }
  }

  let unrestorableChange = false;
  for (const [field, value] of Object.entries(updated)) {
    if (field === target.idColumn || Object.hasOwn(active, field)) continue;
    if (!Object.hasOwn(restoreRow, field)) {
      if (!isDeepStrictEqual(value, undefined)) unrestorableChange = true;
    } else if (!isDeepStrictEqual(value, restoreRow[field])) {
      changed[field] = restoreRow[field];
    }
  }
  for (const field of Object.keys(restoreRow)) {
    if (field !== target.idColumn && !Object.hasOwn(updated, field)) {
      changed[field] = restoreRow[field];
    }
  }

  let cleanup: MassAssignmentResult["cleanup"] = "unchanged";
  if (Object.keys(changed).length > 0 || unrestorableChange) {
    const restoreBody = JSON.stringify(changed);
    if (Object.keys(changed).length > 0) {
      const restored = await send(opts, index, "restore", "PATCH", url, restore, restoreBody);
      budget.spent++;
      ids.push(correlation(index, "restore"));
      const final = await send(opts, index, "cleanup", "GET", url, restore);
      budget.spent++;
      ids.push(correlation(index, "cleanup"));
      const finalRow = rowFromBody(final.body);
      const restoredOk = restored.status !== null && restored.status >= 200 && restored.status < 300 && final.status !== null && final.status >= 200 && final.status < 300 && finalRow !== null && Object.entries(changed).every(([field, value]) => isDeepStrictEqual(finalRow[field], value));
      cleanup = restoredOk && !unrestorableChange ? "restored" : "failed";
    } else {
      cleanup = "failed";
    }
  }

  const fields = [...fieldResults.values()];
  const hasPersisted = fields.some((f) => f.verdict === "PERSISTED");
  const hasUnknown = fields.some((f) => f.verdict === "INCONCLUSIVE");
  const writeCode = sqlStateFromBody(write.body);
  const authDeniedUnproven = (write.status === 401 || write.status === 403) && writeCode !== "42501";
  const verdict: MassAssignmentResult["verdict"] = hasPersisted
    ? "VULNERABLE"
    : hasUnknown ||
        authDeniedUnproven ||
        cleanup === "failed" ||
        write.status === null ||
        write.status === 429 ||
        write.status >= 500 ||
        write.status < 200 ||
        (write.status >= 300 && write.status < 400)
      ? "INCONCLUSIVE"
      : "PROTECTED";
  return {
    name: target.name,
    target: safeTarget(target),
    actorRole: target.actorRole,
    verdict,
    writeStatus: write.status,
    verifyStatus: after.status,
    fields,
    cleanup,
    correlationIds: ids,
    ...(cleanup === "failed"
      ? { caveat: "one or more changed canary fields could not be restored and independently verified" }
      : authDeniedUnproven
        ? { caveat: "PATCH returned 401/403 without SQLSTATE 42501; refusing to mark PROTECTED (possible expired JWT or WAF block)" }
        : {}),
  };
}

export async function runMassAssignment(opts: MassAssignmentOptions): Promise<MassAssignmentReport> {
  const now = opts.now ?? Date.now;
  const startedAt = now();
  const cap = Math.min(opts.maxRequests ?? Math.min(200, Math.floor(opts.guard.stats().remaining * 0.6)), opts.guard.stats().remaining);
  const budget = { cap: Math.max(0, cap), spent: 0 };
  const results: MassAssignmentResult[] = [];
  for (let i = 0; i < opts.config.massAssignment.length; i++) {
    results.push(await runTarget(opts, opts.config.massAssignment[i]!, i + 1, budget));
  }
  const exposure = scanExposure(opts.anonReport, opts.uiBundles);
  const notTested: string[] = [];
  if (opts.config.massAssignment.length === 0) notTested.push("No Phase 6 canary field-injection targets were declared.");
  if (opts.anonReport === undefined) notTested.push("Response over-exposure comparison was not run because no Phase 4 report was supplied.");
  else if (opts.uiBundles === undefined || opts.uiBundles.length === 0) notTested.push("Response fields were not compared with UI usage because no real UI source or bundle was supplied.");
  notTested.push("Create-path field injection was not run; this Phase 6 implementation updates and restores existing canary rows only.");
  const summary = {
    tested: results.filter((r) => r.verdict !== "INCONCLUSIVE").length,
    vulnerable: results.filter((r) => r.verdict === "VULNERABLE").length,
    protected: results.filter((r) => r.verdict === "PROTECTED").length,
    inconclusive: results.filter((r) => r.verdict === "INCONCLUSIVE").length,
  };
  const report: MassAssignmentReport = {
    schema: 1,
    tool: `stranger-test/${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    complete: results.length > 0 && results.every((r) => r.verdict !== "INCONCLUSIVE" && r.cleanup !== "failed" && r.cleanup !== "unknown"),
    requests: { attempted: budget.spent, cap: budget.cap },
    ...(opts.ledger !== undefined ? { ledgerHead: opts.ledger.head() } : {}),
    summary,
    results,
    exposure,
    notTested,
  };
  return sanitizeMassAssignmentReport(report, opts.redactor, opts.config);
}

function sanitizeMassAssignmentReport(report: MassAssignmentReport, redactor: Redactor, config: IsolationConfig): MassAssignmentReport {
  const walk = (value: unknown, key?: string): unknown => {
    if (typeof value === "string") {
      if (key === "sha256" && /^[0-9a-f]{64}$/.test(value)) return value;
      return redactor.text(value);
    }
    if (Array.isArray(value)) return value.map((item) => walk(item));
    if (typeof value === "object" && value !== null) {
      return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, walk(v, k)]));
    }
    return value;
  };
  const clean = walk(report) as MassAssignmentReport;
  const text = JSON.stringify(clean);
  for (const role of Object.values(config.roles)) {
    if (role?.token !== undefined && role.token.length >= 8 && text.includes(role.token)) throw new RedactionError("credential reached Phase 6 report; nothing was written");
    if (role?.apiKey !== undefined && role.apiKey.length >= 8 && text.includes(role.apiKey)) throw new RedactionError("credential reached Phase 6 report; nothing was written");
  }
  for (const target of config.massAssignment) {
    const forbidden = new Set<string>([target.recordId, target.ownerId]);
    collectStrings(target.injected, forbidden);
    for (const value of forbidden) if (value.length >= 8 && text.includes(value)) throw new RedactionError("canary row value reached Phase 6 report; nothing was written");
  }
  if (JSON.stringify(walk(clean)) !== text) throw new RedactionError("Phase 6 report was not stable under redaction; nothing was written");
  return clean;
}

export function summarizeMassAssignment(report: MassAssignmentReport): string {
  const lines = [
    `Phase 6 mass assignment: ${report.summary.tested} verified, ${report.summary.vulnerable} vulnerable, ${report.summary.protected} protected, ${report.summary.inconclusive} inconclusive`,
  ];
  for (const result of report.results) lines.push(`  ${result.verdict.padEnd(12)} ${result.target} (${result.name}); cleanup ${result.cleanup}`);
  if (report.exposure.length > 0) {
    lines.push(`Response fields: ${report.exposure.length} sensitive fields observed in Phase 4 output`);
    for (const field of report.exposure) lines.push(`  ${field.bundleReference.padEnd(10)} ${field.schema}.${field.table}.${field.field} [${field.categories.join(", ")}]`);
  }
  for (const item of report.notTested) lines.push(`  not tested  ${item}`);
  return lines.join("\n");
}
