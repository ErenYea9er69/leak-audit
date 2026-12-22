import { randomBytes } from "node:crypto";
import { collectValues } from "../anon/report.js";
import { curlFor, headersFor, type RequestSpec } from "../anon/repro.js";
import { columnsOf } from "../anon/sensitivity.js";
import { embedPaths, type Guard } from "../guard.js";
import type { Ledger } from "../ledger.js";
import type { Recorder } from "../recorder.js";
import type { Redactor } from "../redact.js";
import { createFetcher, ReconAbort, type Got } from "../recon/fetcher.js";
import type { Inventory } from "../recon/inventory.js";
import { VERSION } from "../version.js";
import { classifyIsolationProbe, classifyRoleControl, extractRecordIds } from "./classify.js";
import { sanitizeIsolationReport } from "./report.js";
import {
  DEFAULT_ROLE_ENV,
  ROLE_NAMES,
  type BaselineResult,
  type BypassTarget,
  type HorizontalTarget,
  type IsolationConfig,
  type IsolationReport,
  type ProbeKind,
  type ProbeResult,
  type ResolvedRole,
  type RoleControl,
  type RoleName,
  type TenantTarget,
  type VerticalTarget,
} from "./types.js";

// Phase 5: Two-account isolation (P).
// Every request goes through recorder -> guard -> transport (GET only, limit<=3 on PostgREST reads,
// no secret-class keys, every hop logged in the hash-chained ledger).
//
// Probes:
//   1. Role control checks (anon, user_a, user_b, admin_test_org, tenant_2)
//   2. Horizontal IDOR: user_a requests user_b's canary object (verifies user_b baseline first)
//   3. Vertical privilege: regular user (or anon) calls admin tables/RPCs/routes
//   4. Tenant boundary: org 1 member requests org 2's canary record (verifies tenant_2 baseline first)
//   5. Direct-API bypass: replays UI-hidden calls straight at the backend (config + optional recon inventory)

export interface IsolationOptions {
  guard: Guard;
  recorder: Recorder;
  redactor: Redactor;
  config: IsolationConfig;
  /** Optional Phase 3 inventory to auto-discover admin / hidden API routes for vertical and direct-API bypass probes. */
  inventory?: Inventory;
  ledger?: Ledger;
  /** Most requests this section may attempt. Default: 60% of remaining guard budget, capped at 400. */
  maxRequests?: number;
  now?: () => number;
  nonce?: () => string;
}

const corr = (n: number, kind: string, role: string, name: string, suffix = ""): string =>
  `iso.${kind}${n}.${role}.${name.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 24)}${suffix}`.slice(0, 64);

const isPostgrestUrl = (url: string): boolean => {
  try {
    return /(?:^|\/)rest\/v1\/[^/]+/i.test(new URL(url).pathname);
  } catch {
    return false;
  }
};

const safeTargetLabel = (url: string): string => {
  try {
    const u = new URL(url);
    return `${u.hostname}${u.pathname}`;
  } catch {
    return "invalid";
  }
};

function specForRole(role: ResolvedRole, url: string, anonKeyEnv: string, schema?: string): { spec: RequestSpec; key?: string; bearer?: string } {
  const extra: Record<string, string> = {};
  if (schema !== undefined && schema !== "public") extra["Accept-Profile"] = schema;
  const hasApiKey = role.apiKey !== undefined;
  const hasToken = role.token !== undefined;
  if (hasApiKey && hasToken) {
    return {
      spec: { url, keyMode: "apikey+bearer", extra, keyVar: anonKeyEnv, bearerVar: role.envVar },
      key: role.apiKey,
      bearer: role.token,
    };
  }
  if (hasToken) {
    return {
      spec: { url, keyMode: "none", extra, bearerVar: role.envVar },
      bearer: role.token,
    };
  }
  if (hasApiKey) {
    const keyMode = role.format === "jwt" ? "apikey+bearer" : "apikey";
    return {
      spec: { url, keyMode, extra, keyVar: role.role === "anon" ? role.envVar : anonKeyEnv },
      key: role.apiKey,
    };
  }
  return { spec: { url, keyMode: "none", extra } };
}

function buildRestTableUrl(
  baseUrl: string,
  table: string,
  filters: Record<string, string>,
  select?: string,
  limit = 1,
): string {
  const origin = new URL(baseUrl).origin;
  const u = new URL(`${origin}/rest/v1/${encodeURIComponent(table)}`);
  const sel = select ?? "*";
  u.searchParams.set("select", sel);
  for (const [k, v] of Object.entries(filters)) u.searchParams.set(k, `eq.${v}`);
  u.searchParams.set("limit", String(Math.min(3, Math.max(1, limit))));
  const embeds = embedPaths(sel);
  if (embeds !== null) {
    for (const p of embeds) u.searchParams.set(`${p}.limit`, "1");
  }
  return u.toString().replace(/%2A/g, "*");
}

function buildRestRpcUrl(baseUrl: string, rpc: string, limit = 1): string {
  const origin = new URL(baseUrl).origin;
  const u = new URL(`${origin}/rest/v1/rpc/${encodeURIComponent(rpc)}`);
  u.searchParams.set("limit", String(Math.min(3, Math.max(1, limit))));
  return u.toString();
}

function buildRepro(spec: RequestSpec, role: ResolvedRole, verdict: ProbeResult["verdict"], httpStatus: number | null, outcome: string, code?: string, ownerMatched?: boolean) {
  const envHint = spec.keyMode === "apikey+bearer" && spec.bearerVar !== undefined && spec.keyVar !== spec.bearerVar
    ? `Set ${spec.keyVar} and ${spec.bearerVar} first. `
    : `Set ${role.envVar} first. `;
  const status = httpStatus === null ? "no answer" : `HTTP ${httpStatus}`;
  const codeTxt = code !== undefined ? `, error code ${code}` : "";
  const matchTxt = ownerMatched === true ? " Owner canary ID matched." : "";
  return {
    curl: curlFor(spec),
    verdict: `${verdict}: ${status}${codeTxt}; ${outcome}.${matchTxt}`,
    expect: `${envHint}This is LEAKED if the attacking role receives unauthorized data; 42501, empty array, or app 401/403/404 with a valid token means BLOCKED.`,
  };
}

function collectInventoryBypass(inventory: Inventory | undefined, existing: readonly BypassTarget[]): { extra: BypassTarget[]; skippedPost: number } {
  if (inventory === undefined) return { extra: [], skippedPost: 0 };
  const seen = new Set(existing.map((b) => b.url));
  const extra: BypassTarget[] = [];
  const origin = new URL(inventory.target.url).origin;
  for (const p of inventory.routes.apiPaths) {
    if (!/admin|internal|private|staff|billing|users|org|tenant/i.test(p.path)) continue;
    if (!/^\/[A-Za-z0-9_\-./]{1,200}$/.test(p.path)) continue;
    const url = `${origin}${p.path}`;
    if (seen.has(url)) continue;
    seen.add(url);
    extra.push({ name: `inventory:${p.path}`, url, attackerRoles: ["user_a"], note: "Discovered in Phase 3 recon inventory." });
  }
  const skippedPost = inventory.routes.serverActions.length + inventory.routes.graphql.filter((g) => g.status !== "not_found").length;
  return { extra, skippedPost };
}

export async function runIsolation(opts: IsolationOptions): Promise<IsolationReport> {
  const { guard, recorder, redactor, config } = opts;
  const now = opts.now ?? Date.now;
  const nonce = opts.nonce ?? ((): string => randomBytes(4).toString("hex"));
  const startedAt = now();
  const cap = Math.max(1, opts.maxRequests ?? Math.min(400, Math.floor(guard.stats().remaining * 0.6)));
  const f = createFetcher({ guard, recorder, maxRequests: cap });
  const anonKeyEnv = config.anonKeyEnv ?? "ANON_KEY";

  const rawSecrets: string[] = [];
  if (config.anonKey !== undefined) rawSecrets.push(config.anonKey);
  for (const r of Object.values(config.roles)) {
    if (r?.token !== undefined) rawSecrets.push(r.token);
    if (r?.apiKey !== undefined) rawSecrets.push(r.apiKey);
  }
  const declaredIds = new Set<string>();
  for (const t of config.horizontal) if (t.ownerId !== undefined) declaredIds.add(t.ownerId);
  for (const t of config.tenant) {
    if (t.ownerId !== undefined) declaredIds.add(t.ownerId);
    if (t.tenantId !== undefined) declaredIds.add(t.tenantId);
  }
  const rowValues = new Set<string>();
  const notTested: string[] = [];
  const roleControls: RoleControl[] = [];
  const usableRoles = new Set<RoleName>();
  const results: ProbeResult[] = [];
  let aborted: { code: string; message: string } | undefined;
  let complete = true;
  let seq = 0;

  const noteData = (data: unknown): void => {
    if (data !== undefined) collectValues(data, rowValues);
  };

  try {
    // 1. Validate each configured role with a control request.
    for (const roleName of ROLE_NAMES) {
      const role = config.roles[roleName];
      if (role === undefined) {
        roleControls.push({ role: roleName, status: "missing", httpStatus: null, envVar: DEFAULT_ROLE_ENV[roleName], note: "Not configured." });
        continue;
      }
      const controlTarget = role.controlUrl ?? (config.supabaseUrl !== undefined ? `${new URL(config.supabaseUrl).origin}/rest/v1/st_probe_${nonce()}?select=*&limit=1` : undefined);
      if (controlTarget === undefined) {
        // No control endpoint available; proceed cautiously but record why status is unknown.
        usableRoles.add(roleName);
        roleControls.push({
          role: roleName,
          status: "unknown",
          httpStatus: null,
          fingerprint: role.fingerprint,
          format: role.format,
          envVar: role.envVar,
          note: "No controlUrl or supabaseUrl configured; credential validity was not pre-verified.",
        });
        continue;
      }
      if (f.remaining() <= 0) {
        complete = false;
        notTested.push(`Role control for ${roleName} skipped: request budget exhausted.`);
        roleControls.push({ role: roleName, status: "unknown", httpStatus: null, fingerprint: role.fingerprint, format: role.format, envVar: role.envVar, note: "Budget exhausted." });
        continue;
      }
      const step = `iso.control.${roleName}.${role.fingerprint.slice(0, 8)}`;
      const built = specForRole(role, controlTarget, anonKeyEnv);
      const out = await f.get(controlTarget, step, { headers: headersFor(built.spec, built.key, built.bearer) });
      if (!out.ok) {
        roleControls.push({ role: roleName, status: "unknown", httpStatus: null, fingerprint: role.fingerprint, format: role.format, envVar: role.envVar, correlationId: step, note: `Control request failed (${out.why}).` });
        usableRoles.add(roleName);
        continue;
      }
      const mode = role.controlUrl === undefined && isPostgrestUrl(controlTarget) ? "postgrest" : "http";
      const status = classifyRoleControl({ status: out.got.status, headers: out.got.headers, body: out.got.body }, mode);
      roleControls.push({ role: roleName, status, httpStatus: out.got.status, fingerprint: role.fingerprint, format: role.format, envVar: role.envVar, correlationId: step });
      if (status === "accepted" || status === "unknown") usableRoles.add(roleName);
      else notTested.push(`Role ${roleName} (${role.fingerprint}): credential rejected at control check (HTTP ${out.got.status}); probes using this role were skipped.`);
    }

    // Helper: run owner/admin baseline request.
    async function runBaseline(roleName: RoleName, url: string, schema: string | undefined, step: string): Promise<{ baseline: BaselineResult; data?: unknown; got?: Got }> {
      const role = config.roles[roleName];
      if (role === undefined || !usableRoles.has(roleName)) {
        return { baseline: { role: roleName, ok: false, httpStatus: null, returned: null, correlationId: step, note: `Role ${roleName} unavailable or rejected.` } };
      }
      const built = specForRole(role, url, anonKeyEnv, schema);
      const out = await f.get(url, step, { headers: headersFor(built.spec, built.key, built.bearer) });
      if (!out.ok) {
        return { baseline: { role: roleName, ok: false, httpStatus: null, returned: null, correlationId: step, note: `Baseline failed (${out.why}).` } };
      }
      const cls = classifyIsolationProbe(
        { status: out.got.status, headers: out.got.headers, body: out.got.body },
        { kind: "vertical_privilege", isPostgrest: isPostgrestUrl(url) },
      );
      noteData(cls.data);
      const ok = cls.verdict === "LEAKED" && (cls.returned ?? 0) > 0;
      return {
        baseline: {
          role: roleName,
          ok,
          httpStatus: out.got.status,
          returned: cls.returned,
          correlationId: step,
          ...(ok ? {} : { note: cls.caveat ?? `Baseline returned ${cls.outcome}.` }),
        },
        data: cls.data,
        got: out.got,
      };
    }

    // 2. Horizontal IDOR probes (user_a -> user_b canary object).
    for (const t of config.horizontal) {
      if (f.remaining() <= 0) {
        complete = false;
        notTested.push(`Horizontal probe "${t.name}" skipped: request budget exhausted.`);
        continue;
      }
      const ownerRoleName = t.ownerRole ?? "user_b";
      const attackerRoleName = t.attackerRole ?? "user_a";
      const url = t.url ?? (config.supabaseUrl !== undefined && t.table !== undefined && t.idColumn !== undefined && t.ownerId !== undefined
        ? buildRestTableUrl(config.supabaseUrl, t.table, { [t.idColumn]: t.ownerId }, t.select)
        : undefined);
      if (url === undefined) {
        notTested.push(`Horizontal probe "${t.name}": missing supabaseUrl or target url.`);
        continue;
      }
      results.push(await runDifferentialProbe("horizontal_idor", t, url, ownerRoleName, attackerRoleName, t.idColumn));
    }

    // 3. Tenant boundary probes (org 1 member -> org 2 canary record).
    for (const t of config.tenant) {
      if (f.remaining() <= 0) {
        complete = false;
        notTested.push(`Tenant probe "${t.name}" skipped: request budget exhausted.`);
        continue;
      }
      const ownerRoleName = t.ownerRole ?? "tenant_2";
      const attackerRoleName = t.attackerRole ?? "user_a";
      const filters: Record<string, string> = {};
      if (t.tenantColumn !== undefined && t.tenantId !== undefined) filters[t.tenantColumn] = t.tenantId;
      if (t.idColumn !== undefined && t.ownerId !== undefined) filters[t.idColumn] = t.ownerId;
      const url = t.url ?? (config.supabaseUrl !== undefined && t.table !== undefined && Object.keys(filters).length > 0
        ? buildRestTableUrl(config.supabaseUrl, t.table, filters)
        : undefined);
      if (url === undefined) {
        notTested.push(`Tenant probe "${t.name}": missing supabaseUrl or target url.`);
        continue;
      }
      results.push(await runDifferentialProbe("tenant_boundary", t, url, ownerRoleName, attackerRoleName, t.idColumn ?? t.tenantColumn));
    }

    async function runDifferentialProbe(
      kind: "horizontal_idor" | "tenant_boundary",
      t: HorizontalTarget | TenantTarget,
      url: string,
      ownerRoleName: RoleName,
      attackerRoleName: RoleName,
      idColumn: string | undefined,
    ): Promise<ProbeResult> {
      const idx = ++seq;
      const ids: string[] = [];
      const baseStep = corr(idx, kind === "horizontal_idor" ? "h" : "t", ownerRoleName, t.name, ".base");
      ids.push(baseStep);
      const base = await runBaseline(ownerRoleName, url, t.schema, baseStep);
      if (!base.baseline.ok) {
        return {
          kind,
          name: t.name,
          target: safeTargetLabel(url),
          attackerRole: attackerRoleName,
          ownerRole: ownerRoleName,
          verdict: "INCONCLUSIVE",
          outcome: base.baseline.returned === 0 ? "baseline_empty" : "baseline_failed",
          httpStatus: null,
          returned: null,
          baseline: base.baseline,
          caveat: `Owner (${ownerRoleName}) baseline did not return the canary record; refusing to claim BLOCKED without a valid positive baseline.`,
          correlationIds: ids,
          source: "config",
        };
      }
      const ownerIds = extractRecordIds(base.data, idColumn);
      if (t.ownerId !== undefined) ownerIds.add(t.ownerId);

      const attacker = config.roles[attackerRoleName];
      if (attacker === undefined || !usableRoles.has(attackerRoleName)) {
        return {
          kind,
          name: t.name,
          target: safeTargetLabel(url),
          attackerRole: attackerRoleName,
          ownerRole: ownerRoleName,
          verdict: "INCONCLUSIVE",
          outcome: "key_rejected",
          httpStatus: null,
          returned: null,
          baseline: base.baseline,
          caveat: `Attacker role ${attackerRoleName} is missing or its credential was rejected.`,
          correlationIds: ids,
          source: "config",
        };
      }
      if (f.remaining() <= 0) {
        complete = false;
        return {
          kind,
          name: t.name,
          target: safeTargetLabel(url),
          attackerRole: attackerRoleName,
          ownerRole: ownerRoleName,
          verdict: "INCONCLUSIVE",
          outcome: "not_reached",
          httpStatus: null,
          returned: null,
          baseline: base.baseline,
          correlationIds: ids,
          source: "config",
        };
      }
      const atkStep = corr(idx, kind === "horizontal_idor" ? "h" : "t", attackerRoleName, t.name);
      ids.push(atkStep);
      const built = specForRole(attacker, url, anonKeyEnv, t.schema);
      const out = await f.get(url, atkStep, { headers: headersFor(built.spec, built.key, built.bearer) });
      if (!out.ok) {
        return {
          kind,
          name: t.name,
          target: safeTargetLabel(url),
          attackerRole: attackerRoleName,
          ownerRole: ownerRoleName,
          verdict: "INCONCLUSIVE",
          outcome: "failed",
          httpStatus: null,
          returned: null,
          baseline: base.baseline,
          caveat: `Request did not complete (${out.why}).`,
          correlationIds: ids,
          source: "config",
        };
      }
      const cls = classifyIsolationProbe(
        { status: out.got.status, headers: out.got.headers, body: out.got.body },
        { kind, isPostgrest: isPostgrestUrl(url), baselineOk: true, ownerIds, ...(idColumn !== undefined ? { idColumn } : {}) },
      );
      noteData(cls.data);
      const cols = cls.data !== undefined ? columnsOf(cls.data) : [];
      return {
        kind,
        name: t.name,
        target: safeTargetLabel(url),
        attackerRole: attackerRoleName,
        ownerRole: ownerRoleName,
        verdict: cls.verdict,
        outcome: cls.outcome,
        ...(cls.code !== undefined ? { code: cls.code } : {}),
        httpStatus: out.got.status,
        returned: cls.returned,
        ...(cls.matchedOwnerRecord !== undefined ? { matchedOwnerRecord: cls.matchedOwnerRecord } : {}),
        baseline: base.baseline,
        ...(cols.length > 0 ? { columns: cols } : {}),
        ...(cls.caveat !== undefined ? { caveat: cls.caveat } : {}),
        correlationIds: ids,
        reproduction: buildRepro(built.spec, attacker, cls.verdict, out.got.status, cls.outcome, cls.code, cls.matchedOwnerRecord),
        source: "config",
      };
    }

    // 4. Vertical privilege probes (regular user / anon calling admin routes/functions/tables).
    for (const t of config.vertical) {
      const url = t.url ?? (config.supabaseUrl !== undefined
        ? t.rpc !== undefined
          ? buildRestRpcUrl(config.supabaseUrl, t.rpc)
          : t.table !== undefined
            ? buildRestTableUrl(config.supabaseUrl, t.table, {})
            : undefined
        : undefined);
      if (url === undefined) {
        notTested.push(`Vertical probe "${t.name}": missing supabaseUrl or target url.`);
        continue;
      }
      const adminRoleName = t.adminRole ?? (usableRoles.has("admin_test_org") ? "admin_test_org" : undefined);
      let baseline: BaselineResult | undefined;
      const baseIds: string[] = [];
      if (adminRoleName !== undefined && f.remaining() > 0) {
        const bStep = corr(++seq, "v", adminRoleName, t.name, ".base");
        baseIds.push(bStep);
        baseline = (await runBaseline(adminRoleName, url, t.schema, bStep)).baseline;
      }
      for (const attackerRoleName of t.attackerRoles ?? ["user_a"]) {
        if (f.remaining() <= 0) {
          complete = false;
          notTested.push(`Vertical probe "${t.name}" as ${attackerRoleName} skipped: request budget exhausted.`);
          continue;
        }
        results.push(await runAccessProbe("vertical_privilege", t, url, attackerRoleName, baseline, baseIds, "config"));
      }
    }

    // 5. Direct-API bypass probes (config + optional Phase 3 inventory discoveries).
    const discovered = collectInventoryBypass(opts.inventory, config.bypass);
    if (discovered.skippedPost > 0) {
      notTested.push(`${discovered.skippedPost} POST-based GraphQL / Server Action route(s) from inventory were not replayed (guard refuses POST outside canary_write).`);
    }
    const bypassTargets: { target: BypassTarget; source: "config" | "inventory" }[] = [
      ...config.bypass.map((target) => ({ target, source: "config" as const })),
      ...discovered.extra.map((target) => ({ target, source: "inventory" as const })),
    ];
    for (const { target: t, source } of bypassTargets) {
      let baseline: BaselineResult | undefined;
      const baseIds: string[] = [];
      if (t.baselineRole !== undefined && f.remaining() > 0) {
        const bStep = corr(++seq, "b", t.baselineRole, t.name, ".base");
        baseIds.push(bStep);
        baseline = (await runBaseline(t.baselineRole, t.url, t.schema, bStep)).baseline;
      }
      for (const attackerRoleName of t.attackerRoles ?? ["user_a"]) {
        if (f.remaining() <= 0) {
          complete = false;
          notTested.push(`Direct-API bypass "${t.name}" as ${attackerRoleName} skipped: request budget exhausted.`);
          continue;
        }
        results.push(await runAccessProbe("direct_api_bypass", t, t.url, attackerRoleName, baseline, baseIds, source));
      }
    }

    async function runAccessProbe(
      kind: "vertical_privilege" | "direct_api_bypass",
      t: VerticalTarget | BypassTarget,
      url: string,
      attackerRoleName: RoleName,
      baseline: BaselineResult | undefined,
      baseIds: readonly string[],
      source: "config" | "inventory",
    ): Promise<ProbeResult> {
      const idx = ++seq;
      const ids = [...baseIds];
      const attacker = config.roles[attackerRoleName];
      if (attacker === undefined || !usableRoles.has(attackerRoleName)) {
        return {
          kind,
          name: t.name,
          target: safeTargetLabel(url),
          attackerRole: attackerRoleName,
          verdict: "INCONCLUSIVE",
          outcome: "key_rejected",
          httpStatus: null,
          returned: null,
          ...(baseline !== undefined ? { baseline } : {}),
          caveat: `Role ${attackerRoleName} is missing or its credential was rejected.`,
          correlationIds: ids,
          source,
        };
      }
      const step = corr(idx, kind === "vertical_privilege" ? "v" : "b", attackerRoleName, t.name);
      ids.push(step);
      const built = specForRole(attacker, url, anonKeyEnv, t.schema);
      const out = await f.get(url, step, { headers: headersFor(built.spec, built.key, built.bearer) });
      if (!out.ok) {
        return {
          kind,
          name: t.name,
          target: safeTargetLabel(url),
          attackerRole: attackerRoleName,
          verdict: "INCONCLUSIVE",
          outcome: "failed",
          httpStatus: null,
          returned: null,
          ...(baseline !== undefined ? { baseline } : {}),
          caveat: `Request did not complete (${out.why}).`,
          correlationIds: ids,
          source,
        };
      }
      const cls = classifyIsolationProbe(
        { status: out.got.status, headers: out.got.headers, body: out.got.body },
        { kind, isPostgrest: isPostgrestUrl(url), ...(baseline !== undefined ? { baselineOk: baseline.ok } : {}) },
      );
      noteData(cls.data);
      const cols = cls.data !== undefined ? columnsOf(cls.data) : [];
      return {
        kind,
        name: t.name,
        target: safeTargetLabel(url),
        attackerRole: attackerRoleName,
        verdict: cls.verdict,
        outcome: cls.outcome,
        ...(cls.code !== undefined ? { code: cls.code } : {}),
        httpStatus: out.got.status,
        returned: cls.returned,
        ...(baseline !== undefined ? { baseline } : {}),
        ...(cols.length > 0 ? { columns: cols } : {}),
        ...(cls.caveat !== undefined ? { caveat: cls.caveat } : {}),
        correlationIds: ids,
        reproduction: buildRepro(built.spec, attacker, cls.verdict, out.got.status, cls.outcome, cls.code),
        source,
      };
    }
  } catch (e) {
    if (!(e instanceof ReconAbort)) throw e;
    aborted = { code: e.code, message: e.message };
    complete = false;
  }

  notTested.push("POST/PUT/PATCH/DELETE privilege probes are not sent by Phase 5 (guard allows writes only to declared canary_* tables).");
  const head = opts.ledger?.head();
  const byKind: Record<ProbeKind, { tested: number; leaked: number; blocked: number; inconclusive: number }> = {
    horizontal_idor: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
    vertical_privilege: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
    tenant_boundary: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
    direct_api_bypass: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
  };
  for (const r of results) {
    if (r.outcome === "not_reached") continue;
    const b = byKind[r.kind];
    b.tested++;
    if (r.verdict === "LEAKED") b.leaked++;
    else if (r.verdict === "BLOCKED") b.blocked++;
    else b.inconclusive++;
  }
  const tested = results.filter((r) => r.outcome !== "not_reached");
  const report: IsolationReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    complete,
    ...(aborted !== undefined ? { aborted } : {}),
    requests: { attempted: f.spent, cap },
    ...(head !== undefined ? { ledgerHead: head } : {}),
    roles: roleControls,
    summary: {
      tested: tested.length,
      leaked: tested.filter((r) => r.verdict === "LEAKED").length,
      blocked: tested.filter((r) => r.verdict === "BLOCKED").length,
      inconclusive: tested.filter((r) => r.verdict === "INCONCLUSIVE").length,
      byKind,
    },
    results,
    notTested: [...new Set(notTested)],
  };
  return sanitizeIsolationReport(report, redactor, rawSecrets, rowValues, declaredIds);
}
